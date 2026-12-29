use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ferrum_edge::plugins::api_chargeback_sink::{
    ApiChargebackSink, ApiChargebackSinkConfig, ChargeEvent, DeadLetterHandoffStageForTests,
    PEER_REPUBLISH_MARKER, QuotaEvictionReport, ReceivedAtWire, SnapshotAccumulator,
    SpoolCompression, SpoolFinalOwnership, SpoolFsFault, SpoolManager, SpoolOwnerSpec,
    SpoolSettings, SpoolStats, SpoolWalkHookPoint, SpoolWriteHookPoint,
    active_spool_inventory_walks_for_tests, classify_clickhouse_acknowledgement_for_tests,
    classify_clickhouse_http_status_for_tests, clickhouse_insert_url_for_tests,
    compact_recovery_probe_for_tests, compile_charge_event_projection, decode_spool_file_for_tests,
    encode_spool_bytes_for_tests, encode_spool_bytes_without_content_size_for_tests,
    encode_spool_bytes_without_ratio_padding_for_tests,
    encode_zstd_declaring_content_size_for_tests, new_ulid,
    pin_dead_letter_claim_identity_for_tests, probe_charge_body_materialization_for_tests,
    probe_charge_body_materialization_with_projection_for_tests,
    probe_compact_recovery_retry_for_tests, probe_dead_letter_handoff_interference_for_tests,
    probe_dead_letter_source_credit_bytes_for_tests, probe_empty_dead_letter_publish_for_tests,
    probe_empty_dead_letter_publish_with_identity_for_tests,
    probe_shared_spool_batch_clone_for_tests, probe_streaming_replay_batch_range_errors_for_tests,
    probe_streaming_spool_reader_defensive_paths_for_tests,
    publish_dead_letter_payload_for_claim_for_tests, publish_dead_letter_payload_for_tests,
    publish_dead_letter_payload_replacing_prior_for_tests,
    publish_dead_letter_payload_with_identity_for_tests, reconcile_active_spool_usage_for_tests,
    render_prometheus, render_status_json, replay_spool_once_for_tests,
    replay_spool_once_with_batch_size_for_tests, replay_spool_once_with_ceiling_for_tests,
    replay_spool_tick_off_worker_for_tests, serialize_json_each_row,
    serialize_json_each_row_projected, set_spool_walk_hook_for_tests,
    set_spool_write_hook_for_tests, spool_artifact_byte_limit_for_tests,
    spool_claim_lease_secs_for_tests, spool_decompression_limit_for_tests,
    spool_index_entry_bytes_for_tests, spool_split_worklist_max_entries_for_tests,
    spool_streaming_limits_for_tests, write_dead_letter_meta_for_tests,
    write_dead_letter_meta_with_identity_for_tests, write_private_file_atomically_for_tests,
    write_private_file_atomically_with_fault_for_tests,
};
#[cfg(unix)]
use ferrum_edge::plugins::api_chargeback_sink::{
    ClaimMutationOutcomeForTests, SpoolReplayHookPoint, probe_streaming_replay_path_swap_for_tests,
    set_spool_replay_hook_for_tests,
};
use ferrum_edge::plugins::chargeback::pricing::{ChargeComputation, MAX_UNIT_PRICE, PricingConfig};
use ferrum_edge::plugins::utils::byte_budget::{
    RetainedByteCeiling, probe_preallocated_payload_capacity_guard_for_tests,
};
use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, REQUEST_ID_METADATA_KEY, TransactionSummary, WsDisconnectContext,
};
use serde_json::{Value, json};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn valid_config(spool_dir: &Path) -> Value {
    json!({
        "mode": "per_event",
        "clickhouse": {
            "url": "http://localhost:8123",
            "database": "ferrum",
            "table": "charges_raw",
            "timeout_ms": 1000
        },
        "batch": {"size": 2, "flush_interval_ms": 60000, "buffer_capacity": 10},
        "retry": {"max_attempts": 1, "initial_delay_ms": 1, "max_delay_ms": 1, "jitter": false},
        "spool": {
            "enabled": true,
            "dir": spool_dir.to_string_lossy().to_string(),
            "max_bytes": 1048576,
            "replay_interval_secs": 3600,
            "compression": "none"
        },
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
        "bandwidth_pricing": {"price_per_byte_sent": 0.000001, "price_per_byte_received": 0.000002},
        "stream_connection_pricing": {"price_per_connection": 0.1},
        "pricing_version": "test-v1",
        "currency": "USD"
    })
}

#[test]
fn constructor_decode_diagnostics_withhold_values_and_document_paths() {
    use ferrum_edge::startup::render_startup_error;

    let hostile = "'UNREGISTERED\"\\`map.key`";
    let mut cases = vec![
        (json!(918273641), "`config`", "must be an object"),
        (json!({"mode": hostile}), "`mode`", "unknown variant"),
        (
            json!({"mode": {"snapshot": 918273641}}),
            "`mode`",
            "expected unit",
        ),
        (
            json!({"mode": {"per_event": hostile}}),
            "`mode`",
            "expected unit",
        ),
        (
            json!({"spool": {"compression": {"zstd": hostile}}}),
            "`spool.compression`",
            "expected unit",
        ),
        (
            json!({"spool": {"compression": {"none": 918273641}}}),
            "`spool.compression`",
            "expected unit",
        ),
        (
            json!({"batch": {"size": -918273641}}),
            "`batch.size`",
            "invalid value",
        ),
        (
            json!({"retry": {"jitter": 918273641}}),
            "`retry.jitter`",
            "expected a boolean",
        ),
        (
            json!({"clickhouse": {"tls": {"verify_hostname": 918273641}}}),
            "`clickhouse.tls.verify_hostname`",
            "expected a boolean",
        ),
        (
            json!({"pricing_version": false}),
            "`pricing_version`",
            "expected a string",
        ),
        (
            json!({"include_request_id": hostile}),
            "`include_request_id`",
            "expected a boolean",
        ),
        (
            json!({"spool": {"compression": hostile}}),
            "`spool.compression`",
            "unknown variant",
        ),
        (
            json!({"clickhouse": {"insert_query_params": {(hostile): 918273641}}}),
            "`clickhouse.insert_query_params`",
            "expected a string",
        ),
        (
            json!({"clickhouse": {"insert_query_params": {(hostile): true}}}),
            "`clickhouse.insert_query_params`",
            "expected a string",
        ),
        (json!({(hostile): false}), "`config`", "unknown field"),
    ];
    for (container, field) in [
        ("clickhouse", "`clickhouse`"),
        ("batch", "`batch`"),
        ("retry", "`retry`"),
        ("spool", "`spool`"),
        ("snapshot", "`snapshot`"),
    ] {
        cases.push((
            json!({(container): {(hostile): true}}),
            field,
            "unknown field",
        ));
    }
    cases.push((
        json!({"clickhouse": {"tls": {(hostile): true}}}),
        "`clickhouse.tls`",
        "unknown field",
    ));

    for (config, field, reason) in cases {
        let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .expect("constructor must reject invalid configuration");
        let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED", "map.key", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{rendered}");
        }
    }
}

#[test]
fn constructor_unknown_fields_keep_schema_owned_choices_for_every_sink_struct() {
    use ferrum_edge::startup::render_startup_error;

    for (path, fields) in [
        (
            "",
            "mode clickhouse batch retry spool snapshot pricing_version currency \
             include_request_id include_trace_id pricing_tiers bandwidth_pricing \
             stream_connection_pricing schema schema_ref",
        ),
        (
            "clickhouse",
            "url database table username password_ref tls insert_query_params \
             allow_lossy_async_insert timeout_ms",
        ),
        (
            "clickhouse.tls",
            "ca_file client_cert_file client_key_file verify_hostname insecure_skip_verify",
        ),
        (
            "batch",
            "size flush_interval_ms buffer_capacity buffer_max_bytes",
        ),
        ("retry", "max_attempts initial_delay_ms max_delay_ms jitter"),
        (
            "spool",
            "enabled dir max_bytes replay_interval_secs delivery_queue_capacity compression",
        ),
        (
            "snapshot",
            "interval_secs emit_zero_deltas cleanup_interval_secs stale_entry_ttl_secs \
             max_entries max_retained_bytes",
        ),
    ] {
        for key in [
            "szie",
            "'SINK_KEY\"\\\n`map.key`",
            "SINK_KEY`, expected one of `SINK_FAKE_CHOICE`, `password=SINK_SECRET`",
            "https://SINK_USER:SINK_PASSWORD@example.invalid/?token=SINK_TOKEN",
        ] {
            let mut config = json!({(key): {"SINK_PAYLOAD": "SINK_VALUE"}});
            for parent in path.split('.').rev().filter(|parent| !parent.is_empty()) {
                config = json!({(parent): config});
            }
            let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
                .err()
                .expect("unknown fields must reject before sink validation");
            let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
            let field = if path.is_empty() { "config" } else { path };
            let choices = fields
                .split_ascii_whitespace()
                .map(|field| format!("`{field}`"))
                .collect::<Vec<_>>()
                .join(", ");
            assert_eq!(
                rendered,
                format!(
                    "api_chargeback_sink: invalid `config` at `{field}`: \
                     unknown field; expected one of {choices}"
                ),
            );
            for withheld in [key, "szie", "SINK_", "map.key"] {
                assert!(!rendered.contains(withheld), "{rendered}");
            }
        }
    }
}

#[test]
fn constructor_preserves_known_unit_enum_object_representations() {
    let temp = tempfile::tempdir().unwrap();
    for mode in ["per_event", "snapshot"] {
        for compression in ["none", "zstd"] {
            let mut config = valid_config(temp.path());
            config["mode"] = json!({(mode): null});
            config["spool"]["compression"] = json!({(compression): null});
            ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
                .expect("known unit enum object forms remain valid");
        }
    }
}

#[test]
fn constructor_validation_diagnostics_keep_fields_and_fixed_suggestions() {
    use ferrum_edge::startup::render_startup_error;

    let hostile = "'UNREGISTERED\"\\`map.key`";
    let mut cases = Vec::new();
    for (clickhouse, field, reason) in [
        (json!({"url": hostile}), "`clickhouse.url`", "malformed URL"),
        (
            json!({"url": "unregistered://host/UNREGISTERED"}),
            "`clickhouse.url`",
            "must use `http://` or `https://`",
        ),
        (
            json!({"url": "http://localhost:8123", "database": hostile}),
            "`clickhouse.database`",
            "may only contain",
        ),
        (
            json!({
                "url": "http://localhost:8123",
                "insert_query_params": {"'UNREGISTERED_secret\"\\`map.key`": "value"}
            }),
            "`clickhouse.insert_query_params`",
            "names a credential",
        ),
        (
            json!({
                "url": "http://localhost:8123",
                "insert_query_params": {(hostile): "UNREGISTERED\nvalue"}
            }),
            "`clickhouse.insert_query_params`",
            "contains invalid value",
        ),
        (
            json!({
                "url": "http://localhost:8123",
                "insert_query_params": {"wait_for_async_insert": "false"}
            }),
            "`clickhouse.insert_query_params.wait_for_async_insert`",
            "`wait_for_async_insert` to `1`",
        ),
    ] {
        let mut config = valid_config(Path::new("unused-diagnostic-spool"));
        config["clickhouse"] = clickhouse;
        cases.push((config, field, reason));
    }
    let mut retry = valid_config(Path::new("unused-diagnostic-spool"));
    retry["retry"] = json!({"max_attempts": 12, "initial_delay_ms": 59001, "max_delay_ms": 59001});
    cases.push((retry, "`retry`", "exceeds the 600000 ms budget"));
    let mut spool = valid_config(Path::new("unused-diagnostic-spool"));
    spool["spool"]["dir"] = json!("'UNREGISTERED\0path");
    cases.push((spool, "`spool.dir`", "must not contain NUL bytes"));

    for (config, field, reason) in cases {
        let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .expect("constructor must reject invalid configuration");
        let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in [
            "UNREGISTERED",
            "unregistered",
            "map.key",
            "false",
            "59001",
            "649011",
        ] {
            assert!(!rendered.contains(withheld), "{rendered}");
        }
    }
}

fn sample_event(id: &str) -> ChargeEvent {
    ChargeEvent {
        event_id: id.to_string(),
        received_at: 1_774_000_000_000_000_000,
        node_id: "node-a".to_string(),
        namespace: "ferrum".to_string(),
        consumer_id: "alice".to_string(),
        consumer_name: None,
        proxy_id: "proxy-a".to_string(),
        proxy_name: "Payments".to_string(),
        route_id: None,
        status_code: 200,
        http_status_code: Some(200),
        grpc_status: None,
        protocol: "http".to_string(),
        call_count: 1,
        charge_call: 0.01,
        bytes_sent: 100,
        bytes_received: 200,
        charge_bytes_sent: 0.0001,
        charge_bytes_received: 0.0004,
        charge_total: 0.0105,
        currency: "USD".to_string(),
        pricing_version: "test-v1".to_string(),
        request_id: Some("req-1".to_string()),
        trace_id: None,
        snapshot_id: None,
    }
}

fn grpc_summary(proxy_id: &str, grpc_status: &str) -> TransactionSummary {
    let mut summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        consumer_username: Some("alice".to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some("gRPC API".to_string()),
        response_status_code: 200,
        ..TransactionSummary::default()
    };
    summary
        .metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    summary
        .metadata
        .insert("grpc_status".to_string(), grpc_status.to_string());
    summary
}

fn http_summary_with_dims(
    proxy_id: &str,
    proxy_name: &str,
    route_id: Option<&str>,
    consumer_name: Option<&str>,
    protocol: &str,
    status: u16,
) -> TransactionSummary {
    let mut summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        consumer_username: Some("alice".to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some(proxy_name.to_string()),
        response_status_code: status,
        ..TransactionSummary::default()
    };
    if protocol != "http" {
        summary
            .metadata
            .insert("request_protocol".to_string(), protocol.to_string());
    }
    if let Some(route_id) = route_id {
        summary
            .metadata
            .insert("route_id".to_string(), route_id.to_string());
    }
    if let Some(consumer_name) = consumer_name {
        summary
            .metadata
            .insert("consumer_name".to_string(), consumer_name.to_string());
    }
    summary
}

fn unit_call_charge(price: f64) -> ChargeComputation {
    ChargeComputation {
        call_count: 1,
        charge_call: price,
        charge_total: price,
        ..ChargeComputation::default()
    }
}

fn snapshot_test_config() -> ApiChargebackSinkConfig {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    config
}

async fn wait_for_requests(server: &MockServer, at_least: usize) -> Vec<wiremock::Request> {
    for _ in 0..40 {
        if let Some(requests) = server.received_requests().await
            && requests.len() >= at_least
        {
            return requests;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("mock server did not receive {at_least} request(s)");
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn grpc_per_event_exports_billable_and_raw_terminal_statuses() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    config["pricing_tiers"] = json!([
        {"status_codes": [200], "price_per_call": 0.01},
        {"status_codes": [503], "price_per_call": 0.09}
    ]);
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    plugin.start_background_tasks().expect("chargeback start");

    plugin.commit_background_tasks();
    plugin.log(&grpc_summary("grpc-ok", "0")).await;
    plugin.log(&grpc_summary("grpc-unavailable", "14")).await;

    let requests = wait_for_requests(&server, 2).await;
    let mut events: Vec<Value> = requests
        .iter()
        .map(|request| request.body_json().expect("charge event JSON"))
        .collect();
    events.sort_by_key(|event| event["status_code"].as_u64());

    assert_eq!(events[0]["status_code"], 200);
    assert_eq!(events[0]["http_status_code"], 200);
    assert_eq!(events[0]["grpc_status"], 0);
    assert!((events[0]["charge_call"].as_f64().unwrap() - 0.01).abs() < 1e-12);

    assert_eq!(events[1]["status_code"], 503);
    assert_eq!(events[1]["http_status_code"], 200);
    assert_eq!(events[1]["grpc_status"], 14);
    assert!((events[1]["charge_call"].as_f64().unwrap() - 0.09).abs() < 1e-12);
}

/// A gRPC-declared request that the backend answered in ordinary HTTP exports
/// the HTTP outcome: no gRPC status, billed at the delivered status.
#[test]
fn grpc_request_answered_without_grpc_exports_its_http_status() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let mut summary = grpc_summary("grpc-answered-in-http", "2");
    summary
        .metadata
        .insert("non_grpc_response".to_string(), "true".to_string());

    accumulator.record_http_for_test(&summary, "alice", unit_call_charge(0.01));

    let events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-grpc-http")
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status_code, 200);
    assert_eq!(events[0].http_status_code, Some(200));
    assert_eq!(events[0].grpc_status, None);
    assert_eq!(events[0].call_count, 1);
}

#[test]
fn grpc_snapshot_keeps_terminal_statuses_that_share_a_billing_bucket_separate() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let charge = ChargeComputation {
        call_count: 1,
        charge_call: 0.08,
        charge_total: 0.08,
        ..ChargeComputation::default()
    };

    accumulator.record_http_for_test(&grpc_summary("grpc-shared-500", "2"), "alice", charge);
    accumulator.record_http_for_test(&grpc_summary("grpc-shared-500", "13"), "alice", charge);

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-grpc")
        .unwrap();
    events.sort_by_key(|event| event.grpc_status);
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event.status_code == 500 && event.http_status_code == Some(200))
    );
    assert_eq!(events[0].grpc_status, Some(2));
    assert_eq!(events[1].grpc_status, Some(13));
}

#[test]
fn grpc_snapshot_bounds_non_standard_terminal_status_cardinality() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let charge = ChargeComputation {
        call_count: 1,
        charge_call: 0.08,
        charge_total: 0.08,
        ..ChargeComputation::default()
    };

    accumulator.record_http_for_test(&grpc_summary("grpc-nonstandard", "17"), "alice", charge);
    accumulator.record_http_for_test(&grpc_summary("grpc-nonstandard", "18"), "alice", charge);

    let events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-grpc")
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status_code, 500);
    assert_eq!(events[0].http_status_code, Some(200));
    assert_eq!(events[0].grpc_status, Some(u32::MAX));
    assert_eq!(events[0].call_count, 2);
}

/// Issue #7112: a repeat charge for a live snapshot identity is found with a
/// key borrowed from the request summary — including digest-bounded fields
/// and optional metadata dimensions — so it refreshes the entry the owned key
/// was stored under instead of creating a second identity.
#[test]
fn snapshot_refresh_finds_the_identity_with_a_borrowed_key() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let charge = ChargeComputation {
        call_count: 1,
        charge_call: 0.08,
        charge_total: 0.08,
        ..ChargeComputation::default()
    };
    let long_consumer = "c".repeat(4096);
    let mut summary = grpc_summary("borrowed-key", "0");
    summary.namespace = "n".repeat(4096);
    summary
        .metadata
        .insert("consumer_name".to_string(), "Alice".to_string());
    summary
        .metadata
        .insert("route_id".to_string(), "route-a".to_string());
    let mut other_route = summary.clone();
    other_route
        .metadata
        .insert("route_id".to_string(), "route-b".to_string());

    accumulator.record_http_for_test(&summary, &long_consumer, charge);
    accumulator.record_http_for_test(&summary, &long_consumer, charge);
    accumulator.record_http_for_test(&other_route, &long_consumer, charge);
    assert_eq!(accumulator.total_call_count_for_tests(), 3);

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-borrowed")
        .unwrap();
    events.sort_by(|a, b| a.route_id.cmp(&b.route_id));
    assert_eq!(events.len(), 2, "one identity per route");
    assert_eq!(events[0].route_id.as_deref(), Some("route-a"));
    assert_eq!(events[0].call_count, 2, "the repeat refreshed one identity");
    assert_eq!(events[0].consumer_name.as_deref(), Some("Alice"));
    assert!(
        events[0].consumer_id.len() < long_consumer.len(),
        "the over-long consumer is digest-bounded in the key"
    );
    assert_eq!(events[1].route_id.as_deref(), Some("route-b"));
    assert_eq!(events[1].call_count, 1);
}

#[tokio::test]
async fn config_validation_accepts_valid_config() {
    let temp = tempfile::tempdir().unwrap();
    let plugin = ApiChargebackSink::new(
        &valid_config(temp.path()),
        PluginHttpClient::default(),
        "ferrum",
    )
    .unwrap();

    assert_eq!(plugin.name(), "api_chargeback_sink");
    assert_eq!(plugin.priority(), 9351);
}

#[tokio::test]
async fn config_validation_rejects_bad_shapes() {
    let temp = tempfile::tempdir().unwrap();
    for config in [
        json!(null),
        json!({"clickhouse": {"url": "tcp://localhost:9000"}}),
        json!({"clickhouse": {"url": "http://user:pass@localhost:8123"}}),
        json!({"clickhouse": {"url": "http://localhost:8123"}, "batch": {"size": 0}}),
        json!({"clickhouse": {"url": "http://localhost:8123"}, "batch": {"buffer_capacity": 0}}),
        json!({"clickhouse": {"url": "http://localhost:8123"}, "snapshot": {"interval_secs": 0}}),
        json!({"clickhouse": {"url": "http://localhost:8123"}, "schema": {}}),
        {
            let mut cfg = valid_config(temp.path());
            cfg["unexpected"] = json!(true);
            cfg
        },
    ] {
        assert!(
            ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").is_err(),
            "expected config to be rejected: {config}"
        );
    }
}

#[tokio::test]
async fn config_validation_rejects_batch_and_retry_clamp_candidates() {
    let temp = tempfile::tempdir().unwrap();
    for (path, value) in [
        ("batch.size", json!(10_001)),
        ("batch.size", json!(100_000)),
        ("batch.buffer_capacity", json!(1_000_001)),
        ("batch.flush_interval_ms", json!(600_001)),
        ("retry.max_attempts", json!(0)),
        ("retry.max_attempts", json!(33)),
        ("retry.max_attempts", json!(4_294_967_295u64)),
        ("retry.initial_delay_ms", json!(60_001)),
        ("retry.max_delay_ms", json!(60_001)),
    ] {
        let mut config = valid_config(temp.path());
        match path {
            "batch.size" => config["batch"]["size"] = value.clone(),
            "batch.buffer_capacity" => config["batch"]["buffer_capacity"] = value.clone(),
            "batch.flush_interval_ms" => config["batch"]["flush_interval_ms"] = value.clone(),
            "retry.max_attempts" => config["retry"]["max_attempts"] = value.clone(),
            "retry.initial_delay_ms" => config["retry"]["initial_delay_ms"] = value.clone(),
            "retry.max_delay_ms" => {
                config["retry"]["initial_delay_ms"] = json!(0);
                config["retry"]["max_delay_ms"] = value.clone();
            }
            _ => unreachable!(),
        }
        let err = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {path}={value}"));
        assert!(
            err.contains(path),
            "expected field-specific error for {path}={value}, got {err}"
        );
    }

    let mut ok = valid_config(temp.path());
    ok["batch"]["size"] = json!(10_000);
    ok["batch"]["buffer_capacity"] = json!(1);
    ok["batch"]["flush_interval_ms"] = json!(600_000);
    ok["retry"]["max_attempts"] = json!(1);
    assert!(
        ApiChargebackSink::new(&ok, PluginHttpClient::default(), "ferrum").is_ok(),
        "valid batch/retry boundaries must be admitted"
    );

    let mut ok_max = valid_config(temp.path());
    ok_max["retry"]["max_attempts"] = json!(32);
    ok_max["retry"]["initial_delay_ms"] = json!(0);
    ok_max["retry"]["max_delay_ms"] = json!(0);
    assert!(
        ApiChargebackSink::new(&ok_max, PluginHttpClient::default(), "ferrum").is_ok(),
        "max_attempts=32 with zero delays must be admitted"
    );

    // Exact worst-case cumulative budget boundary: 10 sleeps × 60000 ms = 600000.
    let mut exact_budget = valid_config(temp.path());
    exact_budget["retry"] = json!({
        "max_attempts": 11,
        "initial_delay_ms": 60_000,
        "max_delay_ms": 60_000,
        "jitter": false
    });
    assert!(
        ApiChargebackSink::new(&exact_budget, PluginHttpClient::default(), "ferrum").is_ok(),
        "exact 600000 ms cumulative delay budget must be admitted"
    );

    // One inter-attempt sleep over the budget: 11 × 60000 = 660000.
    let mut over_budget = valid_config(temp.path());
    over_budget["retry"] = json!({
        "max_attempts": 12,
        "initial_delay_ms": 60_000,
        "max_delay_ms": 60_000,
        "jitter": false
    });
    let over_err = ApiChargebackSink::new(&over_budget, PluginHttpClient::default(), "ferrum")
        .err()
        .expect("one-over cumulative delay budget must be rejected");
    assert!(
        over_err.contains("600000")
            && (over_err.contains("retry.max_attempts")
                || over_err.contains("retry.initial_delay_ms")
                || over_err.contains("retry.max_delay_ms")),
        "over-budget error must name the budget and retry fields; got {over_err}"
    );

    let mut delay_ceiling = valid_config(temp.path());
    delay_ceiling["retry"]["max_attempts"] = json!(2);
    delay_ceiling["retry"]["initial_delay_ms"] = json!(60_000);
    delay_ceiling["retry"]["max_delay_ms"] = json!(60_000);
    assert!(
        ApiChargebackSink::new(&delay_ceiling, PluginHttpClient::default(), "ferrum").is_ok(),
        "individual delay ceiling of 60000 ms must be admitted"
    );
}

#[tokio::test]
async fn config_validation_rejects_snapshot_without_spool() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["mode"] = json!("snapshot");
    config["spool"]["enabled"] = json!(false);

    let error = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("snapshot mode without spool should be rejected"),
        Err(error) => error,
    };
    assert!(error.contains("`snapshot` mode requires `spool.enabled=true`"));
}

#[test]
fn maximum_prices_remain_finite_in_per_event_and_snapshot_exports() {
    let config = json!({
        "pricing_tiers": [{"status_codes": [200], "price_per_call": MAX_UNIT_PRICE}],
        "bandwidth_pricing": {
            "price_per_byte_sent": MAX_UNIT_PRICE,
            "price_per_byte_received": MAX_UNIT_PRICE
        },
        "stream_connection_pricing": {"price_per_connection": MAX_UNIT_PRICE}
    });
    let pricing = PricingConfig::from_config(&config, "api_chargeback_sink").unwrap();

    let http_charge = pricing
        .compute_http(200, u64::MAX, u64::MAX)
        .expect("maximum HTTP prices should produce a charge");
    let stream_charge = pricing
        .compute_stream(u64::MAX, u64::MAX)
        .expect("maximum stream prices should produce a charge");
    for charge in [http_charge, stream_charge] {
        assert!(charge.charge_call.is_finite());
        assert!(charge.charge_bytes_sent.is_finite());
        assert!(charge.charge_bytes_received.is_finite());
        assert!(charge.charge_total.is_finite());
    }

    let mut per_event = sample_event("maximum-price-per-event");
    per_event.call_count = u64::from(http_charge.call_count);
    per_event.charge_call = http_charge.charge_call;
    per_event.bytes_sent = http_charge.bytes_sent;
    per_event.bytes_received = http_charge.bytes_received;
    per_event.charge_bytes_sent = http_charge.charge_bytes_sent;
    per_event.charge_bytes_received = http_charge.charge_bytes_received;
    per_event.charge_total = http_charge.charge_total;
    let per_event_json: Value =
        serde_json::from_str(&serialize_json_each_row(std::slice::from_ref(&per_event)).unwrap())
            .unwrap();
    for field in [
        "charge_call",
        "charge_bytes_sent",
        "charge_bytes_received",
        "charge_total",
    ] {
        assert!(
            per_event_json[field]
                .as_f64()
                .is_some_and(|value| value.is_finite()),
            "per-event {field} must serialize as a finite JSON number"
        );
    }

    let mut snapshot_config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    snapshot_config.currency = "USD".to_string();
    snapshot_config.pricing_version = "maximum-price".to_string();
    let accumulator = SnapshotAccumulator::new();
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        http_charge,
    );
    let events = accumulator
        .compute_deltas(
            &snapshot_config,
            "node-a",
            1_774_000_000_000_000_000,
            "maximum-price-snapshot",
        )
        .unwrap();
    assert_eq!(events.len(), 1);
    let snapshot_json: Value =
        serde_json::from_str(&serialize_json_each_row(&events).unwrap()).unwrap();
    for field in [
        "charge_call",
        "charge_bytes_sent",
        "charge_bytes_received",
        "charge_total",
    ] {
        assert!(
            snapshot_json[field]
                .as_f64()
                .is_some_and(|value| value.is_finite()),
            "snapshot {field} must serialize as a finite JSON number"
        );
    }
}

#[test]
fn sink_rejects_above_maximum_prices_in_both_export_modes() {
    let temp = tempfile::tempdir().unwrap();
    let above_maximum = f64::from_bits(MAX_UNIT_PRICE.to_bits() + 1);

    for mode in ["per_event", "snapshot"] {
        for field in [
            "price_per_call",
            "price_per_byte_sent",
            "price_per_byte_received",
            "price_per_connection",
        ] {
            let mut config = valid_config(temp.path());
            config["mode"] = json!(mode);
            match field {
                "price_per_call" => {
                    config["pricing_tiers"][0]["price_per_call"] = json!(above_maximum);
                }
                "price_per_byte_sent" => {
                    config["bandwidth_pricing"]["price_per_byte_sent"] = json!(above_maximum);
                }
                "price_per_byte_received" => {
                    config["bandwidth_pricing"]["price_per_byte_received"] = json!(above_maximum);
                }
                "price_per_connection" => {
                    config["stream_connection_pricing"]["price_per_connection"] =
                        json!(above_maximum);
                }
                _ => unreachable!(),
            }

            let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
                .err()
                .unwrap_or_else(|| panic!("{mode} should reject {field} above MAX_UNIT_PRICE"));
            assert!(
                error.contains(field) && error.contains("no greater than"),
                "unexpected {mode} rejection for {field}: {error}"
            );
        }
    }
}

#[tokio::test]
async fn password_ref_requires_https_clickhouse_url() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("http://localhost:8123");
    config["clickhouse"]["password_ref"] = json!("FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD");

    let error = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("password_ref over http should be rejected"),
        Err(error) => error,
    };
    assert!(
        error.contains("`clickhouse.password_ref` requires `clickhouse.url` to use `https://`")
    );
}

#[tokio::test]
async fn password_ref_rejects_disabled_tls_verification() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://localhost:8443");
    config["clickhouse"]["password_ref"] = json!("FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD");
    config["clickhouse"]["tls"] = json!({ "insecure_skip_verify": true });

    let error = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("password_ref with insecure_skip_verify should be rejected"),
        Err(error) => error,
    };
    assert!(error.contains("`clickhouse.password_ref` cannot be used when ClickHouse TLS"));
}

/// reqwest's rustls backend disables hostname verification only with a pinned
/// CA bundle or with certificate verification off, so `verify_hostname: false`
/// with neither could never activate the sink; admission refuses it.
#[tokio::test]
async fn disabled_hostname_verification_requires_a_pinned_ca_or_no_verification() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://localhost:8443");
    config["clickhouse"]["tls"] = json!({ "verify_hostname": false });
    let error = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("verify_hostname: false without a CA bundle must be rejected"),
        Err(error) => error,
    };
    assert!(
        error.contains("`clickhouse.tls.verify_hostname: false` requires `clickhouse.tls.ca_file`"),
        "got: {error}"
    );
    assert!(validate_plugin_config("api_chargeback_sink", &config).is_err());

    for tls in [
        json!({ "verify_hostname": false, "ca_file": "/nonexistent/clickhouse-ca.pem" }),
        json!({ "verify_hostname": false, "insecure_skip_verify": true }),
    ] {
        let mut config = valid_config(temp.path());
        config["clickhouse"]["url"] = json!("https://localhost:8443");
        config["clickhouse"]["tls"] = tls.clone();
        if let Err(error) = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
            panic!("{tls} must be admitted: {error}");
        }
    }
}

/// Issue #2627: OpenAPI must reject the same required/cross-field failures the
/// constructor rejects, and admit each minimal valid pricing shape.
#[tokio::test]
async fn openapi_schema_matches_runtime_admission_boundaries() {
    use ferrum_edge::plugins::validate_plugin_config;

    let spec: Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let sink_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/ApiChargebackSinkConfig",
        "components": spec["components"].clone()
    });
    let sink_validator = jsonschema::draft202012::options()
        .build(&sink_schema)
        .expect("ApiChargebackSinkConfig schema compiles");
    let plugin_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/PluginConfig",
        "components": spec["components"].clone()
    });
    let plugin_validator = jsonschema::draft202012::options()
        .build(&plugin_schema)
        .expect("PluginConfig schema compiles");

    // Disable the default on-disk spool so runtime admission does not depend on
    // creating /var/lib/ferrum/chargeback-spool in the unit-test environment.
    let minimal_pricing_shapes = [
        json!({
            "clickhouse": { "url": "https://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
        }),
        json!({
            "clickhouse": { "url": "https://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "bandwidth_pricing": {"price_per_byte_sent": 0.000001}
        }),
        json!({
            "clickhouse": { "url": "https://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "bandwidth_pricing": {"price_per_byte_received": 0.000002}
        }),
        json!({
            "clickhouse": { "url": "https://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "stream_connection_pricing": {"price_per_connection": 0.1}
        }),
        json!({
            "clickhouse": {
                "url": "http://clickhouse.example:8123",
                "password_ref": "   "
            },
            "spool": { "enabled": false },
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
        }),
        json!({
            "clickhouse": { "url": "HTTPS://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
        }),
    ];
    for config in &minimal_pricing_shapes {
        assert!(
            sink_validator.validate(config).is_ok(),
            "minimal pricing shape should be schema-valid: {config}"
        );
        assert!(
            validate_plugin_config("api_chargeback_sink", config).is_ok(),
            "minimal pricing shape should pass runtime admission: {config}"
        );
    }

    let missing_config_entry = json!({
        "plugin_name": "api_chargeback_sink",
        "scope": "global",
        "enabled": true
    });
    assert!(
        plugin_validator.validate(&missing_config_entry).is_err(),
        "PluginConfig must require config for api_chargeback_sink"
    );
    let complete_entry = json!({
        "plugin_name": "api_chargeback_sink",
        "scope": "global",
        "enabled": true,
        "config": {
            "clickhouse": { "url": "https://clickhouse.example:8443" },
            "spool": { "enabled": false },
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
        }
    });
    assert!(
        plugin_validator.validate(&complete_entry).is_ok(),
        "PluginConfig must accept a runtime-valid api_chargeback_sink entry"
    );

    let schema_and_runtime_invalid = [
        (
            "missing clickhouse",
            json!({
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        ("empty config object", json!({})),
        (
            "clickhouse without pricing",
            json!({
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "spool": { "enabled": false }
            }),
        ),
        (
            "zero-only bandwidth pricing",
            json!({
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "spool": { "enabled": false },
                "bandwidth_pricing": {
                    "price_per_byte_sent": 0.0,
                    "price_per_byte_received": 0.0
                }
            }),
        ),
        (
            "zero-only stream pricing",
            json!({
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "spool": { "enabled": false },
                "stream_connection_pricing": { "price_per_connection": 0.0 }
            }),
        ),
        (
            "snapshot without spool",
            json!({
                "mode": "snapshot",
                "spool": { "enabled": false },
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "password_ref over http",
            json!({
                "clickhouse": {
                    "url": "http://clickhouse.example:8123",
                    "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD"
                },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "password_ref with insecure_skip_verify",
            json!({
                "clickhouse": {
                    "url": "https://clickhouse.example:8443",
                    "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD",
                    "tls": { "insecure_skip_verify": true }
                },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "password_ref with verify_hostname disabled",
            json!({
                "clickhouse": {
                    "url": "https://clickhouse.example:8443",
                    "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD",
                    "tls": { "verify_hostname": false }
                },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "verify_hostname disabled without a pinned CA",
            json!({
                "clickhouse": {
                    "url": "https://clickhouse.example:8443",
                    "tls": { "verify_hostname": false }
                },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "url with user-info",
            json!({
                "clickhouse": { "url": "https://user:pass@clickhouse.example:8443" },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
        (
            "url without host",
            json!({
                "clickhouse": { "url": "https://?query=1" },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}]
            }),
        ),
    ];
    for (label, config) in schema_and_runtime_invalid {
        assert!(
            sink_validator.validate(&config).is_err(),
            "{label} must be schema-invalid: {config}"
        );
        assert!(
            validate_plugin_config("api_chargeback_sink", &config).is_err(),
            "{label} must be runtime-rejected: {config}"
        );
    }

    // OpenAPI cannot express max_delay_ms >= initial_delay_ms or the cumulative
    // inter-attempt delay budget; document and cover both layers so inverted /
    // over-budget retry bounds stay constructor-gated. Individual delay maxima
    // are schema-enforced at 60000 ms.
    for (label, config) in [
        (
            "initial_delay_ms over individual ceiling",
            json!({
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "retry": { "initial_delay_ms": 60_001, "max_delay_ms": 60_001 }
            }),
        ),
        (
            "max_delay_ms over individual ceiling",
            json!({
                "clickhouse": { "url": "https://clickhouse.example:8443" },
                "spool": { "enabled": false },
                "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
                "retry": { "initial_delay_ms": 0, "max_delay_ms": 60_001 }
            }),
        ),
    ] {
        assert!(
            sink_validator.validate(&config).is_err(),
            "{label} must be schema-invalid: {config}"
        );
        assert!(
            validate_plugin_config("api_chargeback_sink", &config).is_err(),
            "{label} must be runtime-rejected: {config}"
        );
    }

    let inverted_retry = json!({
        "clickhouse": { "url": "https://clickhouse.example:8443" },
        "spool": { "enabled": false },
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
        "retry": {
            "initial_delay_ms": 1000,
            "max_delay_ms": 100
        }
    });
    assert!(
        sink_validator.validate(&inverted_retry).is_ok(),
        "inverted retry bounds remain schema-admitted when OpenAPI cannot compare fields"
    );
    let retry_err = validate_plugin_config("api_chargeback_sink", &inverted_retry)
        .err()
        .unwrap_or_else(|| panic!("inverted retry bounds must fail runtime admission"));
    assert!(
        retry_err.contains("`retry.max_delay_ms` must be >= `retry.initial_delay_ms`"),
        "unexpected retry admission error: {retry_err}"
    );

    let over_budget = json!({
        "clickhouse": { "url": "https://clickhouse.example:8443" },
        "spool": { "enabled": false },
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
        "retry": {
            "max_attempts": 12,
            "initial_delay_ms": 60_000,
            "max_delay_ms": 60_000,
            "jitter": false
        }
    });
    assert!(
        sink_validator.validate(&over_budget).is_ok(),
        "cumulative delay budget remains schema-admitted when OpenAPI cannot compute the schedule"
    );
    let budget_err = validate_plugin_config("api_chargeback_sink", &over_budget)
        .err()
        .unwrap_or_else(|| panic!("over-budget retry must fail runtime admission"));
    assert!(
        budget_err.contains("600000"),
        "unexpected cumulative budget error: {budget_err}"
    );
}

/// `password_ref` is sent as the HTTP Basic password to the config-chosen
/// ClickHouse URL, so it may only name the plugin-secret namespace. A
/// gateway-owned `FERRUM_*` secret (the admin JWT key, the database URL) is
/// refused at admission exactly like an unrelated process variable.
#[tokio::test]
async fn password_ref_must_use_plugin_secret_namespace() {
    let temp = tempfile::tempdir().unwrap();
    for reference in [
        "PATH",
        "FERRUM_ADMIN_JWT_SECRET",
        "FERRUM_DB_URL",
        "FERRUM_CP_DP_GRPC_JWT_SECRET",
        "FERRUM_CLICKHOUSE_PASSWORD",
        "FERRUM_PLUGIN_SECRET_",
        "FERRUM_PLUGIN_SECRET_lower",
    ] {
        let mut config = valid_config(temp.path());
        // https so the namespace check is reached rather than the https-required guard.
        config["clickhouse"]["url"] = json!("https://localhost:8123");
        config["clickhouse"]["password_ref"] = json!(reference);

        let error = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
            Ok(_) => panic!("password_ref {reference:?} should be rejected"),
            Err(error) => error,
        };
        assert!(
            error.contains("`clickhouse.password_ref` must name a `FERRUM_PLUGIN_SECRET_<NAME>`"),
            "{reference}: {error}"
        );
    }

    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://localhost:8123");
    config["clickhouse"]["username"] = json!("ferrum_ingest");
    config["clickhouse"]["password_ref"] = json!("  FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD  ");
    ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("a namespaced password_ref is admitted without reading the environment");
}

#[tokio::test]
async fn rejects_clickhouse_identifier_injection() {
    let temp = tempfile::tempdir().unwrap();
    for bad in [
        "charges_raw; DROP TABLE x",
        "charges raw",
        "charges`raw",
        "charges_raw FORMAT TSV",
    ] {
        let mut config = valid_config(temp.path());
        config["clickhouse"]["table"] = json!(bad);
        let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("table '{bad}' should be rejected"));
        assert!(
            error.contains("may only contain"),
            "unexpected error for table '{bad}': {error}"
        );
    }
}

#[test]
fn json_each_row_serialization_is_line_delimited_and_omits_none() {
    let events = vec![sample_event("evt-1"), sample_event("evt-2")];
    let body = serialize_json_each_row(&events).unwrap();

    assert!(!body.ends_with('\n'));
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["event_id"], "evt-1");
    assert_eq!(first["status_code"], 200);
    assert_eq!(first["http_status_code"], 200);
    assert!(first.get("consumer_name").is_none());
    assert!(first.get("grpc_status").is_none());
    assert!(first.get("trace_id").is_none());
}

#[test]
fn json_each_row_rejects_non_finite_monetary_fields() {
    let mut event = sample_event("non-finite-event");
    event.charge_total = f64::INFINITY;

    let error = serialize_json_each_row(std::slice::from_ref(&event)).unwrap_err();
    assert!(error.contains("charge_total"), "unexpected error: {error}");
    assert!(error.contains("non-finite"), "unexpected error: {error}");
}

#[test]
fn snapshot_delta_rejects_non_finite_state_instead_of_substituting_zero() {
    let config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    let accumulator = SnapshotAccumulator::new();
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        ChargeComputation {
            call_count: 1,
            charge_call: f64::INFINITY,
            charge_total: f64::INFINITY,
            ..ChargeComputation::default()
        },
    );

    let error = accumulator
        .compute_deltas(&config, "node-a", 100, "non-finite-snapshot")
        .unwrap_err();
    assert!(error.contains("charge_call"), "unexpected error: {error}");
    assert!(error.contains("non-finite"), "unexpected error: {error}");
}

#[test]
fn snapshot_delta_computation_tracks_last_emitted_totals() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.snapshot.emit_zero_deltas = false;
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();

    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        ChargeComputation {
            call_count: 3,
            charge_call: 0.03,
            bytes_sent: 100,
            bytes_received: 200,
            charge_bytes_sent: 0.1,
            charge_bytes_received: 0.2,
            charge_total: 0.33,
        },
    );
    let first = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-1")
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].call_count, 3);
    assert_eq!(first[0].bytes_received, 200);

    let second = accumulator
        .compute_deltas(&config, "node-a", 200, "snap-2")
        .unwrap();
    assert!(second.is_empty());

    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        ChargeComputation {
            call_count: 2,
            charge_call: 0.02,
            bytes_sent: 50,
            bytes_received: 25,
            charge_bytes_sent: 0.05,
            charge_bytes_received: 0.025,
            charge_total: 0.095,
        },
    );
    let third = accumulator
        .compute_deltas(&config, "node-a", 300, "snap-3")
        .unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].call_count, 2);
    assert_eq!(third[0].bytes_sent, 50);

    config.snapshot.emit_zero_deltas = true;
    let zero = accumulator
        .compute_deltas(&config, "node-a", 400, "snap-4")
        .unwrap();
    assert_eq!(zero.len(), 1);
    assert_eq!(zero[0].call_count, 0);
    assert_eq!(zero[0].snapshot_id.as_deref(), Some("snap-4"));
}

fn encoded_event_len(event: &ChargeEvent, compression: SpoolCompression) -> u64 {
    let body = serialize_json_each_row(std::slice::from_ref(event)).unwrap();
    encode_spool_bytes_for_tests(body.as_bytes(), compression)
        .unwrap()
        .len() as u64
}

fn spool_settings(dir: &Path, max_bytes: u64) -> SpoolSettings {
    SpoolSettings {
        enabled: true,
        dir: dir.to_path_buf(),
        max_bytes,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    }
}

/// Owner identity matching `SpoolManager::for_tests`.
fn test_owner_spec(node_id: &str) -> SpoolOwnerSpec<'_> {
    SpoolOwnerSpec {
        node_id,
        plugin_config_id: "test-plugin",
        ferrum_namespace: "ferrum",
        destination_endpoint: "http://127.0.0.1:8123",
        database: "ferrum",
        table: "charges_raw",
    }
}

fn default_test_namespace_root(spool_dir: &Path) -> std::path::PathBuf {
    SpoolManager::namespace_root_path_for_tests(spool_dir, &test_owner_spec("node-a")).unwrap()
}

fn default_test_owner_tag() -> String {
    SpoolManager::owner_tag_of_spec_for_tests(&test_owner_spec("node-a"))
}

/// Durable spool file name for the default test owner.
fn owned_data_name(ulid: &str) -> String {
    format!("{ulid}.{}.ndjson", default_test_owner_tag())
}

fn find_spool_namespace_root(spool_dir: &Path) -> Option<std::path::PathBuf> {
    let mut stack = vec![spool_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some("spool.meta.json") {
                return path.parent().map(|p| p.to_path_buf());
            }
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    None
}

fn disk_owned_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name == "spool.meta.json" {
                continue;
            }
            let is_temp = name.ends_with(".tmp")
                && (name.contains(".write-") || name.ends_with(".rejected.meta.tmp"));
            let owned = name.ends_with(".inflight")
                || is_temp
                || name.ends_with(".ndjson.corrupt")
                || name.ends_with(".ndjson.zst.corrupt")
                || name.ends_with(".ndjson.rejected.meta")
                || name.ends_with(".ndjson.zst.rejected.meta")
                || ((name.ends_with(".ndjson.zst") || name.ends_with(".ndjson"))
                    && !name.ends_with(".tmp")
                    && !name.ends_with(".corrupt")
                    && !name.ends_with(".meta")
                    && !name.ends_with(".inflight"));
            if owned {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[test]
fn spool_write_round_trip_and_oldest_eviction() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-001");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    assert_eq!(
        encoded_len,
        encoded_event_len(&sample_event("evt-002"), SpoolCompression::None),
        "fixture event ids must encode to equal sizes"
    );
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();

    let first = spool.write_events(std::slice::from_ref(&event)).unwrap();
    let decoded = decode_spool_file_for_tests(&first).unwrap();
    assert_eq!(
        decoded,
        serialize_json_each_row(std::slice::from_ref(&event)).unwrap()
    );

    let second = spool.write_events(&[sample_event("evt-002")]).unwrap();
    assert!(second.exists());
    assert!(
        !first.exists(),
        "oldest spool file should be evicted before second write"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
    assert_eq!(
        stats.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        "status bytes must match on-disk owned usage"
    );
}

#[test]
fn spool_rejects_empty_spool_oversized_batch() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-oversized");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len.saturating_sub(1).max(1),
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let err = spool
        .write_events(std::slice::from_ref(&event))
        .err()
        .unwrap_or_else(|| panic!("one-byte-over batch must be rejected on an empty spool"));
    assert!(
        err.contains("exceeds spool.max_bytes")
            || err.contains("cannot fit within spool.max_bytes"),
        "unexpected error: {err}"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 0);
    assert_eq!(stats.bytes, 0);
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0
    );
}

#[test]
fn spool_admits_exact_fit_and_rejects_one_byte_over_with_resident_file() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-ex-1");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    assert_eq!(
        encoded_len,
        encoded_event_len(&sample_event("evt-ex-2"), SpoolCompression::None)
    );
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let path = spool.write_events(std::slice::from_ref(&event)).unwrap();
    assert!(path.exists());
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
    assert_eq!(
        stats.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path()))
    );

    // With the resident file still present, a second write of the same size must
    // evict first (exact fit after eviction), not exceed the ceiling.
    let second = spool.write_events(&[sample_event("evt-ex-2")]).unwrap();
    assert!(second.exists());
    assert!(!path.exists());
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
}

#[test]
fn spool_quota_uses_compressed_encoded_size() {
    let temp = tempfile::tempdir().unwrap();
    // Pad the event id so the uncompressed body is large enough that zstd
    // typically changes the on-disk size versus the raw JSONEachRow bytes.
    let event = sample_event(&format!("evt-zstd-{}", "x".repeat(2048)));
    let encoded_len = encoded_event_len(&event, SpoolCompression::Zstd);
    let uncompressed_len = encoded_event_len(&event, SpoolCompression::None);
    assert_ne!(
        encoded_len, uncompressed_len,
        "fixture should produce a distinct compressed size so quota uses encoded bytes"
    );

    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::Zstd,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let path = spool.write_events(std::slice::from_ref(&event)).unwrap();
    assert!(path.exists());
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
    assert_eq!(
        stats.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path()))
    );

    // Using the uncompressed length as the ceiling must not be how admission
    // decides: when compressed size exceeds an artificially smaller budget,
    // the write is rejected.
    let over = SpoolSettings {
        enabled: true,
        dir: temp.path().join("over"),
        max_bytes: encoded_len.saturating_sub(1).max(1),
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::Zstd,
    };
    let over_spool = SpoolManager::for_tests(over, "node-a").unwrap();
    let err = over_spool
        .write_events(std::slice::from_ref(&event))
        .err()
        .unwrap_or_else(|| panic!("compressed one-byte-over must reject"));
    assert!(err.contains("exceeds spool.max_bytes") || err.contains("cannot fit"));
}

#[test]
fn spool_accounts_corrupt_files_toward_quota_and_can_evict_them() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-after-corrupt");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let corrupt_dir = default_test_namespace_root(temp.path()).join("20260524");
    fs::create_dir_all(&corrupt_dir).unwrap();
    let corrupt = corrupt_dir.join("00000000000000000000000000.ndjson.corrupt");
    fs::write(&corrupt, vec![0u8; encoded_len as usize]).unwrap();

    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let before = spool.scan_stats_for_tests().unwrap();
    assert_eq!(before.files, 1);
    assert_eq!(before.bytes, encoded_len);
    assert_eq!(
        before.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path()))
    );

    let written = spool.write_events(std::slice::from_ref(&event)).unwrap();
    assert!(written.exists());
    assert!(
        !corrupt.exists(),
        "oldest owned corrupt file must be evictable to admit a new write"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
}

/// A record-write temp another process left behind:
/// `<data-name>.write-<process_tag>-<generation>.tmp`.
const FOREIGN_PROCESS_STALE_TEMP: &str =
    "00000000000000000000000001.ndjson.write-foreignprocess-1.tmp";

#[test]
fn spool_reconciles_stale_tmp_files_at_startup() {
    let temp = tempfile::tempdir().unwrap();
    let day = default_test_namespace_root(temp.path()).join("20260524");
    fs::create_dir_all(&day).unwrap();
    let stale_tmp = day.join(FOREIGN_PROCESS_STALE_TEMP);
    fs::write(&stale_tmp, vec![0u8; 4096]).unwrap();

    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 1024 * 1024,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    assert!(
        !stale_tmp.exists(),
        "startup must delete crash-left spool temp files"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 0);
    assert_eq!(stats.bytes, 0);
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0
    );
}

#[test]
fn spool_counts_tmp_files_toward_quota_before_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-tmp-budget");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let day = default_test_namespace_root(temp.path()).join("20260524");
    fs::create_dir_all(&day).unwrap();
    let stale_tmp = day.join(FOREIGN_PROCESS_STALE_TEMP);
    fs::write(&stale_tmp, vec![0u8; encoded_len as usize]).unwrap();

    // Construct without going through for_tests' reconcile by using a second
    // manager after manually recreating a temp that appears between scans:
    // first manager cleans startup temps; then plant a temp and assert accounting
    // via scan_stats before the next write admission path removes oldest owned.
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    assert!(
        !stale_tmp.exists(),
        "startup reconcile should clear planted tmp"
    );

    fs::write(&stale_tmp, vec![0u8; encoded_len as usize]).unwrap();
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
    assert_eq!(
        stats.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path()))
    );

    let written = spool.write_events(std::slice::from_ref(&event)).unwrap();
    assert!(written.exists());
    assert!(
        !stale_tmp.exists(),
        "admission eviction must drop owned temp files when they block the ceiling"
    );
    let after = spool.scan_stats_for_tests().unwrap();
    assert_eq!(after.files, 1);
    assert_eq!(after.bytes, encoded_len);
}

#[test]
fn quota_eviction_reclaims_multiple_files_in_one_inventory_pass() {
    let temp = tempfile::tempdir().unwrap();
    let file_len = 64u64;
    let file_count = 10u64;
    // Keep room for two resident files after reclaim; admitting one more
    // file_len requires deleting eight oldest files from one snapshot.
    let max_bytes = file_len.saturating_mul(3);
    let settings = spool_settings(temp.path(), max_bytes);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let mut planted = Vec::new();
    for index in 0..file_count {
        let path = day.join(owned_data_name(&format!(
            "000000000000000000000000{index:02}"
        )));
        fs::write(&path, vec![b'x'; file_len as usize]).unwrap();
        planted.push(path);
    }
    let before = spool.scan_stats_for_tests().unwrap();
    assert_eq!(before.files, file_count);
    assert_eq!(before.bytes, file_len.saturating_mul(file_count));

    let report = spool
        .evict_until_can_admit_for_tests(file_len)
        .expect("multi-file reclaim must succeed from one inventory");
    assert_eq!(
        report,
        QuotaEvictionReport {
            inventory_passes: 1,
            files_inventoried: file_count,
            bytes_before: file_len.saturating_mul(file_count),
            files_deleted: 8,
            bytes_freed: file_len.saturating_mul(8),
        },
        "eviction must inventory/sort once and delete enough files in that pass"
    );

    for (index, path) in planted.iter().enumerate() {
        if index < 8 {
            assert!(
                !path.exists(),
                "oldest planted file {index} must be reclaimed"
            );
        } else {
            assert!(
                path.exists(),
                "newest planted file {index} must be retained"
            );
        }
    }
    let after = spool.scan_stats_for_tests().unwrap();
    assert_eq!(after.files, 2);
    assert_eq!(after.bytes, file_len.saturating_mul(2));
    assert!(
        after.bytes.saturating_add(file_len) <= max_bytes,
        "remaining owned bytes must leave room for the incoming batch"
    );
}

#[test]
fn quota_eviction_large_file_count_still_uses_one_planning_pass() {
    let temp = tempfile::tempdir().unwrap();
    let file_len = 32u64;
    // Large enough to prove reclaim work is not O(K) inventory passes, small
    // enough for deterministic CI unit coverage (not a local benchmark).
    let file_count = 1_024u64;
    let max_bytes = file_len.saturating_mul(4);
    // remaining + incoming <= max_bytes => remaining <= 3 * file_len.
    let retain_after = 3u64;
    let expected_deleted = file_count.saturating_sub(retain_after);
    let settings = spool_settings(temp.path(), max_bytes);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    for index in 0..file_count {
        let path = day.join(owned_data_name(&format!(
            "01ARZ3NDEKTSV4RRFFQ69G{index:05}"
        )));
        fs::write(&path, vec![b'y'; file_len as usize]).unwrap();
    }

    let report = spool
        .evict_until_can_admit_for_tests(file_len)
        .expect("large spool reclaim must succeed");
    assert_eq!(
        report.inventory_passes, 1,
        "large file-count eviction must still be one inventory/sort planning pass"
    );
    assert_eq!(report.files_inventoried, file_count);
    assert_eq!(report.bytes_before, file_len.saturating_mul(file_count));
    assert_eq!(report.files_deleted, expected_deleted);
    assert_eq!(
        report.bytes_freed,
        file_len.saturating_mul(expected_deleted)
    );

    let after = spool.scan_stats_for_tests().unwrap();
    assert_eq!(after.files, retain_after);
    assert_eq!(after.bytes, file_len.saturating_mul(retain_after));
    assert!(
        after.bytes.saturating_add(file_len) <= max_bytes,
        "post-eviction usage must admit the planned incoming batch"
    );
}

/// Lexicographically ordered owned data-file name for quota-eviction fixtures.
fn planted_spool_name(index: u64) -> String {
    owned_data_name(&format!("000000000000000000000000{index:02}"))
}

/// Clears the process-global spool write hook even if the test panics.
struct ClearSpoolWriteHookGuard;

impl Drop for ClearSpoolWriteHookGuard {
    fn drop(&mut self) {
        set_spool_write_hook_for_tests(None);
    }
}

/// Deterministically parks the first quota admission while publishing when a
/// second independent manager has reached the namespace-lock boundary.
struct SharedQuotaRaceGate {
    root: std::path::PathBuf,
    lock_attempts: Mutex<usize>,
    lock_attempts_cv: Condvar,
    first_admission_parked: Mutex<bool>,
    first_admission_cv: Condvar,
    release: Mutex<bool>,
    release_cv: Condvar,
    admission_claimed: AtomicBool,
}

impl SharedQuotaRaceGate {
    fn new(root: std::path::PathBuf) -> Arc<Self> {
        Arc::new(Self {
            root,
            lock_attempts: Mutex::new(0),
            lock_attempts_cv: Condvar::new(),
            first_admission_parked: Mutex::new(false),
            first_admission_cv: Condvar::new(),
            release: Mutex::new(false),
            release_cv: Condvar::new(),
            admission_claimed: AtomicBool::new(false),
        })
    }

    fn observe(&self, point: SpoolWriteHookPoint, root: &Path) {
        if root != self.root.as_path() {
            return;
        }
        match point {
            SpoolWriteHookPoint::BeforeNamespaceLock => {
                let mut attempts = self.lock_attempts.lock().expect("lock-attempt gate");
                *attempts = attempts.saturating_add(1);
                self.lock_attempts_cv.notify_all();
            }
            SpoolWriteHookPoint::QuotaAdmissionReady
                if !self.admission_claimed.swap(true, Ordering::SeqCst) =>
            {
                {
                    let mut parked = self
                        .first_admission_parked
                        .lock()
                        .expect("admission parked gate");
                    *parked = true;
                    self.first_admission_cv.notify_all();
                }
                let mut released = self.release.lock().expect("admission release gate");
                while !*released {
                    released = self
                        .release_cv
                        .wait(released)
                        .expect("admission release wait");
                }
            }
            _ => {}
        }
    }

    fn wait_for_first_admission(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut parked = self
            .first_admission_parked
            .lock()
            .expect("admission parked gate");
        while !*parked {
            let now = Instant::now();
            assert!(now < deadline, "first quota admission did not park");
            let (next, timeout) = self
                .first_admission_cv
                .wait_timeout(parked, deadline.saturating_duration_since(now))
                .expect("admission parked wait");
            parked = next;
            assert!(
                !timeout.timed_out() || *parked,
                "first quota admission timed out"
            );
        }
    }

    fn wait_for_lock_attempts(&self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut attempts = self.lock_attempts.lock().expect("lock-attempt gate");
        while *attempts < expected {
            let now = Instant::now();
            assert!(
                now < deadline,
                "namespace lock attempts did not reach {expected}; observed {attempts}"
            );
            let (next, timeout) = self
                .lock_attempts_cv
                .wait_timeout(attempts, deadline.saturating_duration_since(now))
                .expect("lock-attempt wait");
            attempts = next;
            assert!(
                !timeout.timed_out() || *attempts >= expected,
                "namespace lock attempt wait timed out"
            );
        }
    }

    fn release(&self) {
        let mut release = self.release.lock().expect("admission release gate");
        *release = true;
        self.release_cv.notify_all();
    }
}

struct ClearSharedQuotaRaceHook {
    gate: Arc<SharedQuotaRaceGate>,
}

impl Drop for ClearSharedQuotaRaceHook {
    fn drop(&mut self) {
        self.gate.release();
        set_spool_write_hook_for_tests(None);
    }
}

#[cfg(unix)]
#[test]
fn replaced_namespace_coordination_inode_refuses_spool_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let lock = spool.namespace_root_for_tests().join(".spool-quota.lock");
    let displaced = spool
        .namespace_root_for_tests()
        .join("displaced-quota-lock");
    fs::rename(&lock, &displaced).unwrap();
    fs::write(&lock, b"").unwrap();

    let error = spool
        .write_events(&[sample_event("replaced-quota-lock")])
        .err()
        .unwrap_or_else(|| panic!("a replaced coordination inode must fail closed"));

    assert!(error.contains("coordination"), "unexpected error: {error}");
    assert_eq!(spool.scan_stats_for_tests().unwrap(), SpoolStats::default());
}

#[cfg(unix)]
#[test]
fn hard_linked_namespace_coordination_inode_refuses_spool_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let lock = spool.namespace_root_for_tests().join(".spool-quota.lock");
    let alias = spool.namespace_root_for_tests().join("quota-lock-alias");
    fs::hard_link(&lock, &alias).unwrap();

    let error = spool
        .write_events(&[sample_event("hard-linked-quota-lock")])
        .err()
        .unwrap_or_else(|| panic!("a hard-linked coordination inode must fail closed"));

    assert!(error.contains("hard link"), "unexpected error: {error}");
    assert_eq!(spool.scan_stats_for_tests().unwrap(), SpoolStats::default());
}

#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn independent_managers_cannot_over_admit_ordinary_spool_writes() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("shared-quota-ordinary");
    let encoded_len = serialize_json_each_row(std::slice::from_ref(&event))
        .unwrap()
        .len() as u64;
    let settings = spool_settings(temp.path(), encoded_len);
    let ceiling = leaked_chargeback_test_ceiling(16 * 1024 * 1024);
    let first = Arc::new(
        SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
            settings.clone(),
            &test_owner_spec("node-a"),
            101,
            SpoolFsFault::None,
            0,
            3_600,
            ceiling,
        )
        .unwrap(),
    );
    let second = Arc::new(
        SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
            settings,
            &test_owner_spec("node-a"),
            102,
            SpoolFsFault::None,
            0,
            3_600,
            ceiling,
        )
        .unwrap(),
    );
    let gate = SharedQuotaRaceGate::new(first.namespace_root_for_tests().to_path_buf());
    let _clear = ClearSharedQuotaRaceHook {
        gate: Arc::clone(&gate),
    };
    let hook_gate = Arc::clone(&gate);
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, root| {
        hook_gate.observe(point, root);
    })));

    let first_manager = Arc::clone(&first);
    let first_event = event.clone();
    let first_writer = thread::spawn(move || first_manager.write_events(&[first_event]));
    gate.wait_for_first_admission();

    let second_manager = Arc::clone(&second);
    let second_writer = thread::spawn(move || second_manager.write_events(&[event]));
    gate.wait_for_lock_attempts(2);
    gate.release();

    first_writer.join().expect("first writer thread").unwrap();
    second_writer.join().expect("second writer thread").unwrap();
    let stats = first.scan_stats_for_tests().unwrap();
    assert_eq!(
        stats.files, 1,
        "the second admission must evict, not overlap"
    );
    assert!(
        stats.bytes <= encoded_len,
        "shared namespace exceeded quota: {stats:?}"
    );
    assert_eq!(ceiling.used(), 0);
}

#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn independent_managers_cannot_over_admit_streamed_dead_letter_appends() {
    let temp = tempfile::tempdir().unwrap();
    let row = br#"{"event_id":"shared-quota-dead-letter"}"#.to_vec();
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes.saturating_mul(3);
    let settings = spool_settings(temp.path(), max_bytes);
    let ceiling = leaked_chargeback_test_ceiling(16 * 1024 * 1024);
    let first = Arc::new(
        SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
            settings.clone(),
            &test_owner_spec("node-a"),
            201,
            SpoolFsFault::None,
            0,
            3_600,
            ceiling,
        )
        .unwrap(),
    );
    let second = Arc::new(
        SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
            settings,
            &test_owner_spec("node-a"),
            202,
            SpoolFsFault::None,
            0,
            3_600,
            ceiling,
        )
        .unwrap(),
    );
    let day = first.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source_a = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FD1"));
    let source_b = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FD2"));
    fs::write(&source_a, &row).unwrap();
    fs::write(&source_b, &row).unwrap();
    let claim_a = first
        .hold_replay_claim_for_tests(&source_a)
        .unwrap()
        .unwrap();
    let claim_b = second
        .hold_replay_claim_for_tests(&source_b)
        .unwrap()
        .unwrap();
    let claim_a_path = claim_a.claim_path_for_tests().to_path_buf();
    let claim_b_path = claim_b.claim_path_for_tests().to_path_buf();

    let gate = SharedQuotaRaceGate::new(first.namespace_root_for_tests().to_path_buf());
    let _clear = ClearSharedQuotaRaceHook {
        gate: Arc::clone(&gate),
    };
    let hook_gate = Arc::clone(&gate);
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, root| {
        hook_gate.observe(point, root);
    })));

    let first_manager = Arc::clone(&first);
    let first_row = row.clone();
    let first_append = thread::spawn(move || {
        publish_dead_letter_payload_for_tests(&first_manager, &claim_a_path, &first_row)
    });
    gate.wait_for_first_admission();

    let second_manager = Arc::clone(&second);
    let second_append = thread::spawn(move || {
        publish_dead_letter_payload_for_tests(&second_manager, &claim_b_path, &row)
    });
    // First helper acquires once to create its temp and again for the parked
    // append; the second helper's create is the third lock attempt.
    gate.wait_for_lock_attempts(3);
    gate.release();

    let first_result = first_append.join().expect("first append thread");
    let second_result = second_append.join().expect("second append thread");
    assert!(
        first_result.is_ok(),
        "first append failed: {first_result:?}"
    );
    let error = second_result
        .err()
        .unwrap_or_else(|| panic!("second protected append must fail closed"));
    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "{error}"
    );
    assert!(claim_a.claim_path_for_tests().exists());
    assert!(claim_b.claim_path_for_tests().exists());
    let stats = first.scan_stats_for_tests().unwrap();
    assert_eq!(
        stats.files, 3,
        "two claims plus one dead-letter payload remain"
    );
    assert!(
        stats.bytes <= max_bytes,
        "streamed append exceeded quota: {stats:?}"
    );
    assert_eq!(ceiling.used(), 0);
}

/// Clears the process-global spool-walk seam, including on a panic path.
struct ClearSpoolWalkHook;

impl Drop for ClearSpoolWalkHook {
    fn drop(&mut self) {
        set_spool_walk_hook_for_tests(None);
    }
}

/// A peer writer's atomic-write temp vanishes between the bounded walk's
/// `read_dir` enumeration and its per-entry `lstat` probe.
///
/// Two `SpoolManager` generations sharing one namespace is a supported
/// topology, so an ordinary peer finalize, claim restore, or post-refusal
/// rollback can unlink an enumerated `*.write-<tag>-<gen>.tmp` inside that
/// two-syscall window. The walk must skip the vanished name: issue #4604 saw
/// exactly this abort an unrelated writer's quota admission with
/// `failed to lstat spool path '...write-...tmp'`. `lstat` never follows the
/// final component, so `NotFound` cannot be a dangling symlink being laundered
/// into a skip.
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn spool_walk_skips_a_temp_a_peer_unlinks_between_enumeration_and_probe() {
    let temp = tempfile::tempdir().unwrap();
    let manager = SpoolManager::for_tests_with_owner(
        spool_settings(temp.path(), 1 << 20),
        &test_owner_spec("node-a"),
        301,
    )
    .unwrap();
    let day = manager.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let durable = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FD1"));
    fs::write(&durable, b"{}\n").unwrap();
    let peer_final = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FD2"));
    let peer_temp = manager.write_temp_path_for_tests(&peer_final).unwrap();
    fs::write(&peer_temp, b"{}\n").unwrap();

    let target = peer_temp.clone();
    let races = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&races);
    let _clear = ClearSpoolWalkHook;
    set_spool_walk_hook_for_tests(Some(Arc::new(move |point, path| {
        // The slot is process-global, so ignore every entry outside this test's
        // own spool tree.
        if point == SpoolWalkHookPoint::BeforeEntryProbe && path == target.as_path() {
            let _ = fs::remove_file(path);
            observed.fetch_add(1, Ordering::SeqCst);
        }
    })));

    let stats = manager
        .scan_stats_for_tests()
        .expect("a peer's vanished temp must not fail the inventory walk");

    assert!(
        races.load(Ordering::SeqCst) >= 1,
        "the enumerate/probe window never opened"
    );
    assert!(!peer_temp.exists());
    assert_eq!(
        stats.files, 1,
        "only the surviving durable record is counted: {stats:?}"
    );
}

/// A probe failure that is NOT "the name vanished" must still refuse the walk:
/// the `NotFound` skip is the only tolerated outcome, so an unreadable entry
/// keeps the "unreadable temp is protected" rule intact for a live peer write.
///
/// The hook makes the day directory unsearchable right before the probe, so
/// `lstat` on the enumerated child fails with `EACCES` rather than `ENOENT`.
/// Directory modes are not enforced for root, so the case is skipped there.
#[cfg(unix)]
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn spool_walk_refuses_a_probe_that_fails_for_a_reason_other_than_not_found() {
    use std::os::unix::fs::PermissionsExt;

    // SAFETY: `geteuid` has no preconditions and only reads process state.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: directory modes are not enforced for root");
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let manager = SpoolManager::for_tests_with_owner(
        spool_settings(temp.path(), 1 << 20),
        &test_owner_spec("node-a"),
        302,
    )
    .unwrap();
    let day = manager.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let durable = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FD1"));
    fs::write(&durable, b"{}\n").unwrap();

    /// Restores the day directory's mode even if the assertions panic.
    struct RestoreMode(std::path::PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = RestoreMode(day.clone());

    let target = durable.clone();
    let locked_dir = day.clone();
    let observed = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&observed);
    let _clear = ClearSpoolWalkHook;
    set_spool_walk_hook_for_tests(Some(Arc::new(move |point, path| {
        if point == SpoolWalkHookPoint::BeforeEntryProbe && path == target.as_path() {
            // Search permission on the parent is what `lstat` of a child needs.
            let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000));
            hits.fetch_add(1, Ordering::SeqCst);
        }
    })));

    let error = manager
        .scan_stats_for_tests()
        .err()
        .unwrap_or_else(|| panic!("an EACCES probe must refuse the walk, not be skipped"));
    fs::set_permissions(&day, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        observed.load(Ordering::SeqCst) >= 1,
        "the enumerate/probe window never opened"
    );
    assert!(
        error.contains("failed to lstat spool path"),
        "unexpected walk error: {error}"
    );
    assert!(durable.exists(), "the entry itself was never touched");
}

/// A peer sharing the volume removes a selected candidate and replaces it with
/// files the stale snapshot never saw.
///
/// Crediting the vanished candidate's snapshot size would let admission stop
/// early with the peer's replacement bytes unaccounted, leaving on-disk usage
/// above `spool.max_bytes`. The eviction must instead refresh the inventory and
/// keep reclaiming until the *observed* tree leaves room.
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn quota_eviction_refreshes_inventory_when_a_candidate_disappears() {
    let temp = tempfile::tempdir().unwrap();
    let file_len = 64u64;
    let file_count = 10u64;
    let max_bytes = file_len.saturating_mul(3);
    let settings = spool_settings(temp.path(), max_bytes);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let mut planted = Vec::new();
    for index in 0..file_count {
        let path = day.join(planted_spool_name(index));
        fs::write(&path, vec![b'x'; file_len as usize]).unwrap();
        planted.push(path);
    }
    // Sort after every planted name, so the peer replacements are the newest
    // entries and are only reclaimed after the originals.
    let peers: Vec<_> = [50u64, 51u64]
        .into_iter()
        .map(|index| day.join(planted_spool_name(index)))
        .collect();

    let _clear_hook = ClearSpoolWriteHookGuard;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_hook = Arc::clone(&calls);
    let vanishing = planted[0].clone();
    let peers_for_hook = peers.clone();
    let hook_root = spool.namespace_root_for_tests().to_path_buf();
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        if point != SpoolWriteHookPoint::QuotaInventoryTaken {
            return;
        }
        // The hook slot is process-global and the test binary runs in parallel:
        // a concurrent test's eviction must not consume this test's one-shot
        // mutation or inflate its pass accounting.
        if namespace_root != hook_root.as_path() {
            return;
        }
        if calls_for_hook.fetch_add(1, Ordering::SeqCst) != 0 {
            return;
        }
        // The first snapshot is already taken: unlink the oldest candidate and
        // add two files that snapshot can never account for.
        fs::remove_file(&vanishing).expect("peer removes the selected candidate");
        for peer in &peers_for_hook {
            fs::write(peer, vec![b'p'; file_len as usize]).expect("peer writes a replacement");
        }
    })));

    let report = spool
        .evict_until_can_admit_for_tests(file_len)
        .expect("eviction must refresh and succeed rather than fail closed");
    set_spool_write_hook_for_tests(None);

    assert_eq!(
        report,
        QuotaEvictionReport {
            // One stale pass plus the refreshed pass that actually decides.
            inventory_passes: 2,
            // 10 in the stale snapshot, then 9 survivors + 2 peer replacements.
            files_inventoried: 21,
            bytes_before: file_len.saturating_mul(file_count),
            // Only files this call actually unlinked; the vanished candidate is
            // never counted as reclaimed work.
            files_deleted: 9,
            bytes_freed: file_len.saturating_mul(9),
        },
        "a disappearing candidate must force a refreshed inventory, not a stale byte credit"
    );

    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "exactly the stale pass and the refreshed pass may plan deletions"
    );
    for path in &planted {
        assert!(!path.exists(), "every original must be reclaimed or gone");
    }
    for peer in &peers {
        assert!(
            peer.exists(),
            "newest peer replacements must be retained, not over-evicted"
        );
    }
    let after = spool.scan_stats_for_tests().unwrap();
    assert_eq!(after.files, 2);
    assert_eq!(after.bytes, file_len.saturating_mul(2));
    assert_eq!(
        after.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path()))
    );
    // The load-bearing invariant: crediting the vanished candidate would have
    // stopped eviction with 4 files (256 bytes) resident and admitted anyway.
    assert!(
        after.bytes.saturating_add(file_len) <= max_bytes,
        "admission must never leave on-disk owned usage above spool.max_bytes"
    );
}

/// A namespace that keeps mutating under eviction must fail closed rather than
/// admit on numbers no pass ever observed as consistent.
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn quota_eviction_fails_closed_when_the_inventory_never_stabilizes() {
    let temp = tempfile::tempdir().unwrap();
    let file_len = 64u64;
    let file_count = 10u64;
    let max_bytes = file_len.saturating_mul(3);
    let settings = spool_settings(temp.path(), max_bytes);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let mut planted = Vec::new();
    for index in 0..file_count {
        let path = day.join(planted_spool_name(index));
        fs::write(&path, vec![b'x'; file_len as usize]).unwrap();
        planted.push(path);
    }

    let _clear_hook = ClearSpoolWriteHookGuard;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_hook = Arc::clone(&calls);
    let day_for_hook = day.clone();
    let hook_root = spool.namespace_root_for_tests().to_path_buf();
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        if point != SpoolWriteHookPoint::QuotaInventoryTaken {
            return;
        }
        // The hook slot is process-global and the test binary runs in parallel:
        // a concurrent test's eviction must not advance this test's generation
        // counter, which is what bounds the asserted pass budget.
        if namespace_root != hook_root.as_path() {
            return;
        }
        // Replace the whole observed generation on every pass. Deleting a
        // guessed planted filename was ordering-sensitive: if that path was
        // not the next eviction candidate, the old fixture could shrink below
        // the quota and legitimately admit instead of exercising the bounded
        // stale-inventory refusal.
        let generation = calls_for_hook.fetch_add(1, Ordering::SeqCst) as u64;
        for entry in fs::read_dir(&day_for_hook).expect("peer inventories current generation") {
            let path = entry.expect("peer reads generation entry").path();
            if path.is_file() {
                fs::remove_file(path).expect("peer replaces current generation");
            }
        }
        let replacement_base = 1_000u64.saturating_add(generation.saturating_mul(file_count));
        for offset in 0..file_count {
            let path =
                day_for_hook.join(planted_spool_name(replacement_base.saturating_add(offset)));
            fs::write(path, vec![b'x'; file_len as usize])
                .expect("peer writes replacement generation");
        }
    })));

    let error = spool
        .evict_until_can_admit_for_tests(file_len)
        .err()
        .unwrap_or_else(|| panic!("a perpetually mutating namespace must refuse admission"));
    set_spool_write_hook_for_tests(None);

    assert!(
        error.contains("spool changed concurrently during 8 quota inventory passes"),
        "refusal must name the bounded pass budget: {error}"
    );
    assert!(
        error.contains("refusing to admit encoded batch (64 bytes)"),
        "refusal must name the batch it declined: {error}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        8,
        "refresh must be bounded at 8 inventory passes, not unbounded"
    );
    // Eviction itself unlinked nothing from any snapshot: it broke to refresh
    // on every pass and then declined. The peer's final complete generation
    // remains, so capacity never happened to fall below the quota mid-test.
    for path in &planted {
        assert!(
            !path.exists(),
            "the peer must replace the planted generation"
        );
    }
    let after = spool.scan_stats_for_tests().unwrap();
    assert_eq!(after.files, file_count);
    assert_eq!(after.bytes, file_len.saturating_mul(file_count));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_spool_writes_do_not_fail_during_eviction() {
    let temp = tempfile::tempdir().unwrap();
    let probe = sample_event("evt-00");
    let encoded_len = encoded_event_len(&probe, SpoolCompression::None);
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = Arc::new(SpoolManager::for_tests(settings, "node-a").unwrap());
    let mut handles = Vec::new();
    for idx in 0..24 {
        let spool = Arc::clone(&spool);
        handles.push(tokio::task::spawn_blocking(move || {
            spool.write_events(&[sample_event(&format!("evt-{idx:02}"))])
        }));
    }

    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, encoded_len);
    assert_eq!(
        stats.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        "status bytes must match on-disk owned usage after concurrent writes"
    );
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn prometheus_counts_quarantined_owned_spool_bytes() {
    let preparation_baseline = prometheus_counter(
        &render_prometheus(),
        "chargeback_sink_spool_prepare_failures_total",
    );
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    let corrupt_bytes = 256u64;
    let byte_line = format!("chargeback_sink_spool_bytes {corrupt_bytes}\n");

    // ACTIVE_SINKS is process-global; retry briefly if a parallel sink test races
    // the published runtime between construction and scrape.
    let mut matched_prom = None;
    let mut held_plugin = None;
    for _ in 0..20 {
        let plugin =
            ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
        plugin.start_background_tasks().expect("chargeback start");
        plugin.commit_background_tasks();
        // Committed spool preparation is intentionally asynchronous: the
        // replayer wakes on the publication gate and creates/probes live
        // storage on its first tick. Validation and pre-commit staging must
        // not create this directory.
        let mut namespace_root = None;
        for _ in 0..200 {
            namespace_root = find_spool_namespace_root(temp.path());
            if namespace_root.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let namespace_root = namespace_root
            .expect("committed spool should create a managed namespace with spool.meta.json");
        let day = namespace_root.join("20260524");
        fs::create_dir_all(&day).unwrap();
        let corrupt = day.join("00000000000000000000000000.ndjson.corrupt");
        fs::write(&corrupt, vec![0u8; corrupt_bytes as usize]).unwrap();

        // Planted files sit outside the writer path; a bounded worker reconcile
        // (or this test seam) publishes them into the maintained gauges that
        // status/Prometheus scrapes read without walking the tree.
        reconcile_active_spool_usage_for_tests();

        let prom = render_prometheus();
        if prom.contains(&byte_line) {
            matched_prom = Some(prom);
            held_plugin = Some(plugin);
            break;
        }
        drop(plugin);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let prom = matched_prom.expect(
        "ACTIVE_SINKS never observed this sink's quarantined owned bytes in prometheus output",
    );
    assert!(
        prom.contains(
            "# HELP chargeback_sink_spool_bytes Chargeback sink on-disk owned spool bytes (active, temp, in-flight claim, corrupt, and dead-lettered files)."
        ),
        "prometheus HELP must describe the owned-byte ceiling contract"
    );
    assert!(
        prom.contains(
            "# HELP chargeback_sink_spool_files Chargeback sink on-disk owned spool file count (active, temp, in-flight claim, corrupt, and dead-lettered files)."
        ),
        "prometheus HELP must describe owned file accounting"
    );
    assert!(
        prom.contains("chargeback_sink_spool_files 1\n"),
        "prometheus must count quarantined files toward spool.files; got:\n{prom}"
    );
    assert!(
        prom.contains("chargeback_sink_spool_available 1\n"),
        "prepared committed spool must report available; got:\n{prom}"
    );
    assert_eq!(
        prometheus_counter(&prom, "chargeback_sink_spool_prepare_failures_total"),
        preparation_baseline,
        "healthy committed spool must add no preparation failures"
    );
    assert_eq!(
        disk_owned_bytes(temp.path()),
        corrupt_bytes,
        "on-disk owned usage must include the planted .corrupt file"
    );
    drop(held_plugin);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn committed_unusable_spool_latches_status_and_metric_failure() {
    let temp = tempfile::tempdir().unwrap();
    let blocked = temp.path().join("not-a-directory");
    fs::write(&blocked, b"file blocks spool directory creation").unwrap();
    let config = valid_config(&blocked);
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();

    plugin
        .start_background_tasks()
        .expect("stage chargeback sink");
    plugin.commit_background_tasks();

    let mut status = Value::Null;
    for _ in 0..200 {
        status = serde_json::from_str(&render_status_json()).expect("status json");
        if status["instances"][0]["spool"]["prepare_failures_total"]
            .as_u64()
            .is_some_and(|failures| failures > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(status["enabled"], true);
    assert_eq!(status["instance_count"], 1);
    assert_eq!(status["instances"][0]["spool"]["enabled"], true);
    assert_eq!(status["instances"][0]["spool"]["available"], false);
    assert!(
        status["instances"][0]["spool"]["prepare_failures_total"]
            .as_u64()
            .is_some_and(|failures| failures > 0),
        "committed unusable spool must retain operational failure evidence: {status}"
    );
    assert_eq!(status["totals"]["spool"]["available"], false);
    assert!(
        status["totals"]["spool"]["prepare_failures_total"]
            .as_u64()
            .is_some_and(|failures| failures > 0)
    );

    let prometheus = render_prometheus();
    assert!(prometheus.contains("chargeback_sink_spool_available 0\n"));
    let failures = prometheus
        .lines()
        .find_map(|line| {
            line.strip_prefix("chargeback_sink_spool_prepare_failures_total ")
                .and_then(|value| value.parse::<u64>().ok())
        })
        .unwrap_or(0);
    assert!(
        failures > 0,
        "missing persistent failure counter:\n{prometheus}"
    );
}

#[cfg(unix)]
#[test]
fn spool_reconcile_fails_closed_when_stale_tmp_cannot_be_removed() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let day = default_test_namespace_root(temp.path()).join("20260524");
    fs::create_dir_all(&day).unwrap();
    let stale_tmp = day.join(FOREIGN_PROCESS_STALE_TEMP);
    fs::write(&stale_tmp, vec![0u8; 128]).unwrap();

    // Remove directory write bits so unlink of the planted temp fails. Startup
    // must fail closed rather than ignore an undeletable owned temp.
    let mut perms = fs::metadata(&day).unwrap().permissions();
    perms.set_mode(0o555);
    fs::set_permissions(&day, perms).unwrap();

    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 1024 * 1024,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let err = match SpoolManager::for_tests(settings, "node-a") {
        Ok(_) => panic!("undeletable stale tmp must fail spool startup"),
        Err(err) => err,
    };
    assert!(
        err.contains("failed to remove stale spool temp file"),
        "unexpected error: {err}"
    );
    assert!(
        stale_tmp.exists(),
        "fail-closed reconcile must leave the undeletable temp in place"
    );

    // Restore writability so TempDir cleanup can succeed.
    let mut perms = fs::metadata(&day).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&day, perms).unwrap();
}

#[test]
fn failed_atomic_spool_write_removes_tmp_and_does_not_publish() {
    let temp = tempfile::tempdir().unwrap();
    let final_path = temp.path().join("batch.ndjson");
    let tmp_path = temp.path().join("batch.ndjson.tmp");
    // Block rename so the write path reaches the error-cleanup branch after the
    // temp body has already been created.
    fs::create_dir(&final_path).unwrap();

    let err = write_private_file_atomically_for_tests(
        &tmp_path,
        &final_path,
        b"{\"ok\":true}\n",
        SpoolFinalOwnership::Unique,
    )
    .err()
    .unwrap_or_else(|| panic!("rename onto a directory must fail the atomic publish"));
    assert!(
        err.contains("failed to rename spool temp file"),
        "unexpected error: {err}"
    );
    assert!(
        !tmp_path.exists(),
        "failed atomic write must delete the leftover *.tmp so it cannot evade quota"
    );
    assert!(
        final_path.is_dir(),
        "failed publish must not replace the blocking path with a data file"
    );
}

#[tokio::test]
async fn replay_quarantines_corrupt_spool_file_and_continues() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 1024 * 1024,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let corrupt_dir = default_test_namespace_root(temp.path()).join("20260524");
    fs::create_dir_all(&corrupt_dir).unwrap();
    let corrupt_name = owned_data_name("00000000000000000000000000");
    let corrupt = corrupt_dir.join(&corrupt_name);
    fs::write(&corrupt, [0xff, 0xfe, 0xfd]).unwrap();
    let valid = spool.write_events(&[sample_event("evt-good")]).unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert!(
        !valid.exists(),
        "valid spool file should replay and be removed"
    );
    assert!(
        corrupt
            .with_file_name(format!("{corrupt_name}.corrupt"))
            .exists(),
        "corrupt spool file should be quarantined under its durable data name"
    );
    let requests = wait_for_requests(&server, 1).await;
    assert_eq!(requests.len(), 1);
    let body = String::from_utf8(requests[0].body.clone()).unwrap();
    assert!(body.contains("evt-good"));
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn websocket_disconnect_exports_bandwidth_charge() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();
    assert!(plugin.requires_ws_disconnect_hooks());

    plugin
        .on_ws_disconnect(&WsDisconnectContext {
            namespace: "ferrum".to_string(),
            proxy_id: "ws-proxy".to_string(),
            proxy_lifecycle_generation: None,
            proxy_name: Some("WS Proxy".to_string()),
            client_ip: "127.0.0.1".to_string(),
            backend_target: "http://127.0.0.1:9000/ws".to_string(),
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port: 8000,
            duration_ms: 10.0,
            frames_client_to_backend: 1,
            frames_backend_to_client: 1,
            bytes_client_to_backend: 300,
            bytes_backend_to_client: 400,
            timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
            timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
            direction: None,
            io_side: None,
            error_class: None,
            consumer_username: Some("alice".to_string()),
            principal_origin: Some(
                ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer,
            ),
            auth_method: None,
            connection_id: 0,
            metadata: Default::default(),
        })
        .await;

    let requests = wait_for_requests(&server, 1).await;
    let body: Value = requests[0].body_json().unwrap();
    assert_eq!(body["protocol"], "ws");
    assert_eq!(body["bytes_sent"], 300);
    assert_eq!(body["bytes_received"], 400);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn connect_method_is_not_classified_as_websocket() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    plugin.start_background_tasks().expect("chargeback start");

    plugin.commit_background_tasks();
    plugin
        .log(&TransactionSummary {
            namespace: "ferrum".to_string(),
            consumer_username: Some("alice".to_string()),
            principal_origin: Some(
                ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer,
            ),
            http_method: "CONNECT".to_string(),
            proxy_id: Some("proxy-a".to_string()),
            proxy_name: Some("Proxy A".to_string()),
            response_status_code: 200,
            bytes_sent: 10,
            bytes_received: 20,
            grpc_request_messages: 0,
            grpc_response_messages: 0,
            ..TransactionSummary::default()
        })
        .await;

    let requests = wait_for_requests(&server, 1).await;
    let body: Value = requests[0].body_json().unwrap();
    assert_eq!(body["protocol"], "http");
    assert_eq!(body["status_code"], 200);
    assert_eq!(body["http_status_code"], 200);
    assert!(body.get("grpc_status").is_none());
}

#[test]
fn snapshot_cleanup_removes_idle_entries_and_last_emitted() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        ChargeComputation {
            call_count: 1,
            charge_call: 0.01,
            bytes_sent: 10,
            bytes_received: 20,
            charge_bytes_sent: 0.01,
            charge_bytes_received: 0.02,
            charge_total: 0.04,
        },
    );
    assert_eq!(
        accumulator
            .compute_deltas(&config, "node-a", 100, "snap-1")
            .unwrap()
            .len(),
        1
    );

    assert_eq!(accumulator.cleanup_stale_for_tests(0), 1);
    assert!(
        accumulator
            .compute_deltas(&config, "node-a", 200, "snap-2")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn snapshot_cleanup_preserves_unrelated_key_and_new_generation_baseline() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    accumulator.record_for_test(
        "ferrum", "alice", "proxy-a", "Payments", 200, "http", charge,
    );
    accumulator.record_for_test("ferrum", "bob", "proxy-b", "Billing", 200, "http", charge);
    assert_eq!(
        accumulator
            .compute_deltas(&config, "node-a", 100, "snap-1")
            .unwrap()
            .len(),
        2
    );

    // Evict both idle identities, then re-record only alice. Cleanup of the
    // old alice generation must not strip bob's already-removed baseline in a
    // way that breaks alice's fresh generation, and alice must emit a full
    // restart total (not a residual against an orphaned baseline).
    assert_eq!(accumulator.cleanup_stale_for_tests(0), 2);

    accumulator.record_for_test(
        "ferrum", "alice", "proxy-a", "Payments", 200, "http", charge,
    );
    let restarted = accumulator
        .compute_deltas(&config, "node-a", 200, "snap-2")
        .unwrap();
    assert_eq!(restarted.len(), 1);
    assert_eq!(restarted[0].consumer_id, "alice");
    assert_eq!(restarted[0].call_count, 1);
}

#[test]
fn snapshot_record_emit_cleanup_stress_around_ttl_boundary() {
    let config = Arc::new(snapshot_test_config());
    let accumulator = Arc::new(SnapshotAccumulator::new());
    let stop = Arc::new(AtomicBool::new(false));
    let emitted_calls = Arc::new(AtomicU64::new(0));
    let recorded_calls = Arc::new(AtomicU64::new(0));
    let emitter_iterations = Arc::new(AtomicU64::new(0));
    let cleaner_iterations = Arc::new(AtomicU64::new(0));
    let start = Arc::new(Barrier::new(4));

    let record_acc = Arc::clone(&accumulator);
    let record_stop = Arc::clone(&stop);
    let record_start = Arc::clone(&start);
    let record_calls = Arc::clone(&recorded_calls);
    let recorder = thread::spawn(move || {
        record_start.wait();
        let mut i = 0u64;
        while !record_stop.load(Ordering::Relaxed) {
            let consumer = if i.is_multiple_of(2) { "alice" } else { "bob" };
            record_acc.record_for_test(
                "ferrum",
                consumer,
                "proxy-a",
                "Payments",
                200,
                "http",
                unit_call_charge(0.01),
            );
            record_calls.fetch_add(1, Ordering::Relaxed);
            i = i.wrapping_add(1);
        }
    });

    let emit_acc = Arc::clone(&accumulator);
    let emit_cfg = Arc::clone(&config);
    let emit_stop = Arc::clone(&stop);
    let emit_start = Arc::clone(&start);
    let emit_calls = Arc::clone(&emitted_calls);
    let emit_iterations = Arc::clone(&emitter_iterations);
    let emitter = thread::spawn(move || {
        emit_start.wait();
        let mut snap = 0u64;
        while !emit_stop.load(Ordering::Relaxed) {
            snap += 1;
            let events = emit_acc
                .compute_deltas(&emit_cfg, "node-a", snap as i64, &format!("stress-{snap}"))
                .expect("delta arithmetic must stay finite under stress");
            let calls: u64 = events.iter().map(|event| event.call_count).sum();
            emit_calls.fetch_add(calls, Ordering::Relaxed);
            emit_iterations.fetch_add(1, Ordering::Relaxed);
        }
    });

    let cleanup_acc = Arc::clone(&accumulator);
    let cleanup_stop = Arc::clone(&stop);
    let cleanup_start = Arc::clone(&start);
    let cleanup_iterations = Arc::clone(&cleaner_iterations);
    let cleaner = thread::spawn(move || {
        cleanup_start.wait();
        while !cleanup_stop.load(Ordering::Relaxed) {
            let _ = cleanup_acc.cleanup_stale_for_tests(0);
            cleanup_iterations.fetch_add(1, Ordering::Relaxed);
        }
    });

    start.wait();
    thread::sleep(Duration::from_millis(150));
    stop.store(true, Ordering::Relaxed);
    recorder.join().expect("recorder");
    emitter.join().expect("emitter");
    cleaner.join().expect("cleaner");

    // Drain whatever survived concurrent cleanup.
    let final_events = accumulator
        .compute_deltas(&config, "node-a", 9_999, "stress-final")
        .expect("final delta");
    let final_calls: u64 = final_events.iter().map(|event| event.call_count).sum();
    emitted_calls.fetch_add(final_calls, Ordering::Relaxed);

    let recorded = recorded_calls.load(Ordering::Relaxed);
    let emitted = emitted_calls.load(Ordering::Relaxed);
    assert!(recorded > 0, "stress recorder must make progress");
    assert!(
        emitter_iterations.load(Ordering::Relaxed) > 0,
        "stress emitter must make progress"
    );
    assert!(
        cleaner_iterations.load(Ordering::Relaxed) > 0,
        "stress cleaner must make progress"
    );
    assert!(
        emitted <= recorded,
        "emitted calls ({emitted}) must not exceed recorded calls ({recorded})"
    );
}

#[test]
fn snapshot_keeps_distinct_routes_that_share_consumer_proxy_status() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-a"), None, "http", 200),
        "alice",
        charge,
    );
    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-b"), None, "http", 200),
        "alice",
        charge,
    );

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-routes")
        .unwrap();
    events.sort_by(|left, right| left.route_id.cmp(&right.route_id));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].route_id.as_deref(), Some("route-a"));
    assert_eq!(events[0].call_count, 1);
    assert_eq!(events[1].route_id.as_deref(), Some("route-b"));
    assert_eq!(events[1].call_count, 1);
    assert!(events.iter().all(|event| {
        event.consumer_id == "alice"
            && event.proxy_id == "proxy-a"
            && event.proxy_name == "Payments"
            && event.status_code == 200
            && event.protocol == "http"
    }));
}

#[test]
fn snapshot_identity_is_not_ambiguous_when_dimensions_contain_delimiters() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy", "name|route", Some("tail"), None, "http", 200),
        "alice",
        charge,
    );
    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy", "name", Some("route|tail"), None, "http", 200),
        "alice",
        charge,
    );

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-delimiters")
        .unwrap();
    events.sort_by(|left, right| left.proxy_name.cmp(&right.proxy_name));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].proxy_name, "name");
    assert_eq!(events[0].route_id.as_deref(), Some("route|tail"));
    assert_eq!(events[1].proxy_name, "name|route");
    assert_eq!(events[1].route_id.as_deref(), Some("tail"));
    assert!(events.iter().all(|event| event.call_count == 1));
}

#[test]
fn snapshot_preserves_display_name_changes_as_separate_identities() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    accumulator.record_http_for_test(
        &http_summary_with_dims(
            "proxy-a",
            "Payments",
            Some("route-a"),
            Some("Alice"),
            "http",
            200,
        ),
        "alice",
        charge,
    );
    accumulator.record_http_for_test(
        &http_summary_with_dims(
            "proxy-a",
            "Payments v2",
            Some("route-a"),
            Some("Alice Example"),
            "http",
            200,
        ),
        "alice",
        charge,
    );

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-names")
        .unwrap();
    events.sort_by(|left, right| {
        (
            left.consumer_name.as_deref().unwrap_or(""),
            left.proxy_name.as_str(),
        )
            .cmp(&(
                right.consumer_name.as_deref().unwrap_or(""),
                right.proxy_name.as_str(),
            ))
    });
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].consumer_name.as_deref(), Some("Alice"));
    assert_eq!(events[0].proxy_name, "Payments");
    assert_eq!(events[0].call_count, 1);
    assert_eq!(events[1].consumer_name.as_deref(), Some("Alice Example"));
    assert_eq!(events[1].proxy_name, "Payments v2");
    assert_eq!(events[1].call_count, 1);
    assert!(
        events.iter().all(
            |event| event.route_id.as_deref() == Some("route-a") && event.proxy_id == "proxy-a"
        )
    );

    // Additional traffic under the new names must delta only that identity.
    accumulator.record_http_for_test(
        &http_summary_with_dims(
            "proxy-a",
            "Payments v2",
            Some("route-a"),
            Some("Alice Example"),
            "http",
            200,
        ),
        "alice",
        charge,
    );
    let second = accumulator
        .compute_deltas(&config, "node-a", 200, "snap-names-2")
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].consumer_name.as_deref(), Some("Alice Example"));
    assert_eq!(second[0].proxy_name, "Payments v2");
    assert_eq!(second[0].call_count, 1);
}

#[test]
fn snapshot_keeps_supported_protocols_that_share_proxy_status_separate() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    // Same consumer/proxy/route/billable+raw status — only protocol differs.
    // These would collapse into one mislabeled aggregate if protocol were
    // omitted from the snapshot identity (issue #2583).
    for protocol in ["http", "http2", "http3"] {
        accumulator.record_http_for_test(
            &http_summary_with_dims("proxy-a", "Payments", Some("route-a"), None, protocol, 200),
            "alice",
            charge,
        );
    }

    let mut events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-protocols")
        .unwrap();
    events.sort_by(|left, right| left.protocol.cmp(&right.protocol));
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].protocol, "http");
    assert_eq!(events[1].protocol, "http2");
    assert_eq!(events[2].protocol, "http3");
    assert!(events.iter().all(|event| {
        event.call_count == 1
            && event.status_code == 200
            && event.http_status_code == Some(200)
            && event.grpc_status.is_none()
            && event.route_id.as_deref() == Some("route-a")
            && event.proxy_id == "proxy-a"
    }));
}

#[test]
fn snapshot_delta_and_stale_cleanup_share_revised_route_identity() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    let charge = unit_call_charge(0.01);

    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-a"), None, "http", 200),
        "alice",
        charge,
    );
    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-b"), None, "http", 200),
        "alice",
        charge,
    );
    assert_eq!(
        accumulator
            .compute_deltas(&config, "node-a", 100, "snap-1")
            .unwrap()
            .len(),
        2
    );

    // Only route-a receives more traffic before cleanup.
    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-a"), None, "http", 200),
        "alice",
        charge,
    );
    let delta = accumulator
        .compute_deltas(&config, "node-a", 200, "snap-2")
        .unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].route_id.as_deref(), Some("route-a"));
    assert_eq!(delta[0].call_count, 1);

    assert_eq!(accumulator.cleanup_stale_for_tests(0), 2);
    assert!(
        accumulator
            .compute_deltas(&config, "node-a", 300, "snap-3")
            .unwrap()
            .is_empty(),
        "stale cleanup must drop entries and last-emitted for every revised identity"
    );

    // Re-recording after cleanup starts fresh (full totals, not residual deltas).
    accumulator.record_http_for_test(
        &http_summary_with_dims("proxy-a", "Payments", Some("route-a"), None, "http", 200),
        "alice",
        charge,
    );
    let restarted = accumulator
        .compute_deltas(&config, "node-a", 400, "snap-4")
        .unwrap();
    assert_eq!(restarted.len(), 1);
    assert_eq!(restarted[0].route_id.as_deref(), Some("route-a"));
    assert_eq!(restarted[0].call_count, 1);
}

#[test]
fn generated_ulids_are_lexicographically_monotonic() {
    let mut previous = new_ulid();
    for _ in 0..256 {
        let next = new_ulid();
        assert!(next > previous, "{next} should sort after {previous}");
        previous = next;
    }
}

#[test]
fn clickhouse_status_classification_distinguishes_permanent_and_retryable() {
    assert_eq!(classify_clickhouse_http_status_for_tests(200), "delivered");
    assert_eq!(classify_clickhouse_http_status_for_tests(204), "delivered");
    assert_eq!(classify_clickhouse_http_status_for_tests(400), "permanent");
    assert_eq!(classify_clickhouse_http_status_for_tests(401), "retryable");
    assert_eq!(classify_clickhouse_http_status_for_tests(403), "retryable");
    assert_eq!(classify_clickhouse_http_status_for_tests(408), "retryable");
    assert_eq!(
        classify_clickhouse_http_status_for_tests(413),
        "payload_too_large"
    );
    assert_eq!(classify_clickhouse_http_status_for_tests(429), "retryable");
    assert_eq!(classify_clickhouse_http_status_for_tests(500), "retryable");
    assert_eq!(classify_clickhouse_http_status_for_tests(503), "retryable");
    assert_eq!(classify_clickhouse_http_status_for_tests(302), "retryable");
}

#[test]
fn clickhouse_acknowledgement_requires_complete_empty_success_body() {
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(200, Some(b""), false),
        "delivered"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(204, Some(b""), false),
        "delivered"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(
            200,
            Some(b"Code: 60. DB::Exception: Table ferrum.charges_raw does not exist"),
            false
        ),
        "permanent"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(200, Some(b""), true),
        "permanent"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(200, Some(b"progress-ok"), false),
        "retryable"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(200, None, false),
        "retryable"
    );
    assert_eq!(
        classify_clickhouse_acknowledgement_for_tests(400, Some(b""), false),
        "permanent"
    );
}

#[test]
fn durable_config_rejects_wait_for_async_insert_zero_without_lossy_opt_in() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["insert_query_params"] = json!({
        "async_insert": "1",
        "wait_for_async_insert": "0"
    });
    let err = validate_plugin_config("api_chargeback_sink", &config)
        .err()
        .unwrap_or_else(|| panic!("wait_for_async_insert=0 must be rejected in durable mode"));
    assert!(
        err.contains("wait_for_async_insert"),
        "error should name the setting: {err}"
    );
    assert!(
        err.contains("allow_lossy_async_insert"),
        "error should name the lossy opt-in: {err}"
    );
    assert!(
        !err.contains("password") && !err.contains("charge_total"),
        "validation errors must stay free of secrets and charge fields: {err}"
    );

    for falsy in ["false", "FALSE", "no", "off", " 0 "] {
        config["clickhouse"]["insert_query_params"] = json!({
            "async_insert": "1",
            "wait_for_async_insert": falsy
        });
        assert!(
            validate_plugin_config("api_chargeback_sink", &config).is_err(),
            "falsy wait_for_async_insert={falsy:?} must be rejected"
        );
    }

    config["clickhouse"]["insert_query_params"] = json!({
        "async_insert": "1",
        "wait_for_async_insert": "1"
    });
    assert!(
        validate_plugin_config("api_chargeback_sink", &config).is_ok(),
        "wait_for_async_insert=1 must remain valid"
    );

    config["clickhouse"]["insert_query_params"] = json!({
        "async_insert": "1",
        "wait_for_async_insert": "0"
    });
    config["clickhouse"]["allow_lossy_async_insert"] = json!(true);
    assert!(
        validate_plugin_config("api_chargeback_sink", &config).is_ok(),
        "explicit allow_lossy_async_insert must permit wait_for_async_insert=0"
    );

    config["clickhouse"]["allow_lossy_async_insert_typo"] = json!(true);
    let unknown = validate_plugin_config("api_chargeback_sink", &config)
        .err()
        .unwrap_or_else(|| panic!("unknown clickhouse keys must stay rejected"));
    assert!(
        unknown.contains("unknown field") || unknown.contains("allow_lossy_async_insert_typo"),
        "unknown-key rejection must mention the field: {unknown}"
    );
}

#[test]
fn durable_async_insert_pins_persistence_wait_when_omitted() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["insert_query_params"] = json!({"async_insert": "1"});
    let config: ApiChargebackSinkConfig = serde_json::from_value(config).unwrap();
    let url = url::Url::parse(&clickhouse_insert_url_for_tests(&config).unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(params.get("async_insert").map(String::as_str), Some("1"));
    assert_eq!(
        params.get("wait_for_async_insert").map(String::as_str),
        Some("1"),
        "durable async inserts must not inherit a potentially lossy server-profile default"
    );
}

#[test]
fn durable_request_pins_wait_when_profile_may_enable_async_insert() {
    let temp = tempfile::tempdir().unwrap();
    let config = valid_config(temp.path());
    let config: ApiChargebackSinkConfig = serde_json::from_value(config).unwrap();
    let url = url::Url::parse(&clickhouse_insert_url_for_tests(&config).unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert!(
        !params.contains_key("async_insert"),
        "fixture must omit async_insert so profile defaults are the only source"
    );
    assert_eq!(
        params.get("wait_for_async_insert").map(String::as_str),
        Some("1"),
        "durable requests must pin wait_for_async_insert even when Ferrum omits async_insert"
    );
}

#[test]
fn durable_request_does_not_duplicate_wait_for_async_insert_query_key() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["insert_query_params"] = json!({
        "async_insert": "1",
        "wait_for_async_insert": "1"
    });
    let config: ApiChargebackSinkConfig = serde_json::from_value(config).unwrap();
    let insert_url = clickhouse_insert_url_for_tests(&config).unwrap();
    let url = url::Url::parse(&insert_url).unwrap();
    let wait_values: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key == "wait_for_async_insert")
        .map(|(_, value)| value.into_owned())
        .collect();

    assert_eq!(
        wait_values,
        vec!["1"],
        "explicit wait_for_async_insert must not be duplicated in the INSERT URL: {insert_url}"
    );
}

fn test_spool(temp: &tempfile::TempDir) -> SpoolManager {
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 1024 * 1024,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    SpoolManager::for_tests(settings, "node-a").unwrap()
}

async fn mount_status_sequence(server: &MockServer, statuses: &[u16]) {
    let statuses = statuses.to_vec();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_mock = Arc::clone(&calls);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            let idx = calls_for_mock.fetch_add(1, Ordering::SeqCst);
            let status = statuses.get(idx).copied().unwrap_or(200);
            ResponseTemplate::new(status)
        })
        .mount(server)
        .await;
}

async fn mount_rejecting_body_marker(server: &MockServer, marker: &'static str, status: u16) {
    Mock::given(method("POST"))
        .respond_with(move |request: &Request| {
            let rejected = request
                .body
                .windows(marker.len())
                .any(|window| window == marker.as_bytes());
            ResponseTemplate::new(if rejected { status } else { 200 })
        })
        .mount(server)
        .await;
}

fn dead_letter_meta_path(source_path: &Path) -> std::path::PathBuf {
    let name = source_path.file_name().and_then(|n| n.to_str()).unwrap();
    source_path.with_file_name(format!("{name}.rejected.meta"))
}

fn dead_letter_payload_path(source_path: &Path) -> std::path::PathBuf {
    let name = source_path.file_name().and_then(|n| n.to_str()).unwrap();
    source_path.with_file_name(format!("{name}.rejected.ndjson"))
}

fn dead_letter_meta_temp_path(source_path: &Path) -> std::path::PathBuf {
    let name = source_path.file_name().and_then(|n| n.to_str()).unwrap();
    source_path.with_file_name(format!("{name}.rejected.meta.tmp"))
}

fn assert_rejected_sidecar(source_path: &Path, expected_status: u16, expected_reason: &str) {
    let meta_path = dead_letter_meta_path(source_path);
    assert!(
        meta_path.exists(),
        "dead-letter meta missing: {}",
        meta_path.display()
    );
    assert!(
        !source_path.exists(),
        "rejected payload must leave the replay set: {}",
        source_path.display()
    );
    let rejected_payload = dead_letter_payload_path(source_path);
    assert!(
        rejected_payload.exists(),
        "dead-letter state must retain the original rejected row payload: {}",
        rejected_payload.display()
    );
    let meta: Value = serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    assert!(meta["rejected_rows"].as_u64().unwrap() >= 1);
    assert!(meta["quarantined_at_unix"].as_i64().unwrap() > 0);
    let outcomes = meta["outcomes"].as_array().unwrap();
    assert!(outcomes.iter().any(|outcome| {
        outcome["http_status"] == expected_status
            && outcome["reason"] == expected_reason
            && outcome["row_count"]
                .as_u64()
                .is_some_and(|count| count >= 1)
    }));
    assert_eq!(
        meta["payload_file"],
        rejected_payload
            .file_name()
            .unwrap()
            .to_string_lossy()
            .as_ref()
    );
    assert_eq!(
        meta["payload_bytes"].as_u64().unwrap(),
        fs::metadata(&rejected_payload).unwrap().len()
    );
    assert_eq!(meta["payload_sha256"].as_str().unwrap().len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&rejected_payload)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "dead-letter billing payload must be owner-only"
        );
    }
    // Metadata stays safe even though its owner-only sibling intentionally
    // preserves the original rejected billing row.
    let serialized = serde_json::to_string(&meta).unwrap();
    for forbidden in [
        "consumer_id",
        "event_id",
        "password",
        "body",
        "response",
        "charge_total",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "dead-letter meta must not include {forbidden}: {meta}"
        );
    }
}

#[tokio::test]
async fn replay_dead_letters_permanent_400_and_continues_to_newer_file() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400, 200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let poison = spool.write_events(&[sample_event("evt-poison")]).unwrap();
    let newer = spool.write_events(&[sample_event("evt-good")]).unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert_rejected_sidecar(&poison, 400, "permanent_http");
    assert!(!newer.exists(), "newer valid file must still replay");
    let requests = wait_for_requests(&server, 2).await;
    assert_eq!(requests.len(), 2);
    let bodies: Vec<String> = requests
        .iter()
        .map(|request| String::from_utf8(request.body.clone()).unwrap())
        .collect();
    assert!(bodies.iter().any(|body| body.contains("evt-good")));
    assert!(bodies.iter().any(|body| body.contains("evt-poison")));
}

#[tokio::test]
async fn replay_bisects_mixed_http_400_and_preserves_only_the_original_bad_row() {
    let server = MockServer::start().await;
    mount_rejecting_body_marker(&server, "evt-bad-400", 400).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let events = vec![
        sample_event("evt-good-a"),
        sample_event("evt-good-b"),
        sample_event("evt-bad-400"),
        sample_event("evt-good-c"),
    ];
    let expected_bad = serialize_json_each_row(&[events[2].clone()]).unwrap();
    let source = spool.write_events(&events).unwrap();

    replay_spool_once_with_batch_size_for_tests(&spool, &server.uri(), 4)
        .await
        .expect("permanent batch rejection must isolate the poison row");

    assert_rejected_sidecar(&source, 400, "permanent_http");
    assert_eq!(
        fs::read_to_string(dead_letter_payload_path(&source)).unwrap(),
        expected_bad,
        "dead-letter payload must preserve exactly the rejected source row"
    );
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(dead_letter_meta_path(&source)).unwrap()).unwrap();
    assert_eq!(meta["rejected_rows"], 1);

    let requests = wait_for_requests(&server, 5).await;
    assert_eq!(
        requests.len(),
        5,
        "four rows with one poison row use a fixed tree"
    );
    let accepted_attempts: Vec<String> = requests
        .iter()
        .map(|request| String::from_utf8(request.body.clone()).unwrap())
        .filter(|body| !body.contains("evt-bad-400"))
        .collect();
    let accepted = accepted_attempts.join("\n");
    for id in ["evt-good-a", "evt-good-b", "evt-good-c"] {
        assert!(accepted.contains(id), "good row {id} was not delivered");
    }
}

#[tokio::test]
async fn replay_schema_evolution_400_isolates_the_legacy_row_verbatim() {
    let server = MockServer::start().await;
    mount_rejecting_body_marker(&server, "legacy_column", 400).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FE0"));
    let legacy = br#"{"event_id":"legacy","legacy_column":"kept"}"#;
    let current = br#"{"event_id":"current","current_column":"ok"}"#;
    let mut artifact = Vec::new();
    artifact.extend_from_slice(legacy);
    artifact.push(b'\n');
    artifact.extend_from_slice(current);
    fs::write(&source, artifact).unwrap();

    replay_spool_once_with_batch_size_for_tests(&spool, &server.uri(), 2)
        .await
        .expect("schema-evolution rejection must isolate the legacy row");

    assert_eq!(fs::read(dead_letter_payload_path(&source)).unwrap(), legacy);
    let requests = wait_for_requests(&server, 3).await;
    assert_eq!(requests.len(), 3);
    assert!(
        requests
            .iter()
            .any(|request| request.body.as_slice() == current)
    );
}

#[tokio::test]
async fn replay_permanent_isolation_attempts_are_bounded_by_the_batch_tree() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool.write_events(&spool_replay_events(8)).unwrap();
    replay_spool_once_with_batch_size_for_tests(&spool, &server.uri(), 8)
        .await
        .expect("a complete permanent tree must terminate");

    let requests = wait_for_requests(&server, 15).await;
    let (_, _, _, hard_attempt_limit) = spool_streaming_limits_for_tests();
    assert_eq!(
        requests.len(),
        15,
        "eight rejected rows require 2n-1 attempts"
    );
    assert!(requests.len() <= hard_attempt_limit);
    assert_eq!(
        fs::read_to_string(dead_letter_payload_path(&source))
            .unwrap()
            .lines()
            .count(),
        8
    );
}

#[tokio::test]
async fn replay_keeps_original_when_dead_letter_metadata_cannot_be_written() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400, 400]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool.write_events(&[sample_event("evt-retained")]).unwrap();
    let meta_path = dead_letter_meta_path(&source);
    let tmp_path = meta_path.with_file_name(format!(
        "{}.tmp",
        meta_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
    ));
    fs::create_dir(&tmp_path).unwrap();

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("dead-letter metadata failure must stop the replay tick"));

    assert!(error.contains("failed to create spool temp file"));
    assert!(
        source.exists(),
        "source must remain replayable on metadata failure"
    );
    assert!(
        !meta_path.exists(),
        "partial metadata must not be published"
    );
    assert!(
        dead_letter_payload_path(&source).exists(),
        "a payload published before metadata failure remains recoverable while the source stays authoritative"
    );

    fs::remove_dir(&tmp_path).unwrap();
    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("replay must recover after the metadata store becomes writable");
    assert_rejected_sidecar(&source, 400, "permanent_http");
}

#[tokio::test]
async fn dead_letter_recovery_reuses_quota_held_by_a_partially_published_payload() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400, 400]).await;

    let mut event = sample_event("evt-partial-dead-letter-quota");
    event.request_id = Some("x".repeat(32 * 1024));
    let encoded = serialize_json_each_row(std::slice::from_ref(&event)).unwrap();
    // One authoritative source + one rejected payload + bounded metadata fits.
    // A second complete payload does not, proving recovery replaces the partial
    // sibling instead of demanding duplicate quota or evicting other data.
    let max_bytes = (encoded.len() as u64)
        .saturating_mul(2)
        .saturating_add(4 * 1024);
    assert!(encoded.len() > 4 * 1024);

    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = spool.write_events(&[event]).unwrap();
    let meta_path = dead_letter_meta_path(&source);
    let meta_temp = meta_path.with_file_name(format!(
        "{}.tmp",
        meta_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
    ));
    fs::create_dir(&meta_temp).unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("blocked metadata publication must retain the source"));
    let payload_path = dead_letter_payload_path(&source);
    assert!(source.exists());
    assert!(payload_path.exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);

    fs::remove_dir(&meta_temp).unwrap();
    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("recovery must replace the partial payload within the original quota peak");

    assert_rejected_sidecar(&source, 400, "permanent_http");
    assert_eq!(fs::read_to_string(payload_path).unwrap(), encoded);
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

#[cfg(unix)]
#[tokio::test]
async fn dead_letter_payload_publish_refuses_symlink_and_restores_the_source_claim() {
    use std::os::unix::fs::symlink;

    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-symlink-dead-letter")])
        .unwrap();
    let outside = temp.path().join("outside-billing-data");
    fs::write(&outside, b"do-not-touch").unwrap();
    let payload = dead_letter_payload_path(&source);
    symlink(&outside, &payload).unwrap();

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a planted dead-letter symlink must fail closed"));

    assert!(error.contains("symlink"), "unexpected error: {error}");
    assert!(source.exists(), "the authoritative source must be restored");
    assert_eq!(fs::read(&outside).unwrap(), b"do-not-touch");
    assert!(
        fs::symlink_metadata(&payload)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// A compressed source cannot expand its uncompressed rejected copy past the
/// hard on-disk quota, even with the namespace-wide source credit applied.
///
/// The credit only ever covers the bytes the terminal claim removal will free —
/// here the *compressed* artifact — so a zstd source whose plaintext rows are
/// larger than `spool.max_bytes + compressed_len` is still refused, and refused
/// before the first rejected byte reaches the payload temp.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn dead_letter_payload_admits_each_append_before_exceeding_spool_quota() {
    let server = MockServer::start().await;
    mount_rejecting_body_marker(&server, "evt-dead-letter-quota", 400).await;

    let events: Vec<ChargeEvent> = (0..16)
        .map(|index| sample_event(&format!("evt-dead-letter-quota-{index:02}")))
        .collect();
    let encoded = serialize_json_each_row(&events).unwrap();
    // One byte below the uncompressed rejected copy: the compressed source's own
    // credit is not enough to admit its plaintext expansion.
    let max_bytes = encoded.len() as u64 - 1;
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(
        SpoolSettings {
            enabled: true,
            dir: temp.path().to_path_buf(),
            max_bytes,
            replay_interval_secs: 60,
            delivery_queue_capacity: 4096,
            compression: SpoolCompression::Zstd,
        },
        "node-a",
    )
    .unwrap();
    let source = spool.write_events(&events).unwrap();
    let compressed_len = fs::metadata(&source).unwrap().len();
    assert!(
        compressed_len < max_bytes,
        "the compressed source must fit the quota it is being replayed under: \
         {compressed_len} >= {max_bytes}"
    );
    let namespace_root = spool.namespace_root_for_tests().to_path_buf();
    let source_parent = source.parent().unwrap().to_path_buf();
    let payload_name = dead_letter_payload_path(&source)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let observed_temp_bytes = Arc::new(AtomicU64::new(u64::MAX));
    let observed_for_hook = Arc::clone(&observed_temp_bytes);
    let _clear_hook = ClearSpoolWriteHookGuard;
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, root| {
        if point != SpoolWriteHookPoint::QuotaInventoryTaken || root != namespace_root.as_path() {
            return;
        }
        let temp_bytes = fs::read_dir(&source_parent)
            .expect("dead-letter quota hook reads the spool day directory")
            .filter_map(Result::ok)
            .find_map(|entry| {
                let name = entry.file_name();
                let name = name.to_str()?;
                if name.starts_with(&format!("{payload_name}.write-")) && name.ends_with(".tmp") {
                    entry.metadata().ok().map(|metadata| metadata.len())
                } else {
                    None
                }
            })
            .expect("dead-letter quota hook finds the live payload temp");
        observed_for_hook.store(temp_bytes, Ordering::SeqCst);
    })));

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("the uncompressed dead-letter copy must not exceed spool.max_bytes")
        });
    set_spool_write_hook_for_tests(None);

    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(
        source.exists(),
        "quota refusal must restore the authoritative replay source"
    );
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "quota refusal must not publish a partial dead-letter payload"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert!(
        stats.bytes <= max_bytes,
        "dead-letter staging exceeded the hard spool quota: {stats:?}"
    );
    assert_eq!(
        observed_temp_bytes.load(Ordering::SeqCst),
        0,
        "quota admission must run before the first rejected payload byte is written"
    );
}

/// Plant one owner-tagged replayable artifact with exact bytes.
fn plant_owned_spool_source(spool: &SpoolManager, ulid: &str, bytes: &[u8]) -> std::path::PathBuf {
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let path = day.join(owned_data_name(ulid));
    fs::write(&path, bytes).unwrap();
    path
}

/// A JSONEachRow-shaped row padded to `len` bytes.
fn padded_dead_letter_row(id: &str, len: usize) -> Vec<u8> {
    let prefix = format!("{{\"event_id\":\"{id}\",\"pad\":\"");
    let suffix = "\"}";
    let pad = len.saturating_sub(prefix.len() + suffix.len());
    format!("{prefix}{}{suffix}", "p".repeat(pad)).into_bytes()
}

/// The head-of-line starvation this reservation exists to fix (issue #3583).
///
/// The authoritative source is 80% of `spool.max_bytes`, so it and its
/// uncompressed rejected copy cannot coexist under the plain ceiling. The
/// namespace-wide credit for the bytes the terminal claim removal will free lets
/// the handoff complete, consumes the source, and leaves the namespace inside
/// the documented steady-state quota — after which later replay work drains
/// instead of being blocked behind the oversized artifact forever.
#[tokio::test]
async fn dead_letter_handoff_completes_for_a_source_above_half_the_spool_quota() {
    let server = MockServer::start().await;
    mount_rejecting_body_marker(&server, "evt-dl-oversized", 400).await;

    let events: Vec<ChargeEvent> = (0..24)
        .map(|index| sample_event(&format!("evt-dl-oversized-{index:02}")))
        .collect();
    let encoded = serialize_json_each_row(&events).unwrap();
    let source_len = encoded.len() as u64;
    let max_bytes = source_len + source_len / 4;
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = spool.write_events(&events).unwrap();
    assert_eq!(fs::metadata(&source).unwrap().len(), source_len);
    assert!(
        source_len.saturating_mul(2) > max_bytes,
        "the source must exceed half the spool quota for this regression to bite"
    );

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("an oversized source must complete its dead-letter handoff");

    assert_rejected_sidecar(&source, 400, "permanent_http");
    assert_eq!(
        fs::read(dead_letter_payload_path(&source)).unwrap(),
        encoded.as_bytes(),
        "the rejected copy must be the exact original rows"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(
        stats.files, 2,
        "only the rejected payload and its metadata remain: {stats:?}"
    );
    assert!(
        stats.bytes <= max_bytes,
        "the completed handoff must leave the namespace inside spool.max_bytes: {stats:?}"
    );

    // Replay is no longer head-of-line blocked behind the oversized artifact.
    let drain_server = MockServer::start().await;
    mount_status_sequence(&drain_server, &[]).await;
    let later = spool
        .write_events(&[sample_event("evt-dl-after-handoff")])
        .unwrap();
    replay_spool_once_for_tests(&spool, &drain_server.uri())
        .await
        .expect("later replay work must drain after the handoff");
    assert!(
        !later.exists(),
        "the handoff must not starve subsequent replay work"
    );
}

/// The same excursion, driven through the production claim protocol so the
/// credit under test is the one a real claim won.
#[test]
fn dead_letter_source_credit_admits_a_source_above_half_the_quota() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FE1", &row);

    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the planted source must be claimable");
    assert!(
        claim.holds_source_credit_for_tests(),
        "the only claim in this namespace must win the source credit"
    );
    assert_eq!(claim.source_credit_bytes_for_tests(), source_bytes);

    let published = publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &row)
        .expect("the reserved source credit must admit the rejected copy");

    assert_eq!(fs::metadata(&published).unwrap().len(), source_bytes);
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(stats.files, 2, "the claim and its rejected copy: {stats:?}");
    assert!(
        stats.bytes <= max_bytes.saturating_add(source_bytes),
        "the transient peak must stay within spool.max_bytes + the one reserved source: {stats:?}"
    );
}

/// The credit is spent only when the durable record still witnesses this exact
/// claim, so a same-UID rewrite of that record cannot manufacture capacity.
#[test]
fn tampered_dead_letter_source_credit_record_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-tampered", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FE2", &row);

    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the planted source must be claimable");
    assert!(claim.holds_source_credit_for_tests());
    fs::write(
        spool.source_credit_record_path_for_tests(),
        br#"{"format_version":1,"claim_base":"01OTHER.node.ndjson","reserved_bytes":4096,"reserved_at_unix":1,"process_tag":"other","generation":1}"#,
    )
    .unwrap();

    let error = publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &row)
        .err()
        .unwrap_or_else(|| panic!("a credit no durable record witnesses must not be spent"));

    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(
        claim.claim_path_for_tests().exists(),
        "the authoritative claim must be untouched"
    );
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "a refused handoff must publish nothing"
    );
    let stats = spool.scan_stats_for_tests().unwrap();
    assert_eq!(
        stats.files, 1,
        "the aborted handoff must leave only the claim behind: {stats:?}"
    );
    assert!(stats.bytes <= max_bytes, "{stats:?}");
}

/// Holding the old inode's advisory lock is insufficient after its pathname is
/// replaced: another manager could lock the replacement as a second credit
/// domain. Every spend must therefore prove the pathname still names the
/// descriptor that carries this claim's lock.
#[cfg(unix)]
#[test]
fn replaced_dead_letter_source_credit_path_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-replaced-credit", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FE3", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the planted source must be claimable");
    assert!(claim.holds_source_credit_for_tests());

    let credit_path = spool.source_credit_record_path_for_tests();
    fs::remove_file(&credit_path).unwrap();
    fs::write(&credit_path, b"replacement credit domain").unwrap();

    let error = publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &row)
        .err()
        .unwrap_or_else(|| {
            panic!("a replaced credit pathname must invalidate the old locked descriptor")
        });
    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(!dead_letter_payload_path(&source).exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

/// The credit is the number of bytes terminal source removal will actually
/// free. If a same-UID writer changes the pinned inode's length after claim
/// time, the stale original length must grant no capacity.
#[test]
fn resized_pinned_source_invalidates_dead_letter_credit() {
    let temp = tempfile::tempdir().unwrap();
    let source_row = padded_dead_letter_row("dl-resized-source", 4096);
    let source_bytes = source_row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FE4", &source_row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the planted source must be claimable");
    assert!(claim.holds_source_credit_for_tests());

    fs::OpenOptions::new()
        .write(true)
        .open(claim.claim_path_for_tests())
        .unwrap()
        .set_len(1024)
        .unwrap();
    let expanded_rejection = padded_dead_letter_row("dl-resized-rejection", 7000);
    let error =
        publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &expanded_rejection)
            .err()
            .unwrap_or_else(|| {
                panic!("a stale source length must not raise the admission ceiling")
            });

    assert!(
        error.contains("exceeds spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(!dead_letter_payload_path(&source).exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

/// An owner-shaped artifact planted above the configured quota was never
/// admitted by this sink and cannot enlarge the documented two-times bound.
#[test]
fn source_larger_than_spool_quota_receives_no_dead_letter_credit() {
    let temp = tempfile::tempdir().unwrap();
    let max_bytes = 4096;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let oversized = padded_dead_letter_row("dl-over-quota-source", 8192);
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FE5", &oversized);

    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the planted source must remain operator-recoverable");

    assert!(
        !claim.holds_source_credit_for_tests(),
        "an over-quota source must not manufacture a larger transient ceiling"
    );
    assert_eq!(claim.source_credit_bytes_for_tests(), 0);
}

/// N managers sharing one namespace cannot jointly spend source-replacement
/// capacity: exactly one claim holds the namespace-wide credit, and the others
/// admit against the plain ceiling and fail closed.
#[test]
fn independent_managers_cannot_double_spend_the_dead_letter_source_credit() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-shared-credit", 512);
    let source_bytes = row.len() as u64;
    // Two claims plus one rejected copy do not fit; one credited handoff does.
    let max_bytes = source_bytes.saturating_mul(5) / 2;
    let settings = spool_settings(temp.path(), max_bytes);
    let ceiling = leaked_chargeback_test_ceiling(16 * 1024 * 1024);
    let first = SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
        settings.clone(),
        &test_owner_spec("node-a"),
        301,
        SpoolFsFault::None,
        0,
        3_600,
        ceiling,
    )
    .unwrap();
    let second = SpoolManager::for_tests_with_owner_faults_ages_and_ceiling(
        settings,
        &test_owner_spec("node-a"),
        302,
        SpoolFsFault::None,
        0,
        3_600,
        ceiling,
    )
    .unwrap();
    let source_a = plant_owned_spool_source(&first, "01ARZ3NDEKTSV4RRFFQ69G5FF1", &row);
    let source_b = plant_owned_spool_source(&first, "01ARZ3NDEKTSV4RRFFQ69G5FF2", &row);

    let claim_a = first
        .hold_replay_claim_for_tests(&source_a)
        .unwrap()
        .expect("first claim");
    let claim_b = second
        .hold_replay_claim_for_tests(&source_b)
        .unwrap()
        .expect("second claim");
    assert!(
        claim_a.holds_source_credit_for_tests(),
        "the first claim wins the one namespace credit"
    );
    assert!(
        !claim_b.holds_source_credit_for_tests(),
        "an independent manager must not obtain a second credit for the same namespace"
    );

    publish_dead_letter_payload_for_claim_for_tests(&first, &claim_a, &row)
        .expect("the credited handoff must complete");
    let error = publish_dead_letter_payload_for_claim_for_tests(&second, &claim_b, &row)
        .err()
        .unwrap_or_else(|| panic!("an uncredited concurrent handoff must fail closed"));

    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(claim_a.claim_path_for_tests().exists());
    assert!(claim_b.claim_path_for_tests().exists());
    let stats = first.scan_stats_for_tests().unwrap();
    assert_eq!(
        stats.files, 3,
        "two claims plus one rejected copy remain: {stats:?}"
    );
    assert!(
        stats.bytes <= max_bytes.saturating_add(source_bytes),
        "the peak must not grow with the number of concurrent handoffs: {stats:?}"
    );
    assert_eq!(ceiling.used(), 0);
}

/// Dropping a claim — an aborted tick, a released claim, a panicking handoff —
/// returns the credit immediately. No lease horizon, no leaked capacity.
#[test]
fn dropping_a_claim_releases_the_dead_letter_source_credit() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-release", 512);
    let source_bytes = row.len() as u64;
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let first =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 311)
            .unwrap();
    let second =
        SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 312).unwrap();
    let source_a = plant_owned_spool_source(&first, "01ARZ3NDEKTSV4RRFFQ69G5FH1", &row);
    let source_b = plant_owned_spool_source(&first, "01ARZ3NDEKTSV4RRFFQ69G5FH2", &row);
    let source_c = plant_owned_spool_source(&first, "01ARZ3NDEKTSV4RRFFQ69G5FH3", &row);

    let claim_a = first
        .hold_replay_claim_for_tests(&source_a)
        .unwrap()
        .expect("first claim");
    let claim_b = second
        .hold_replay_claim_for_tests(&source_b)
        .unwrap()
        .expect("second claim");
    assert!(claim_a.holds_source_credit_for_tests());
    assert!(!claim_b.holds_source_credit_for_tests());

    drop(claim_a);

    let claim_c = second
        .hold_replay_claim_for_tests(&source_c)
        .unwrap()
        .expect("third claim");
    assert!(
        claim_c.holds_source_credit_for_tests(),
        "an abandoned handoff must not leak the namespace credit"
    );
    assert_eq!(claim_c.source_credit_bytes_for_tests(), source_bytes);
}

/// A crashed handoff leaves its durable record behind with no OS lock. The
/// capacity is already free — only the lock holder ever reads the record, and it
/// rewrites it before spending — and restart reconciles the stale body so the
/// state an operator inspects matches.
#[test]
fn stale_dead_letter_source_credit_record_is_reconciled_on_restart() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let crashed =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 401)
            .unwrap();
    let credit_path = crashed.source_credit_record_path_for_tests();
    fs::write(
        &credit_path,
        br#"{"format_version":1,"claim_base":"01CRASHED.node.ndjson","reserved_bytes":999999999,"reserved_at_unix":1,"process_tag":"crashed","generation":1}"#,
    )
    .unwrap();
    drop(crashed);

    let restarted = SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 402)
        .expect("restart must reconstruct from on-disk state");

    assert_eq!(
        fs::metadata(&credit_path).unwrap().len(),
        0,
        "restart must clear a crashed handoff's stale credit record"
    );
    let row = padded_dead_letter_row("dl-restart", 512);
    let source = plant_owned_spool_source(&restarted, "01ARZ3NDEKTSV4RRFFQ69G5FJ1", &row);
    let claim = restarted
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim after restart");
    assert!(
        claim.holds_source_credit_for_tests(),
        "a crashed handoff must not permanently withhold namespace capacity"
    );
    assert_eq!(claim.source_credit_bytes_for_tests(), row.len() as u64);
    let record: Value = serde_json::from_slice(&fs::read(&credit_path).unwrap()).unwrap();
    assert_eq!(record["reserved_bytes"].as_u64().unwrap(), row.len() as u64);
    assert_eq!(
        record["claim_base"].as_str().unwrap(),
        source.file_name().unwrap().to_str().unwrap(),
        "the durable record must name the claim it credits"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_dead_letter_source_credit_record_refuses_spool_prepare() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let first =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 411)
            .unwrap();
    let credit_path = first.source_credit_record_path_for_tests();
    let outside = temp.path().join("outside-credit-target");
    fs::write(&outside, b"do-not-touch").unwrap();
    fs::remove_file(&credit_path).unwrap();
    symlink(&outside, &credit_path).unwrap();

    let error = SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 412)
        .err()
        .expect("a symlinked credit record must fail closed");

    assert!(
        error.contains("symlinked spool path"),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"do-not-touch");
}

#[cfg(unix)]
#[test]
fn hard_linked_dead_letter_source_credit_record_refuses_spool_prepare() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let first =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 421)
            .unwrap();
    let credit_path = first.source_credit_record_path_for_tests();
    let alias = first
        .namespace_root_for_tests()
        .join("dead-letter-credit-alias");
    fs::hard_link(&credit_path, &alias).unwrap();

    let error = SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 422)
        .err()
        .expect("a hard-linked credit record must fail closed");

    assert!(error.contains("hard link"), "unexpected error: {error}");
}

/// A same-UID chmod of the durable credit record must not leave it world-readable:
/// the next open re-proves and repairs the mode before any spend.
#[cfg(unix)]
#[test]
fn dead_letter_source_credit_record_repairs_insecure_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-mode", 512);
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let credit_path = spool.source_credit_record_path_for_tests();
    let mut perms = fs::metadata(&credit_path).unwrap().permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&credit_path, perms).unwrap();

    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM1", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("an insecure but otherwise valid credit record must be repaired and claimable");
    assert!(claim.holds_source_credit_for_tests());
    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        row.len() as u64,
        "a repaired credit record must still spend for its live claim"
    );
    let repaired = fs::metadata(&credit_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        repaired, 0o600,
        "claim must restore private credit-record mode"
    );
}

/// A directory planted as the credit record is substitution of shared coordination
/// state and must refuse prepare closed — never become a second lock domain.
#[cfg(unix)]
#[test]
fn directory_dead_letter_source_credit_record_refuses_spool_prepare() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let first =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 431)
            .unwrap();
    let credit_path = first.source_credit_record_path_for_tests();
    fs::remove_file(&credit_path).unwrap();
    fs::create_dir(&credit_path).unwrap();
    drop(first);

    let error = SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 432)
        .err()
        .expect("a directory credit record must fail closed");
    assert!(
        error.contains("securely open")
            || error.contains("directory")
            || error.contains("Is a directory"),
        "unexpected directory-credit diagnostic: {error}"
    );
}

/// A FIFO planted as the credit record must never become the namespace credit inode.
#[cfg(unix)]
#[test]
fn fifo_dead_letter_source_credit_record_refuses_spool_prepare() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let temp = tempfile::tempdir().unwrap();
    let namespace_root =
        SpoolManager::namespace_root_path_for_tests(temp.path(), &test_owner_spec("node-a"))
            .unwrap();
    fs::create_dir_all(&namespace_root).unwrap();
    let credit_path = namespace_root.join(".spool-dead-letter-credit");
    let credit_c = CString::new(credit_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(credit_c.as_ptr(), 0o600) }, 0);

    let error = match SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a") {
        Ok(_) => panic!("a FIFO must never become the dead-letter source credit record"),
        Err(error) => error,
    };
    assert!(
        error.contains("not a regular file") || error.contains("securely open"),
        "unexpected FIFO credit refusal: {error}"
    );
}

/// A live credit holder keeps the exclusive OS lock. Restart reconcile must observe
/// `WouldBlock`, leave that holder's durable body untouched, and still bring the
/// peer manager up — never clear a live reservation out from under the holder.
#[test]
fn live_dead_letter_source_credit_blocks_reconcile_without_clearing() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-live-reconcile", 512);
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let holder =
        SpoolManager::for_tests_with_owner(settings.clone(), &test_owner_spec("node-a"), 441)
            .unwrap();
    let source = plant_owned_spool_source(&holder, "01ARZ3NDEKTSV4RRFFQ69G5FM2", &row);
    let claim = holder
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("holder claim");
    assert!(claim.holds_source_credit_for_tests());
    let credit_path = holder.source_credit_record_path_for_tests();
    let before = fs::read(&credit_path).unwrap();
    assert!(
        !before.is_empty(),
        "the live holder must publish a durable body"
    );

    let peer = SpoolManager::for_tests_with_owner(settings, &test_owner_spec("node-a"), 442)
        .expect("a peer prepare must tolerate a live credit lock without failing");
    assert_eq!(
        fs::read(&credit_path).unwrap(),
        before,
        "reconcile must not clear a live holder's credit record"
    );
    let peer_source = plant_owned_spool_source(&peer, "01ARZ3NDEKTSV4RRFFQ69G5FM3", &row);
    let peer_claim = peer
        .hold_replay_claim_for_tests(&peer_source)
        .unwrap()
        .expect("peer claim");
    assert!(
        !peer_claim.holds_source_credit_for_tests(),
        "the live holder must keep the one namespace credit"
    );
    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &holder,
            claim.claim_path_for_tests(),
            &claim
        ),
        row.len() as u64,
        "the holder must still spend its own credit after a peer prepare"
    );
}

/// Unlinking the credit pathname drops the held inode's link count. Renaming it
/// aside and planting a replacement keeps the locked descriptor intact while the
/// pathname names a different coordination inode — every spend must then grant
/// nothing, otherwise a second manager could lock the replacement as another credit.
#[cfg(unix)]
#[test]
fn renamed_aside_dead_letter_source_credit_path_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-renamed", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM4", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let credit_path = spool.source_credit_record_path_for_tests();
    let aside = spool
        .namespace_root_for_tests()
        .join("dead-letter-credit.aside");
    fs::rename(&credit_path, &aside).unwrap();
    fs::write(&credit_path, b"replacement credit domain").unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "a replaced credit pathname must invalidate the old locked descriptor"
    );
    let error = publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &row)
        .err()
        .unwrap_or_else(|| panic!("capacity without a live coordination inode must fail closed"));
    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(!dead_letter_payload_path(&source).exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

/// After the locked inode is moved aside, a hard-linked replacement at the credit
/// path is still shared coordination state and must grant no capacity.
#[cfg(unix)]
#[test]
fn hardlinked_replacement_dead_letter_source_credit_path_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-hl-replace", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM5", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let credit_path = spool.source_credit_record_path_for_tests();
    let aside = spool
        .namespace_root_for_tests()
        .join("dead-letter-credit.aside");
    let alias = spool
        .namespace_root_for_tests()
        .join("dead-letter-credit.alias");
    fs::rename(&credit_path, &aside).unwrap();
    fs::write(&credit_path, b"shared replacement").unwrap();
    fs::hard_link(&credit_path, &alias).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "a hard-linked replacement credit path must grant no capacity"
    );
    assert!(claim.holds_source_credit_for_tests());
    assert!(claim.claim_path_for_tests().exists());
}

/// A directory planted at the credit pathname after the locked inode is moved
/// aside must fail the path-vs-descriptor proof closed.
#[cfg(unix)]
#[test]
fn directory_replacement_dead_letter_source_credit_path_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-dir-replace", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM6", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let credit_path = spool.source_credit_record_path_for_tests();
    let aside = spool
        .namespace_root_for_tests()
        .join("dead-letter-credit.aside");
    fs::rename(&credit_path, &aside).unwrap();
    fs::create_dir(&credit_path).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "a directory at the credit pathname must grant no capacity"
    );
}

/// Removing the credit pathname entirely (no replacement) must also fail the
/// path proof: the locked descriptor alone is not enough to spend.
#[cfg(unix)]
#[test]
fn missing_dead_letter_source_credit_path_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-missing-path", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM7", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let credit_path = spool.source_credit_record_path_for_tests();
    let aside = spool
        .namespace_root_for_tests()
        .join("dead-letter-credit.aside");
    fs::rename(&credit_path, &aside).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "a missing credit pathname must grant no capacity"
    );
}

/// Same-UID rewrite of the locked credit inode's body past the hard bound must
/// not manufacture capacity: spend re-reads through the descriptor and refuses.
#[test]
fn oversized_dead_letter_source_credit_record_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-oversized", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM8", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    // 1 KiB is the durable hard bound; one extra byte forces the descriptor read
    // to refuse before JSON parsing can invent a larger reservation.
    let oversized = vec![b'x'; 1025];
    fs::write(spool.source_credit_record_path_for_tests(), &oversized).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "an over-bound credit body must grant no capacity"
    );
    let error = publish_dead_letter_payload_for_claim_for_tests(&spool, &claim, &row)
        .err()
        .unwrap_or_else(|| panic!("oversized credit body must not admit the rejected copy"));
    assert!(
        error.contains("cannot fit within spool.max_bytes"),
        "unexpected quota diagnostic: {error}"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(!dead_letter_payload_path(&source).exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

/// Corrupt JSON through the locked inode must fail closed the same way: capacity
/// requires a format-versioned witness, not merely an exclusive lock.
#[test]
fn invalid_json_dead_letter_source_credit_record_grants_no_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-bad-json", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FM9", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    fs::write(
        spool.source_credit_record_path_for_tests(),
        br#"{"format_version":1,not-json"#,
    )
    .unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "an unparseable credit body must grant no capacity"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(spool.scan_stats_for_tests().unwrap().bytes <= max_bytes);
}

/// An extra hard link on the pinned source would survive terminal unlink, so the
/// reserved length is no longer the bytes removal will free. Capacity must drop
/// to zero even while the claim handle still holds the reservation in memory.
#[cfg(unix)]
#[test]
fn hardlinked_pinned_source_grants_no_dead_letter_credit() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-hardlinked-source", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FMA", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());
    assert_eq!(claim.source_credit_bytes_for_tests(), source_bytes);

    let alias = spool
        .namespace_root_for_tests()
        .join("pinned-source-hardlink-alias");
    fs::hard_link(claim.claim_path_for_tests(), &alias).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        0,
        "a hard-linked pinned source must not spend source-replacement capacity"
    );
    assert!(
        claim.holds_source_credit_for_tests(),
        "the reservation handle remains; only spendable capacity is zero"
    );
    assert!(claim.claim_path_for_tests().exists());
    assert!(alias.exists());
}

/// Spend binds capacity to the claim pathname's durable base. A different path
/// must not inherit another claim's reservation.
#[test]
fn source_credit_bytes_refuse_mismatched_claim_path() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-mismatch-path", 512);
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FMB", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let other = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FMC", &row);
    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(&spool, &other, &claim),
        0,
        "a reservation must not spend against a different claim pathname"
    );
    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(
            &spool,
            claim.claim_path_for_tests(),
            &claim
        ),
        row.len() as u64,
        "the live claim path must still spend"
    );
}

/// Non-UTF8 claim pathnames cannot derive a durable base name, so capacity fails
/// closed rather than inventing an unbound credit key.
#[cfg(unix)]
#[test]
fn source_credit_bytes_refuse_non_utf8_claim_path() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-credit-non-utf8", 512);
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FMD", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let bad = claim
        .claim_path_for_tests()
        .with_file_name(OsStr::from_bytes(b"bad\xffclaim.ndjson"));
    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(&spool, &bad, &claim),
        0,
        "a non-UTF8 claim pathname must grant no capacity"
    );
}

/// Same-UID substitution of the claim pathname with a different regular file
/// means the reservation no longer names bytes the terminal removal will free.
#[cfg(unix)]
#[test]
fn replaced_pinned_source_grants_no_dead_letter_credit() {
    let temp = tempfile::tempdir().unwrap();
    let row = padded_dead_letter_row("dl-replaced-source-credit", 4096);
    let source_bytes = row.len() as u64;
    let max_bytes = source_bytes + source_bytes / 2;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = plant_owned_spool_source(&spool, "01ARZ3NDEKTSV4RRFFQ69G5FME", &row);
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim");
    assert!(claim.holds_source_credit_for_tests());

    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let aside = spool.namespace_root_for_tests().join("pinned-source.aside");
    fs::rename(&claim_path, &aside).unwrap();
    fs::write(&claim_path, padded_dead_letter_row("dl-substitute", 4096)).unwrap();

    assert_eq!(
        probe_dead_letter_source_credit_bytes_for_tests(&spool, &claim_path, &claim),
        0,
        "a replaced claim pathname must grant no source-credit capacity"
    );
    assert!(
        claim.holds_source_credit_for_tests(),
        "memory still holds the reservation; spendable capacity is what fails closed"
    );
}

#[tokio::test]
async fn replay_stops_on_retryable_redirect_auth_408_429_and_5xx_without_removing_file() {
    for status in [302u16, 401u16, 403u16, 408u16, 429u16, 500u16, 503u16] {
        let server = MockServer::start().await;
        mount_status_sequence(&server, &[status]).await;

        let temp = tempfile::tempdir().unwrap();
        let spool = test_spool(&temp);
        let oldest = spool
            .write_events(&[sample_event(&format!("evt-retry-{status}"))])
            .unwrap();
        let newer = spool.write_events(&[sample_event("evt-blocked")]).unwrap();

        let err = replay_spool_once_for_tests(&spool, &server.uri())
            .await
            .err()
            .unwrap_or_else(|| panic!("retryable status must fail the replay tick"));
        assert!(
            err.contains(&format!("clickhouse returned HTTP {status}")),
            "unexpected error: {err}"
        );
        assert!(
            oldest.exists(),
            "retryable failure must retain the oldest file"
        );
        assert!(
            newer.exists(),
            "retryable failure must not advance past the oldest file"
        );
        assert!(
            !err.to_ascii_lowercase().contains("evt-"),
            "retryable errors must not include charge-record fields: {err}"
        );
    }
}

#[tokio::test]
async fn replay_stops_on_network_failure_without_removing_file() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool.write_events(&[sample_event("evt-net")]).unwrap();

    let err = replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .err()
        .unwrap_or_else(|| panic!("unreachable ClickHouse must be retryable"));
    assert!(
        err.contains("network") || err.contains("timeout") || err.contains("tls"),
        "unexpected error class: {err}"
    );
    assert!(path.exists(), "network failure must retain the spool file");
}

#[tokio::test]
async fn refused_connection_is_a_network_failure_whatever_the_url_says() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    spool.write_events(&[sample_event("evt-refused")]).unwrap();

    let err = replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/tls-certificate/")
        .await
        .expect_err("a refused connection must be retryable");
    assert!(err.contains("network"), "unexpected error class: {err}");
}

#[tokio::test]
async fn failed_tls_handshake_is_a_tls_failure() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Answers the ClientHello in plaintext, so the handshake cannot succeed.
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
            .await;
        let mut request = Vec::new();
        let _ = stream.read_to_end(&mut request).await;
    });

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    spool.write_events(&[sample_event("evt-tls")]).unwrap();

    let err = replay_spool_once_for_tests(&spool, &format!("https://{addr}/"))
        .await
        .expect_err("a failed handshake must be retryable");
    server.abort();
    assert!(err.contains("tls"), "unexpected error class: {err}");
}

#[tokio::test]
async fn replay_splits_413_payload_and_preserves_event_ids() {
    let server = MockServer::start().await;
    // Whole 4-row file -> 413, then each half of size 2 -> 200.
    mount_status_sequence(&server, &[413, 200, 200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let events = vec![
        sample_event("evt-split-a"),
        sample_event("evt-split-b"),
        sample_event("evt-split-c"),
        sample_event("evt-split-d"),
    ];
    let path = spool.write_events(&events).unwrap();

    replay_spool_once_with_batch_size_for_tests(&spool, &server.uri(), 4)
        .await
        .unwrap();

    assert!(
        !path.exists(),
        "split replay should consume the original file"
    );
    let requests = wait_for_requests(&server, 3).await;
    assert_eq!(requests.len(), 3);
    let bodies: Vec<String> = requests
        .iter()
        .map(|request| String::from_utf8(request.body.clone()).unwrap())
        .collect();
    assert!(bodies[0].contains("evt-split-a") && bodies[0].contains("evt-split-d"));
    let delivered = bodies[1..].join("\n");
    for id in ["evt-split-a", "evt-split-b", "evt-split-c", "evt-split-d"] {
        assert!(
            delivered.contains(id),
            "split replay must preserve event_id {id}; bodies={bodies:?}"
        );
    }
}

#[tokio::test]
async fn replay_dead_letters_single_row_413_then_replays_newer_file() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[413, 200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let oversized = spool.write_events(&[sample_event("evt-too-big")]).unwrap();
    let newer = spool
        .write_events(&[sample_event("evt-after-413")])
        .unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert_rejected_sidecar(&oversized, 413, "payload_too_large");
    assert!(
        !newer.exists(),
        "newer file must replay after single-row 413 dead-letter"
    );
    let requests = wait_for_requests(&server, 2).await;
    let last = String::from_utf8(requests.last().unwrap().body.clone()).unwrap();
    assert!(last.contains("evt-after-413"));
}

#[tokio::test]
async fn replay_partial_split_dead_letters_only_poison_row() {
    // Whole 2-row file -> 413, left row -> 400 permanent, right row -> 200.
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[413, 400, 200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool
        .write_events(&[sample_event("evt-bad-row"), sample_event("evt-good-row")])
        .unwrap();

    replay_spool_once_with_batch_size_for_tests(&spool, &server.uri(), 1)
        .await
        .unwrap();

    assert!(
        !path.exists(),
        "original file should be consumed after partial split"
    );
    assert_rejected_sidecar(&path, 400, "permanent_http");
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(dead_letter_meta_path(&path)).unwrap()).unwrap();
    assert_eq!(meta["rejected_rows"], 1);

    let requests = wait_for_requests(&server, 3).await;
    let delivered = String::from_utf8(requests[2].body.clone()).unwrap();
    assert!(delivered.contains("evt-good-row"));
}

#[tokio::test]
async fn replay_deletes_spool_only_after_empty_200_acknowledgement() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool.write_events(&[sample_event("evt-ack-ok")]).unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert!(
        !path.exists(),
        "complete empty HTTP 200 acknowledgement must delete the spool file"
    );
}

#[tokio::test]
async fn replay_dead_letters_http_200_exception_body_and_redacts_failure_context() {
    let server = MockServer::start().await;
    let exception_body =
        "Code: 60. DB::Exception: Table ferrum.charges_raw does not exist. password=super-secret";
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(exception_body))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool
        .write_events(&[sample_event("evt-exception-body")])
        .unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert_rejected_sidecar(&path, 200, "permanent_http");
    let meta_raw = fs::read_to_string(dead_letter_meta_path(&path)).unwrap();
    for forbidden in [
        "super-secret",
        "DB::Exception",
        "charges_raw does not exist",
        "evt-exception-body",
        "password",
    ] {
        assert!(
            !meta_raw.contains(forbidden),
            "dead-letter metadata must not retain response or charge contents ({forbidden}): {meta_raw}"
        );
    }
}

#[tokio::test]
async fn replay_dead_letters_http_200_exception_header() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).insert_header("X-ClickHouse-Exception-Code", "62"))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool
        .write_events(&[sample_event("evt-exception-header")])
        .unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();

    assert_rejected_sidecar(&path, 200, "permanent_http");
}

#[tokio::test]
async fn replay_keeps_spool_on_ambiguous_non_empty_200_acknowledgement() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not-an-exception-but-not-empty"))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let oldest = spool
        .write_events(&[sample_event("evt-ambiguous")])
        .unwrap();
    let newer = spool.write_events(&[sample_event("evt-blocked")]).unwrap();

    let err = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("ambiguous acknowledgement must be retryable"));
    assert!(
        err.contains("ambiguous") || err.contains("non-empty"),
        "unexpected error: {err}"
    );
    assert!(
        !err.contains("not-an-exception-but-not-empty"),
        "failure context must not echo the response body: {err}"
    );
    assert!(
        !err.contains("evt-ambiguous") && !err.contains("charge_total"),
        "failure context must not include charge contents: {err}"
    );
    assert!(oldest.exists(), "ambiguous ACK must retain the spool file");
    assert!(
        newer.exists(),
        "ambiguous ACK must not advance past the oldest file"
    );
}

#[tokio::test]
async fn replay_retries_after_ambiguous_acknowledgement_without_double_billing_identity_change() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_mock = Arc::clone(&calls);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            let idx = calls_for_mock.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                ResponseTemplate::new(200).set_body_string("temporary-ambiguous")
            } else {
                ResponseTemplate::new(200)
            }
        })
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool
        .write_events(&[sample_event("evt-idempotent-retry")])
        .unwrap();

    let first = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("first ambiguous ACK must keep the file"));
    assert!(first.contains("ambiguous") || first.contains("non-empty"));
    assert!(path.exists());

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .unwrap();
    assert!(
        !path.exists(),
        "second empty ACK must delete the spool file"
    );

    let requests = wait_for_requests(&server, 2).await;
    assert_eq!(requests.len(), 2);
    let bodies: Vec<String> = requests
        .iter()
        .map(|request| String::from_utf8(request.body.clone()).unwrap())
        .collect();
    assert!(
        bodies
            .iter()
            .all(|body| body.contains("evt-idempotent-retry")),
        "retry must resend the same event_id for ReplacingMergeTree idempotency"
    );
    assert_eq!(
        bodies[0], bodies[1],
        "retry payload bytes must stay identical"
    );
}
#[tokio::test]
async fn config_validation_rejects_buffer_max_bytes_and_spool_delivery_queue() {
    let temp = tempfile::tempdir().unwrap();
    let mut too_small = valid_config(temp.path());
    too_small["batch"]["buffer_max_bytes"] = json!(1);
    assert!(
        ApiChargebackSink::new(&too_small, PluginHttpClient::default(), "ferrum").is_err(),
        "tiny buffer_max_bytes must fail"
    );

    let mut bad_queue = valid_config(temp.path());
    bad_queue["spool"]["delivery_queue_capacity"] = json!(0);
    assert!(
        ApiChargebackSink::new(&bad_queue, PluginHttpClient::default(), "ferrum").is_err(),
        "zero delivery_queue_capacity must fail"
    );

    let mut ok = valid_config(temp.path());
    ok["batch"]["buffer_max_bytes"] = json!(16_777_216);
    ok["spool"]["delivery_queue_capacity"] = json!(128);
    ApiChargebackSink::new(&ok, PluginHttpClient::default(), "ferrum")
        .expect("valid byte-budget and delivery queue knobs must admit");
}

fn billable_summary(request_id: &str) -> TransactionSummary {
    let mut summary = TransactionSummary {
        namespace: "ferrum".to_string(),
        consumer_username: Some("alice".to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        proxy_id: Some("proxy-a".to_string()),
        proxy_name: Some("Payments".to_string()),
        response_status_code: 200,
        bytes_sent: 100,
        bytes_received: 200,
        grpc_request_messages: 0,
        grpc_response_messages: 0,
        ..TransactionSummary::default()
    };
    summary
        .metadata
        .insert(REQUEST_ID_METADATA_KEY.to_string(), request_id.to_string());
    summary
}

fn spool_delivery_totals() -> (u64, u64, u64) {
    let prom = render_prometheus();
    (
        prometheus_counter(&prom, "chargeback_sink_spool_jobs_enqueued_total"),
        prometheus_counter(&prom, "chargeback_sink_spool_jobs_written_total"),
        prometheus_counter(&prom, "chargeback_sink_spool_jobs_lost_total"),
    )
}

fn prometheus_counter(prom: &str, name: &str) -> u64 {
    let prefix = format!("{name} ");
    prom.lines()
        .find_map(|line| {
            let rest = line.strip_prefix(&prefix)?;
            if rest.starts_with('{') {
                return None;
            }
            rest.split_whitespace().next()?.parse().ok()
        })
        .unwrap_or(0)
}

async fn wait_condvar_flag(flag: Arc<(Mutex<bool>, Condvar)>) {
    tokio::task::spawn_blocking(move || {
        let (lock, cv) = &*flag;
        let mut guard = lock.lock().expect("condvar flag lock");
        while !*guard {
            guard = cv.wait(guard).expect("condvar flag wait");
        }
    })
    .await
    .expect("condvar flag wait task");
}

/// Accepts ClickHouse export connections and holds them open so the batching
/// flush worker stays inside `send_batch` (and therefore cannot drain the
/// capacity-1 mpsc). Dropping/releasing closes the sockets so in-flight HTTP
/// fails promptly instead of waiting out a mock delay or client timeout.
struct HeldClickHouseExport {
    url: String,
    first_accept: Arc<(Mutex<bool>, Condvar)>,
    release: Option<tokio::sync::oneshot::Sender<()>>,
    _task: tokio::task::JoinHandle<()>,
}

impl HeldClickHouseExport {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind held clickhouse listener");
        let addr = listener
            .local_addr()
            .expect("held clickhouse listener addr");
        let first_accept = Arc::new((Mutex::new(false), Condvar::new()));
        let first_accept_for_task = Arc::clone(&first_accept);
        let (release_tx, mut release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut release_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                {
                                    let (lock, cv) = &*first_accept_for_task;
                                    if let Ok(mut guard) = lock.lock() {
                                        *guard = true;
                                        cv.notify_all();
                                    }
                                }
                                held.push(stream);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            drop(held);
        });
        Self {
            url: format!("http://{addr}"),
            first_accept,
            release: Some(release_tx),
            _task: task,
        }
    }

    fn release_held_connections(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

impl Drop for HeldClickHouseExport {
    fn drop(&mut self) {
        self.release_held_connections();
    }
}

/// Deterministic BeforeWrite parking gate bound to the spool-write hook.
///
/// Readiness is published only after the writer has incremented `parked` and is
/// committed to blocking on `release` while still holding the release mutex.
/// Waiting on a looser "entered hook" flag published before that increment lets
/// observers race ahead and see `parked == 0` under scheduler pressure (the
/// hosted flake at issue #3433).
struct SpoolBeforeWriteGate {
    release: Mutex<bool>,
    release_cv: Condvar,
    parked: Mutex<usize>,
    parked_cv: Condvar,
    finished: Mutex<bool>,
    finished_cv: Condvar,
}

impl SpoolBeforeWriteGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            release: Mutex::new(false),
            release_cv: Condvar::new(),
            parked: Mutex::new(0),
            parked_cv: Condvar::new(),
            finished: Mutex::new(false),
            finished_cv: Condvar::new(),
        })
    }

    fn on_before_write(&self) {
        // Acquire release first so publishing parked commits us to waiting
        // before any observer can proceed from wait_until_parked.
        let mut release = self.release.lock().expect("release gate lock");
        {
            let mut parked = self.parked.lock().expect("parked gate lock");
            *parked = parked.saturating_add(1);
            self.parked_cv.notify_all();
        }
        while !*release {
            release = self.release_cv.wait(release).expect("release gate wait");
        }
        let mut parked = self.parked.lock().expect("parked gate lock");
        *parked = parked.saturating_sub(1);
    }

    fn on_after_write(&self) {
        let mut finished = self.finished.lock().expect("finished gate lock");
        *finished = true;
        self.finished_cv.notify_all();
    }

    fn parked_count(&self) -> usize {
        *self.parked.lock().expect("parked gate lock")
    }

    fn is_finished(&self) -> bool {
        *self.finished.lock().expect("finished gate lock")
    }

    fn is_released(&self) -> bool {
        *self.release.lock().expect("release gate lock")
    }

    fn diagnostic_snapshot(&self) -> String {
        format!(
            "parked={} finished={} released={}",
            self.parked_count(),
            self.is_finished(),
            self.is_released()
        )
    }

    /// Block until at least `min_parked` writers are inside BeforeWrite.
    ///
    /// Returns a bounded diagnostic when the gate is never reached instead of
    /// racing on a later parked-count assertion.
    fn wait_until_parked(&self, min_parked: usize, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let mut parked = self.parked.lock().expect("parked gate lock");
        while *parked < min_parked {
            let now = Instant::now();
            if now >= deadline {
                let parked_now = *parked;
                // Drop parked before reading sibling gate locks so we never
                // invert the release->parked order used by on_before_write.
                drop(parked);
                return Err(format!(
                    "spool BeforeWrite gate did not reach parked>={min_parked} within {timeout:?}; parked={parked_now} finished={} released={}",
                    self.is_finished(),
                    self.is_released()
                ));
            }
            let (next, wait_result) = self
                .parked_cv
                .wait_timeout(parked, deadline.saturating_duration_since(now))
                .expect("parked gate wait");
            parked = next;
            if wait_result.timed_out() && *parked < min_parked {
                let parked_now = *parked;
                drop(parked);
                return Err(format!(
                    "spool BeforeWrite gate did not reach parked>={min_parked} within {timeout:?}; parked={parked_now} finished={} released={}",
                    self.is_finished(),
                    self.is_released()
                ));
            }
        }
        Ok(())
    }

    fn wait_until_finished(&self) {
        let mut finished = self.finished.lock().expect("finished gate lock");
        while !*finished {
            finished = self.finished_cv.wait(finished).expect("finished gate wait");
        }
    }

    fn release_all(&self) {
        let mut release = self.release.lock().expect("release gate lock");
        *release = true;
        self.release_cv.notify_all();
    }
}

/// Clears the process-global spool write hook and opens any held release gate
/// even if the test panics mid-block.
struct ClearSpoolWriteHookOnDrop {
    gate: Arc<SpoolBeforeWriteGate>,
}

impl Drop for ClearSpoolWriteHookOnDrop {
    fn drop(&mut self) {
        self.gate.release_all();
        set_spool_write_hook_for_tests(None);
    }
}

#[test]
fn spool_before_write_gate_publishes_parked_before_waiters_return() {
    // Regression for #3433: readiness must not be observable while parked==0.
    let gate = SpoolBeforeWriteGate::new();
    let writer_gate = Arc::clone(&gate);
    let started = Arc::new(Barrier::new(2));
    let writer_started = Arc::clone(&started);

    let writer = thread::spawn(move || {
        writer_started.wait();
        writer_gate.on_before_write();
        writer_gate.on_after_write();
    });

    started.wait();
    gate.wait_until_parked(1, Duration::from_secs(5))
        .expect("writer must publish parked before waiters observe readiness");
    assert_eq!(
        gate.parked_count(),
        1,
        "wait_until_parked must not return while parked==0; {}",
        gate.diagnostic_snapshot()
    );
    assert!(
        !gate.is_finished(),
        "writer must remain inside BeforeWrite until release; {}",
        gate.diagnostic_snapshot()
    );

    gate.release_all();
    writer.join().expect("gated writer thread");
    assert_eq!(gate.parked_count(), 0);
    assert!(gate.is_finished());
}

#[test]
fn spool_before_write_gate_timeout_names_unreachable_gate_state() {
    let gate = SpoolBeforeWriteGate::new();
    let error = gate
        .wait_until_parked(1, Duration::from_millis(20))
        .err()
        .unwrap_or_else(|| panic!("an unreachable BeforeWrite gate must fail closed"));
    assert!(
        error.contains("did not reach parked>=1"),
        "timeout must name the missed parked threshold: {error}"
    );
    assert!(
        error.contains("parked=0"),
        "timeout must report parked count: {error}"
    );
    assert!(
        error.contains("finished=false"),
        "timeout must report finished state: {error}"
    );
    assert!(
        error.contains("released=false"),
        "timeout must report release state: {error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn logging_hook_returns_while_spool_write_is_deliberately_blocked() {
    // A long flush interval alone does not keep the capacity-1 mpsc occupied:
    // the flush worker drains into its local buffer immediately. Occupy the
    // worker instead by holding the export TCP connection open (batch size 1),
    // then release those sockets on teardown so HTTP fails promptly.
    let mut held_export = HeldClickHouseExport::start().await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(held_export.url);
    // Bound any stranded request, but teardown releases sockets so we do not
    // wait this out on the success path.
    config["clickhouse"]["timeout_ms"] = json!(60_000);
    config["batch"]["size"] = json!(1);
    // Use the maximum admitted interval; the held export socket, not this
    // timer, is what deterministically occupies the flush worker.
    config["batch"]["flush_interval_ms"] = json!(600_000);
    config["batch"]["buffer_capacity"] = json!(1);
    config["retry"]["max_attempts"] = json!(1);
    config["spool"]["delivery_queue_capacity"] = json!(8);
    config["spool"]["replay_interval_secs"] = json!(3600);

    let gate = SpoolBeforeWriteGate::new();
    let _clear_hook = ClearSpoolWriteHookOnDrop {
        gate: Arc::clone(&gate),
    };

    let hook_gate = Arc::clone(&gate);
    let hook_spool_dir = temp.path().to_path_buf();
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        // The hook slot is process-global: only gate this test's own spool.
        if !namespace_root.starts_with(&hook_spool_dir) {
            return;
        }
        match point {
            SpoolWriteHookPoint::BeforeWrite => hook_gate.on_before_write(),
            SpoolWriteHookPoint::AfterWrite => hook_gate.on_after_write(),
            // This test gates only the write boundary; quota-eviction snapshots
            // are not part of the stall it asserts.
            SpoolWriteHookPoint::BeforeNamespaceLock
            | SpoolWriteHookPoint::QuotaAdmissionReady
            | SpoolWriteHookPoint::QuotaInventoryTaken => {}
        }
    })));

    let (enqueued_baseline, written_baseline, lost_baseline) = spool_delivery_totals();

    let plugin =
        Arc::new(ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap());
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    // batch.size=1: the first log starts an export that parks on the held TCP
    // socket, so the flush worker cannot recv from the capacity-1 channel.
    plugin.log(&billable_summary("block-flush")).await;
    wait_condvar_flag(Arc::clone(&held_export.first_accept)).await;

    // Occupy the only channel slot while the flush worker remains inside HTTP.
    plugin.log(&billable_summary("fill-queue")).await;
    // High-water overflow (depth=1, capacity=1, watermark=80%) hands the event
    // to the bounded spool delivery worker, which blocks in write_events.
    plugin.log(&billable_summary("overflow-blocked")).await;

    // Wait on the parked count itself (not a looser "entered" flag) so readiness
    // is bound to the actual BeforeWrite gate under the release mutex.
    let wait_gate = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        wait_gate
            .wait_until_parked(1, Duration::from_secs(5))
            .expect("overflow spool write must park in BeforeWrite")
    })
    .await
    .expect("parked gate wait task");

    let (enqueued_while_blocked, written_while_blocked, lost_while_blocked) =
        spool_delivery_totals();
    assert!(
        enqueued_while_blocked > enqueued_baseline,
        "overflow must enqueue a spool job before the blocking write finishes; baseline={enqueued_baseline} observed={enqueued_while_blocked}"
    );
    assert_eq!(
        written_while_blocked, written_baseline,
        "no spool write may complete while the injected gate is held"
    );
    assert_eq!(
        lost_while_blocked, lost_baseline,
        "a blocked write must not be counted as a spool loss"
    );

    // While spool I/O remains blocked, another logging overflow must return
    // after a non-blocking try_enqueue (second job waits behind the first).
    let plugin_for_bounded_log = Arc::clone(&plugin);
    let bounded_log = tokio::spawn(async move {
        plugin_for_bounded_log
            .log(&billable_summary("overflow-while-blocked"))
            .await;
    });
    tokio::time::timeout(Duration::from_secs(1), bounded_log)
        .await
        .expect("logging hook must return without waiting for blocked spool I/O")
        .expect("bounded logging task must not panic");

    let (enqueued_after_hook, written_after_hook, lost_after_hook) = spool_delivery_totals();
    assert!(
        enqueued_after_hook > enqueued_while_blocked,
        "logging hook must enqueue while the prior spool write is still blocked"
    );
    assert_eq!(
        written_after_hook, written_baseline,
        "logging hook return must not wait for the blocked spool write"
    );
    assert_eq!(
        lost_after_hook, lost_baseline,
        "bounded overflow enqueue must not drop while the delivery queue has capacity"
    );
    assert!(
        gate.parked_count() > 0,
        "gated spool write must still be parked in BeforeWrite before release; {}",
        gate.diagnostic_snapshot()
    );
    assert!(
        !gate.is_finished(),
        "blocked spool write must not finish before release; {}",
        gate.diagnostic_snapshot()
    );

    let enqueued_during_gate = enqueued_after_hook - enqueued_baseline;

    gate.release_all();

    let finished_gate = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || finished_gate.wait_until_finished())
        .await
        .expect("finished gate wait task");

    // AfterWrite runs inside write_events; the delivery worker publishes
    // jobs_written only after spawn_blocking joins. Yield until our gated
    // jobs land without sleeping on the wall clock.
    let (enqueued_final, written_final, lost_final) = {
        let mut observed = spool_delivery_totals();
        for _ in 0..100_000 {
            if observed.1 >= written_baseline + enqueued_during_gate {
                break;
            }
            assert_eq!(
                observed.2, lost_baseline,
                "successful gated writes must not increment spool loss counters"
            );
            tokio::task::yield_now().await;
            observed = spool_delivery_totals();
        }
        observed
    };
    assert!(
        written_final >= written_baseline + enqueued_during_gate,
        "released spool writes must complete cleanly; enqueued_delta={enqueued_during_gate} written_baseline={written_baseline} written_final={written_final} lost_final={lost_final} enqueued_final={enqueued_final}"
    );
    assert_eq!(
        lost_final, lost_baseline,
        "successful gated writes must not increment spool loss counters"
    );
    assert!(
        disk_owned_bytes(temp.path()) > 0,
        "released spool write must leave durable owned spool bytes"
    );

    // Unblock the stranded export before dropping the plugin so teardown cannot
    // sit on the client timeout.
    held_export.release_held_connections();
    set_spool_write_hook_for_tests(None);
    drop(plugin);
}

fn queue_status_counters() -> (u64, u64, u64, u64, u64) {
    let status: Value = serde_json::from_str(&render_status_json()).expect("status json");
    let queue = &status["instances"][0]["queue"];
    (
        queue["depth"].as_u64().unwrap_or(0),
        queue["capacity"].as_u64().unwrap_or(0),
        queue["high_water_hits_total"].as_u64().unwrap_or(0),
        queue["high_water_diversions_total"].as_u64().unwrap_or(0),
        queue["full_drops_total"].as_u64().unwrap_or(0),
    )
}

/// Issue #3038: with spool disabled, high water is telemetry only and every
/// configured channel slot remains usable until the buffer is actually full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn no_spool_uses_full_buffer_capacity_past_high_water() {
    let baseline = render_prometheus();
    let diversions_baseline = prometheus_counter(
        &baseline,
        "chargeback_sink_queue_high_water_diversions_total",
    );
    let drops_baseline = prometheus_counter(&baseline, "chargeback_sink_queue_full_drops_total");
    let mut held_export = HeldClickHouseExport::start().await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(held_export.url);
    config["clickhouse"]["timeout_ms"] = json!(60_000);
    config["batch"]["size"] = json!(1);
    config["batch"]["flush_interval_ms"] = json!(600_000);
    config["batch"]["buffer_capacity"] = json!(10);
    config["retry"]["max_attempts"] = json!(1);
    config["spool"]["enabled"] = json!(false);

    let plugin =
        Arc::new(ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap());
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    // Park the flush worker inside HTTP so the capacity-10 channel stays full.
    plugin.log(&billable_summary("block-flush")).await;
    wait_condvar_flag(Arc::clone(&held_export.first_accept)).await;

    for idx in 0..10 {
        plugin
            .log(&billable_summary(&format!("fill-{idx:02}")))
            .await;
    }

    let (depth, capacity, high_water_hits, diversions, drops) = queue_status_counters();
    assert_eq!(capacity, 10, "status must report configured capacity");
    assert_eq!(
        depth, 10,
        "all configured no-spool channel slots must remain usable past 80% high water; depth={depth}"
    );
    assert!(
        high_water_hits > 0,
        "crossing high water must still emit telemetry; hits={high_water_hits}"
    );
    assert_eq!(
        diversions, 0,
        "no-spool high water must not divert; diversions={diversions}"
    );
    assert_eq!(
        drops, 0,
        "filling exactly to capacity must not count a full-buffer drop; drops={drops}"
    );

    let prom = render_prometheus();
    assert_eq!(
        prometheus_counter(&prom, "chargeback_sink_queue_high_water_diversions_total"),
        diversions_baseline
    );
    assert_eq!(
        prometheus_counter(&prom, "chargeback_sink_queue_full_drops_total"),
        drops_baseline
    );

    // The next item follows the configured full-buffer policy (drop).
    plugin.log(&billable_summary("overflow-full")).await;
    let (depth_after, _, _, diversions_after, drops_after) = queue_status_counters();
    assert_eq!(depth_after, 10, "full buffer depth must stay at capacity");
    assert_eq!(
        diversions_after, 0,
        "no-spool full buffer must not record a durable diversion"
    );
    assert_eq!(
        drops_after, 1,
        "the item past capacity must count as a true full-buffer drop"
    );
    let prom_after = render_prometheus();
    assert_eq!(
        prometheus_counter(&prom_after, "chargeback_sink_queue_full_drops_total"),
        drops_baseline + 1
    );
    assert_eq!(
        prometheus_counter(
            &prom_after,
            "chargeback_sink_queue_high_water_diversions_total"
        ),
        diversions_baseline
    );

    // A no-op replacement publishes a fresh instance, but cannot erase loss.
    let replacement =
        ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    replacement.start_background_tasks().unwrap();
    replacement.commit_background_tasks();
    assert_ne!(plugin.active_generation(), replacement.active_generation());
    assert_eq!(
        prometheus_counter(
            &render_prometheus(),
            "chargeback_sink_queue_full_drops_total"
        ),
        drops_baseline + 1
    );
    assert_eq!(
        queue_status_counters().4,
        0,
        "replacement diagnostics are local"
    );
    // The old hook is still in flight and can add truthful process loss after publication.
    plugin.log(&billable_summary("late-old-full")).await;
    assert_eq!(
        prometheus_counter(
            &render_prometheus(),
            "chargeback_sink_queue_full_drops_total"
        ),
        drops_baseline + 2
    );
    held_export.release_held_connections();
    drop(plugin);
    drop(replacement);
}

/// Issue #3038: with spool enabled, high-water diversion remains durable and is
/// counted separately from true full-buffer drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn spool_enabled_high_water_diversion_is_durable_and_distinct_from_drops() {
    let baseline = render_prometheus();
    let drops_baseline = prometheus_counter(&baseline, "chargeback_sink_queue_full_drops_total");
    let diversions_baseline = prometheus_counter(
        &baseline,
        "chargeback_sink_queue_high_water_diversions_total",
    );
    let mut held_export = HeldClickHouseExport::start().await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(held_export.url);
    config["clickhouse"]["timeout_ms"] = json!(60_000);
    config["batch"]["size"] = json!(1);
    config["batch"]["flush_interval_ms"] = json!(600_000);
    config["batch"]["buffer_capacity"] = json!(1);
    config["retry"]["max_attempts"] = json!(1);
    config["spool"]["delivery_queue_capacity"] = json!(8);
    config["spool"]["replay_interval_secs"] = json!(3600);

    let (enqueued_baseline, _, lost_baseline) = spool_delivery_totals();

    let plugin =
        Arc::new(ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap());
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    plugin.log(&billable_summary("block-flush")).await;
    wait_condvar_flag(Arc::clone(&held_export.first_accept)).await;

    // Fill the only channel slot so the next enqueue observes high water.
    plugin.log(&billable_summary("fill-queue")).await;
    plugin.log(&billable_summary("divert-high-water")).await;

    let (_, _, high_water_hits, diversions, drops) = queue_status_counters();
    assert!(
        high_water_hits > 0,
        "high-water telemetry must fire; hits={high_water_hits}"
    );
    assert!(
        diversions >= 1,
        "spool-enabled high water must durable-divert; diversions={diversions}"
    );
    assert_eq!(
        drops, 0,
        "durable high-water diversion must not count as a full-buffer drop"
    );

    let (enqueued_after, _, lost_after) = spool_delivery_totals();
    assert!(
        enqueued_after > enqueued_baseline,
        "high-water diversion must enqueue a spool delivery job"
    );
    assert_eq!(
        lost_after, lost_baseline,
        "successful high-water diversion must not count spool loss"
    );

    let prom = render_prometheus();
    assert!(
        prometheus_counter(&prom, "chargeback_sink_queue_high_water_diversions_total")
            > diversions_baseline
    );
    assert_eq!(
        prometheus_counter(&prom, "chargeback_sink_queue_full_drops_total"),
        drops_baseline
    );

    // The delivery worker persists through spawn_blocking. A fixed number of
    // yield_now calls can expire before that pool schedules the write when the
    // full unit suite is saturating the hosted runner, even though the durable
    // handoff is healthy. Wait on the actual filesystem postcondition with a
    // bounded wall-clock deadline instead.
    let owned_bytes = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let owned_bytes = disk_owned_bytes(temp.path());
            if owned_bytes > 0 {
                break owned_bytes;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("durable high-water spool write timed out");
    assert!(
        owned_bytes > 0,
        "high-water diversion must leave durable owned spool bytes"
    );

    held_export.release_held_connections();
    drop(plugin);
}

/// Saturated spool delivery must not report a successful high-water diversion or
/// enqueue, and must not masquerade as a full in-memory channel drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn saturated_spool_delivery_does_not_count_failed_high_water_diversion() {
    let mut held_export = HeldClickHouseExport::start().await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(held_export.url);
    config["clickhouse"]["timeout_ms"] = json!(60_000);
    config["batch"]["size"] = json!(1);
    config["batch"]["flush_interval_ms"] = json!(600_000);
    config["batch"]["buffer_capacity"] = json!(1);
    config["retry"]["max_attempts"] = json!(1);
    // Capacity 1: one job can sit in the delivery channel while the worker is
    // parked inside a blocked write, so the next high-water handoff is refused.
    config["spool"]["delivery_queue_capacity"] = json!(1);
    config["spool"]["replay_interval_secs"] = json!(3600);

    let gate = SpoolBeforeWriteGate::new();
    let _clear_hook = ClearSpoolWriteHookOnDrop {
        gate: Arc::clone(&gate),
    };
    let hook_gate = Arc::clone(&gate);
    let hook_spool_dir = temp.path().to_path_buf();
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        // The hook slot is process-global: only gate this test's own spool.
        if !namespace_root.starts_with(&hook_spool_dir) {
            return;
        }
        match point {
            SpoolWriteHookPoint::BeforeWrite => hook_gate.on_before_write(),
            SpoolWriteHookPoint::AfterWrite => hook_gate.on_after_write(),
            // Quota inventory snapshots are unrelated to the delivery-channel
            // saturation boundary this test intentionally stalls.
            SpoolWriteHookPoint::BeforeNamespaceLock
            | SpoolWriteHookPoint::QuotaAdmissionReady
            | SpoolWriteHookPoint::QuotaInventoryTaken => {}
        }
    })));

    let (_, _, spool_lost_baseline) = spool_delivery_totals();
    let enqueued_baseline = prometheus_counter(
        &render_prometheus(),
        "chargeback_sink_events_enqueued_total",
    );

    let plugin =
        Arc::new(ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap());
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    plugin.log(&billable_summary("block-flush")).await;
    wait_condvar_flag(Arc::clone(&held_export.first_accept)).await;
    plugin.log(&billable_summary("fill-queue")).await;

    // First high-water diversion is accepted and parks the delivery worker.
    plugin.log(&billable_summary("divert-accepted")).await;
    let wait_gate = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        wait_gate
            .wait_until_parked(1, Duration::from_secs(5))
            .expect("accepted diversion must park in BeforeWrite")
    })
    .await
    .expect("parked gate wait task");

    let (_, _, _, diversions_after_accept, drops_after_accept) = queue_status_counters();
    assert_eq!(
        diversions_after_accept, 1,
        "accepted high-water handoff must count exactly one diversion"
    );
    assert_eq!(drops_after_accept, 0);

    // Fill the only delivery-queue slot while the worker remains blocked.
    plugin.log(&billable_summary("divert-fills-delivery")).await;
    let (_, _, _, diversions_after_fill, _) = queue_status_counters();
    assert_eq!(
        diversions_after_fill, 2,
        "second accepted handoff must count a diversion while still durable"
    );
    let enqueued_before_reject = prometheus_counter(
        &render_prometheus(),
        "chargeback_sink_events_enqueued_total",
    );

    // Next high-water handoff must be refused by the saturated delivery queue.
    plugin.log(&billable_summary("divert-rejected")).await;

    let (_, _, _, diversions_after_reject, drops_after_reject) = queue_status_counters();
    assert_eq!(
        diversions_after_reject, diversions_after_fill,
        "refused spool-delivery handoff must not increment high-water diversions"
    );
    assert_eq!(
        drops_after_reject, 0,
        "spool-delivery saturation must not masquerade as a full-buffer drop"
    );

    let prom = render_prometheus();
    let enqueued_after = prometheus_counter(&prom, "chargeback_sink_events_enqueued_total");
    let (_, _, spool_lost_after) = spool_delivery_totals();
    assert!(
        spool_lost_after > spool_lost_baseline,
        "refused handoff must remain visible on spool loss counters"
    );
    assert_eq!(
        enqueued_after, enqueued_before_reject,
        "rejected diversion must not increment events_enqueued_total"
    );
    assert!(
        enqueued_before_reject > enqueued_baseline,
        "accepted channel/diversion admissions must still increment events_enqueued_total"
    );

    gate.release_all();
    let finished_gate = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || finished_gate.wait_until_finished())
        .await
        .expect("finished gate wait task");

    held_export.release_held_connections();
    drop(plugin);
}

#[test]
fn clickhouse_timeout_bound_keeps_claim_lease_above_delivery_budget() {
    let temp = tempfile::tempdir().unwrap();
    let mut raw = valid_config(temp.path());
    raw["clickhouse"]["timeout_ms"] = json!(600_000);
    raw["retry"]["max_attempts"] = json!(5);
    raw["retry"]["initial_delay_ms"] = json!(60_000);
    raw["retry"]["max_delay_ms"] = json!(60_000);
    let config: ApiChargebackSinkConfig = serde_json::from_value(raw.clone()).unwrap();
    let one_delivery_budget_secs = ((600_000u64 * 5) + (60_000u64 * 4)).div_ceil(1_000);
    assert!(
        spool_claim_lease_secs_for_tests(&config) > one_delivery_budget_secs,
        "claim lease must remain strictly above the accepted request/retry budget"
    );
    assert!(
        spool_claim_lease_secs_for_tests(&config) > 3_600,
        "a legitimate long delivery budget must not be truncated at one hour"
    );

    raw["clickhouse"]["timeout_ms"] = json!(600_001);
    let error = match ApiChargebackSink::new(&raw, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("timeout above the documented maximum must be rejected"),
        Err(error) => error,
    };
    assert!(
        error.contains("`clickhouse.timeout_ms` must be between 1 and 600000"),
        "unexpected error: {error}"
    );
}

#[test]
fn spool_path_component_rejects_or_encodes_escape_forms() {
    let hashed = [
        "../escape",
        "..\\escape",
        "/abs",
        "C:\\windows",
        "C:/windows",
        // Drive-relative forms carry no separator at all and still resolve
        // against a per-drive current directory on Windows.
        "C:",
        "d:data",
        r"\\?\C:\windows",
        r"\\.\pipe\x",
        "//unc/share",
        "\\\\server\\share",
        "has/slash",
        "has\\slash",
        ".",
        "..",
    ];
    for raw in hashed {
        let encoded = SpoolManager::encode_spool_path_component_for_tests(raw)
            .unwrap_or_else(|err| panic!("hostile component {raw:?} should encode: {err}"));
        assert!(
            encoded.starts_with("n_"),
            "hostile {raw:?} must be hashed, got {encoded}"
        );
        assert!(!encoded.contains('/') && !encoded.contains('\\') && !encoded.contains('\0'));
    }
    let nul_err = SpoolManager::encode_spool_path_component_for_tests("x\0y")
        .err()
        .unwrap_or_else(|| panic!("NUL must be rejected"));
    assert!(nul_err.contains("NUL"));
    let empty_err = SpoolManager::encode_spool_path_component_for_tests("   ")
        .err()
        .unwrap_or_else(|| panic!("a whitespace-only component must not become a path segment"));
    assert!(empty_err.contains("must not be empty"), "{empty_err}");
    assert_eq!(
        SpoolManager::encode_spool_path_component_for_tests("edge-0").unwrap(),
        "edge-0"
    );
}

#[test]
fn hostile_node_ids_stay_inside_the_configured_spool_root() {
    let temp = tempfile::tempdir().unwrap();
    let hostile = [
        "../../escape",
        "/etc",
        "C:\\Windows\\Temp",
        "\\\\server\\share",
        "//?/C:/x",
    ];
    for node_id in hostile {
        let settings = spool_settings(temp.path(), 1024 * 1024);
        let spool = SpoolManager::for_tests(settings, node_id)
            .unwrap_or_else(|err| panic!("hostile node id {node_id:?} must be encoded: {err}"));
        let root = spool.namespace_root_for_tests().to_path_buf();
        assert!(
            root.starts_with(temp.path()),
            "namespace {} escaped {}",
            root.display(),
            temp.path().display()
        );
        let written = spool.write_events(&[sample_event("evt-node")]).unwrap();
        assert!(written.starts_with(temp.path()));
        let relative = root.strip_prefix(temp.path()).unwrap();
        for component in relative.components() {
            let text = component.as_os_str().to_string_lossy().to_string();
            assert!(!text.contains('/'), "component leaked a separator: {text}");
            assert!(!text.contains('\\'), "component leaked a separator: {text}");
            assert_ne!(text, "..", "component escaped the root");
        }
    }
}

#[test]
fn sibling_instances_never_share_a_spool_namespace() {
    let temp = tempfile::tempdir().unwrap();
    let sink_a = SpoolOwnerSpec {
        node_id: "node-a",
        plugin_config_id: "plugin-a",
        ferrum_namespace: "tenant-a",
        destination_endpoint: "http://ch-a:8123",
        database: "ledger_a",
        table: "charges_a",
    };
    let sink_b = SpoolOwnerSpec {
        node_id: "node-a",
        plugin_config_id: "plugin-b",
        ferrum_namespace: "tenant-b",
        destination_endpoint: "http://ch-b:8123",
        database: "ledger_b",
        table: "charges_b",
    };
    let settings_a = spool_settings(temp.path(), 1024 * 1024);
    let settings_b = spool_settings(temp.path(), 1024 * 1024);
    let a = SpoolManager::for_tests_with_owner(settings_a, &sink_a, 1).unwrap();
    let b = SpoolManager::for_tests_with_owner(settings_b, &sink_b, 2).unwrap();

    assert_ne!(
        a.namespace_root_for_tests(),
        b.namespace_root_for_tests(),
        "distinct plugin/ledger/destination identities must not share a namespace"
    );
    assert_ne!(a.owner_tag_for_tests(), b.owner_tag_for_tests());

    let path_a = a.write_events(&[sample_event("evt-a")]).unwrap();
    let path_b = b.write_events(&[sample_event("evt-b")]).unwrap();
    assert!(path_a.starts_with(a.namespace_root_for_tests()));
    assert!(path_b.starts_with(b.namespace_root_for_tests()));

    // Neither instance can see, replay, or evict the other's records.
    let replayable_a = a.list_replayable_spool_files_for_tests().unwrap();
    let replayable_b = b.list_replayable_spool_files_for_tests().unwrap();
    assert_eq!(replayable_a, vec![path_a.clone()]);
    assert_eq!(replayable_b, vec![path_b.clone()]);
    assert!(path_a.exists());
    assert!(path_b.exists());
}

#[test]
fn only_the_ferrum_namespace_differing_still_partitions_the_spool() {
    let temp = tempfile::tempdir().unwrap();
    let mut ledger_a = test_owner_spec("node-a");
    ledger_a.ferrum_namespace = "tenant-a";
    let mut ledger_b = test_owner_spec("node-a");
    ledger_b.ferrum_namespace = "tenant-b";

    let root_a = SpoolManager::namespace_root_path_for_tests(temp.path(), &ledger_a).unwrap();
    let root_b = SpoolManager::namespace_root_path_for_tests(temp.path(), &ledger_b).unwrap();
    assert_ne!(
        root_a, root_b,
        "two ledgers on one node/plugin/destination must not share a namespace"
    );
    let tag_a = SpoolManager::owner_tag_of_spec_for_tests(&ledger_a);
    let tag_b = SpoolManager::owner_tag_of_spec_for_tests(&ledger_b);
    assert_eq!(tag_a.len(), 32, "per-file owner tags must retain 128 bits");
    assert_eq!(tag_b.len(), 32, "per-file owner tags must retain 128 bits");
    assert_ne!(tag_a, tag_b, "per-file owner tags must differ per ledger");
}

#[test]
fn spool_metadata_owner_mismatch_fails_closed_without_mutating_records() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let record = spool.write_events(&[sample_event("evt-owned")]).unwrap();

    let meta_path = spool.namespace_root_for_tests().join("spool.meta.json");
    let raw = fs::read_to_string(&meta_path).unwrap();
    let mut meta: Value = serde_json::from_str(&raw).unwrap();
    meta["table"] = json!("someone_elses_table");
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();

    let err = spool
        .list_replayable_spool_files_for_tests()
        .err()
        .unwrap_or_else(|| panic!("mismatched ownership metadata must fail closed"));
    assert!(
        err.contains("does not match this sink identity"),
        "unexpected error: {err}"
    );
    assert!(
        record.exists(),
        "a failed ownership check must never delete billing records"
    );

    // Restoring the record makes replay listing work again.
    fs::write(&meta_path, raw).unwrap();
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert_eq!(replayable, vec![record]);
}

/// Issue #7115: only the full owner tag binds a record. A record whose name
/// carries a truncated (16-character) tag is not this identity's record.
#[test]
fn truncated_owner_tag_records_are_not_replayed() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let current_record = spool
        .write_events(&[sample_event("evt-truncated-owner-tag")])
        .unwrap();
    let current_tag = spool.owner_tag_for_tests();
    let truncated_tag = &current_tag[..16];

    let truncated_name = current_record
        .file_name()
        .unwrap()
        .to_string_lossy()
        .replace(current_tag, truncated_tag);
    let truncated_record = current_record.with_file_name(truncated_name);
    fs::rename(&current_record, &truncated_record).unwrap();

    assert!(
        spool
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "a truncated owner tag must not make a record replayable"
    );
    assert!(
        spool
            .claim_replay_file_for_tests(&truncated_record)
            .is_err(),
        "a truncated owner tag must not make a record claimable"
    );
    assert!(truncated_record.exists());
}

#[test]
fn oversized_namespace_metadata_fails_closed_without_mutating_records() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let record = spool.write_events(&[sample_event("evt-owned")]).unwrap();

    // A same-UID actor can inflate the manifest without knowing this owner's
    // tag, because it is read before ownership is established. The bounded read
    // must reject it rather than allocating it inside the billing process.
    let meta_path = spool.namespace_root_for_tests().join("spool.meta.json");
    let raw = fs::read_to_string(&meta_path).unwrap();
    let mut planted = raw.as_bytes().to_vec();
    planted.resize(256 * 1024, b' ');
    fs::write(&meta_path, &planted).unwrap();

    let err = spool
        .list_replayable_spool_files_for_tests()
        .err()
        .unwrap_or_else(|| panic!("an oversized ownership manifest must fail closed"));
    assert!(err.contains("artifact bound"), "unexpected error: {err}");
    assert!(
        record.exists(),
        "a rejected manifest must never delete billing records"
    );

    fs::write(&meta_path, raw).unwrap();
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert_eq!(replayable, vec![record]);
}

#[test]
fn foreign_owner_tagged_records_are_never_replayed_or_evicted() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-own");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let settings = spool_settings(temp.path(), encoded_len);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();

    // A record carrying a different owner tag, planted inside our namespace.
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let foreign = day.join("00000000000000000000000000.0123456789abcdef0123456789abcdef.ndjson");
    fs::write(&foreign, vec![b'x'; encoded_len as usize]).unwrap();

    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "a foreign-owned record must never enter the replay set"
    );
    assert_eq!(
        spool.unbound_record_counts_for_tests(),
        (1, 0),
        "a foreign record discovered after prepare must update live status metrics"
    );
    let owned = spool.list_owned_spool_files_for_tests().unwrap();
    assert!(
        owned.contains(&foreign),
        "a foreign-owned record still counts toward the quota"
    );

    // Quota pressure must fail closed rather than delete another owner's data.
    let err = spool
        .write_events(std::slice::from_ref(&event))
        .err()
        .unwrap_or_else(|| panic!("eviction must not be able to reclaim another owner's bytes"));
    assert!(
        err.contains("owned by another identity"),
        "unexpected error: {err}"
    );
    assert!(
        foreign.exists(),
        "a foreign-owned record must survive quota pressure"
    );
}

#[test]
fn spool_scan_ignores_symlinks_and_stays_in_namespace() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("secret.ndjson");
    fs::write(&outside_file, b"{\"event_id\":\"leaked\"}\n").unwrap();

    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let link = spool.namespace_root_for_tests().join("escape-link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(outside.path(), &link).unwrap();

    let owned = spool.list_owned_spool_files_for_tests().unwrap();
    let root = spool.namespace_root_for_tests().to_path_buf();
    assert!(
        owned.iter().all(|path| path.starts_with(&root)),
        "owned listing must stay inside the managed namespace"
    );
    assert!(
        owned.iter().all(|path| path != &outside_file),
        "symlink targets outside the namespace must not be collected"
    );
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(replayable.is_empty());
    assert!(
        outside_file.exists(),
        "maintenance must never delete through a symlink"
    );
}

#[test]
fn spool_walk_bounds_empty_directory_entries() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let root = spool.namespace_root_for_tests();
    for index in 0..8 {
        fs::create_dir(root.join(format!("empty-{index}"))).unwrap();
    }
    let error = spool
        .list_owned_spool_files_with_entry_limit_for_tests(5)
        .err()
        .unwrap_or_else(|| panic!("empty directories must count toward the traversal bound"));
    assert!(
        error.contains("max entry count (5)"),
        "unexpected error: {error}"
    );
}

#[cfg(unix)]
#[test]
fn configured_spool_directory_symlink_is_rejected_before_write_probe() {
    let parent = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let linked_spool = parent.path().join("spool-link");
    std::os::unix::fs::symlink(outside.path(), &linked_spool).unwrap();

    let error = match SpoolManager::for_tests(spool_settings(&linked_spool, 1024 * 1024), "node-a")
    {
        Err(error) => error,
        Ok(_) => panic!("a symlinked spool root must fail before its write probe"),
    };
    assert!(
        error.contains("symlinked spool path"),
        "unexpected error: {error}"
    );
    assert!(
        fs::read_dir(outside.path()).unwrap().next().is_none(),
        "failed preparation must not create or truncate files through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn namespace_root_symlink_swap_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let root = spool.namespace_root_for_tests().to_path_buf();
    let saved = root.with_extension("original");
    fs::rename(&root, &saved).unwrap();

    fs::copy(
        saved.join("spool.meta.json"),
        outside.path().join("spool.meta.json"),
    )
    .unwrap();
    let outside_day = outside.path().join("20260524");
    fs::create_dir(&outside_day).unwrap();
    let outside_record = outside_day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FBC"));
    fs::write(&outside_record, b"{}\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), &root).unwrap();

    let error = spool
        .list_replayable_spool_files_for_tests()
        .err()
        .unwrap_or_else(|| panic!("a swapped namespace-root symlink must fail closed"));
    assert!(
        error.contains("symlinked spool path") || error.contains("canonical target"),
        "unexpected error: {error}"
    );
    assert!(
        outside_record.exists(),
        "failed-closed maintenance must not mutate the replacement tree"
    );

    fs::remove_file(&root).unwrap();
    fs::rename(&saved, &root).unwrap();
}

#[cfg(unix)]
#[test]
fn spool_scan_survives_directory_cycles_and_bounds_depth() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let root = spool.namespace_root_for_tests().to_path_buf();

    // Self-referential loop: the walk must terminate instead of recursing.
    let loop_dir = root.join("20260524");
    fs::create_dir_all(&loop_dir).unwrap();
    std::os::unix::fs::symlink(&root, loop_dir.join("loop")).unwrap();
    let owned = spool.list_owned_spool_files_for_tests().unwrap();
    assert!(owned.iter().all(|path| path.starts_with(&root)));

    // Depth beyond the traversal bound is reported, never followed silently.
    let mut deep = root.clone();
    for index in 0..12 {
        deep = deep.join(format!("d{index}"));
    }
    fs::create_dir_all(&deep).unwrap();
    let record = deep.join(owned_data_name("00000000000000000000000009"));
    fs::write(&record, b"{}\n").unwrap();
    let err = spool
        .list_owned_spool_files_for_tests()
        .err()
        .unwrap_or_else(|| panic!("traversal beyond the depth bound must fail closed"));
    assert!(err.contains("max depth"), "unexpected error: {err}");
}

#[test]
fn reload_generation_does_not_delete_a_live_peer_temp() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let gen1 = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 11)
        .unwrap();

    let day = gen1.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let final_path = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FAV"));
    let active_tmp = gen1.write_temp_path_for_tests(&final_path).unwrap();
    fs::write(&active_tmp, b"partial").unwrap();
    // Model generation 11 mid-write: its temp path is leased for this process.
    let lease = SpoolManager::hold_live_spool_path_for_tests(&active_tmp);

    // A replacement generation runs first-prepare reconciliation while the older
    // accepted generation is still mid-write.
    let gen2 = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 12)
        .unwrap();
    assert!(
        active_tmp.exists(),
        "a replacement generation must not unlink a live peer's active temp"
    );
    drop(gen2);

    // Once the writer releases the lease, a later generation reconciles it.
    drop(lease);
    drop(gen1);
    let gen3 = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 13)
        .unwrap();
    assert!(
        !active_tmp.exists(),
        "an abandoned same-process temp must be reconciled once no writer holds it"
    );
    drop(gen3);
}

#[test]
fn manifest_write_does_not_collide_with_a_peer_manifest_temp() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let root = SpoolManager::namespace_root_path_for_tests(temp.path(), &spec).unwrap();
    fs::create_dir_all(&root).unwrap();

    // A peer generation or peer process sharing this volume is mid-publish on
    // its own ownership manifest. A fixed `spool.meta.json.tmp` would make this
    // path the same name for every writer: `create_new` would fail and the
    // rollback would then unlink the peer's live temp and the manifest itself.
    let peer_tmp = root.join("spool.meta.json.tmp");
    fs::write(&peer_tmp, b"peer in-progress manifest").unwrap();

    let spool = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 41)
        .unwrap();
    let manifest = spool.namespace_root_for_tests().join("spool.meta.json");

    assert!(
        peer_tmp.exists(),
        "publishing the ownership manifest must not unlink a peer writer's temp"
    );
    assert_eq!(
        fs::read(&peer_tmp).unwrap(),
        b"peer in-progress manifest".to_vec(),
        "a peer writer's manifest temp must not be truncated or overwritten"
    );
    assert!(
        manifest.is_file(),
        "the ownership manifest must still be published"
    );
}

#[test]
fn admission_eviction_never_unlinks_a_live_peer_generation_temp() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let event = sample_event("evt-live-temp");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    // Room for exactly one encoded record, so the planted temp blocks admission.
    let settings = spool_settings(temp.path(), encoded_len);

    let gen1 = SpoolManager::for_tests_with_owner(settings.clone(), &spec, 21).unwrap();
    let day = gen1.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let final_path = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB1"));
    let active_tmp = gen1.write_temp_path_for_tests(&final_path).unwrap();
    fs::write(&active_tmp, vec![0u8; encoded_len as usize]).unwrap();
    // Generation 21 is mid-publish: payload written and fsynced, rename pending.
    let lease = SpoolManager::hold_live_spool_path_for_tests(&active_tmp);

    // A replacement generation holds its own writer lock, so only the shared
    // live-path set can stop its quota eviction from unlinking that temp.
    let gen2 = SpoolManager::for_tests_with_owner(settings.clone(), &spec, 22).unwrap();
    let err = gen2
        .write_events(std::slice::from_ref(&event))
        .err()
        .unwrap_or_else(|| panic!("admission must fail closed rather than evict a live peer temp"));
    assert!(
        err.contains("cannot fit within spool.max_bytes"),
        "unexpected error: {err}"
    );
    assert!(
        active_tmp.exists(),
        "eviction must never unlink a peer generation's in-progress temp"
    );

    // Once the writer releases the lease the same quota pressure reclaims it.
    drop(lease);
    let written = gen2.write_events(std::slice::from_ref(&event)).unwrap();
    assert!(written.exists());
    assert!(
        !active_tmp.exists(),
        "an abandoned same-process temp stays reclaimable under quota pressure"
    );
}

#[test]
fn admission_eviction_never_unlinks_a_fresh_peer_process_temp() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let event = sample_event("evt-peer-temp");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let settings = spool_settings(temp.path(), encoded_len);

    // Production stale-temp horizon: another process's fresh temp is protected.
    let spool = SpoolManager::for_tests_with_owner_faults_and_ages(
        settings.clone(),
        &spec,
        31,
        SpoolFsFault::None,
        300,
        300,
    )
    .unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let peer_tmp = day.join(format!(
        "{}.write-deadbeefdeadbeefdeadbeefdeadbeef-7.tmp",
        owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB2")
    ));
    fs::write(&peer_tmp, vec![0u8; encoded_len as usize]).unwrap();

    let err = spool
        .write_events(std::slice::from_ref(&event))
        .err()
        .unwrap_or_else(|| {
            panic!("a peer process's fresh temp must not be evicted to admit a write")
        });
    assert!(
        err.contains("cannot fit within spool.max_bytes"),
        "unexpected error: {err}"
    );
    assert!(
        peer_tmp.exists(),
        "eviction must respect the stale-temp horizon for peer-process temps"
    );

    // With the horizon elapsed the same temp is reconciled and the write fits.
    let reclaiming = SpoolManager::for_tests_with_owner_faults_and_ages(
        settings,
        &spec,
        32,
        SpoolFsFault::None,
        0,
        300,
    )
    .unwrap();
    assert!(
        !peer_tmp.exists(),
        "an expired peer-process temp is reconciled at first prepare"
    );
    let written = reclaiming
        .write_events(std::slice::from_ref(&event))
        .unwrap();
    assert!(written.exists());
}

#[test]
fn compressed_spool_record_expanding_past_its_bound_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let bomb_plain = vec![b'\n'; 2 * 1024 * 1024];
    let bomb = zstd_frame_within_ratio_window(&bomb_plain, false);
    assert!(
        bomb.len() < 4096,
        "the fixture must exercise a high compression ratio"
    );
    let bomb_path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FB3.ndjson.zst");
    fs::write(&bomb_path, &bomb).unwrap();
    let err = decode_spool_file_for_tests(&bomb_path)
        .err()
        .unwrap_or_else(|| panic!("a high-ratio archive must not expand without bound"));
    assert!(
        err.contains("decoded-byte bound"),
        "unexpected error: {err}"
    );

    // A record within the expansion allowance still decodes normally.
    let (ok_plain, ok_rows) = compressible_json_rows(512 * 1024);
    let ok = encode_spool_bytes_for_tests(&ok_plain, SpoolCompression::Zstd).unwrap();
    let ok_path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FB4.ndjson.zst");
    fs::write(&ok_path, &ok).unwrap();
    let decoded = decode_spool_file_for_tests(&ok_path).unwrap();
    assert_eq!(decoded, ok_rows);
}

/// A zstd frame whose back-reference window (1 MiB) fits the window replay
/// grants a frame at the ratio floor, so the bounded streaming reader refuses an
/// oversized frame by its decoded-byte bound rather than by its window cap.
/// `declare_size` records the decompressed size in the frame header.
fn zstd_frame_within_ratio_window(bytes: &[u8], declare_size: bool) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 0).unwrap();
    encoder.window_log(20).unwrap();
    if declare_size {
        encoder
            .set_pledged_src_size(Some(bytes.len() as u64))
            .unwrap();
    }
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Highly compressible JSONEachRow rows totalling about `total_bytes`, as the
/// spool file bytes (trailing newline) and as the rows the bounded streaming
/// reader yields (joined by `\n`).
fn compressible_json_rows(total_bytes: usize) -> (Vec<u8>, String) {
    const ROW_PAD: usize = 64 * 1024;
    let rows: Vec<String> = (0..total_bytes.div_ceil(ROW_PAD))
        .map(|index| format!(r#"{{"row":{index},"pad":"{}"}}"#, "a".repeat(ROW_PAD)))
        .collect();
    let joined = rows.join("\n");
    let mut file = joined.clone().into_bytes();
    file.push(b'\n');
    (file, joined)
}

#[test]
fn spool_replay_caps_large_encoded_and_decoded_artifacts_absolutely() {
    let hard_limit = spool_artifact_byte_limit_for_tests();
    assert_eq!(
        spool_decompression_limit_for_tests(u64::MAX),
        hard_limit,
        "the ratio allowance must never bypass the absolute artifact ceiling"
    );

    // A sparse file proves the encoded-size boundary is checked from metadata
    // before replay attempts to allocate or read its attacker-selected length.
    let temp = tempfile::tempdir().unwrap();
    let oversized_path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FB5.ndjson");
    let oversized = fs::File::create(&oversized_path).unwrap();
    oversized.set_len(hard_limit.saturating_add(1)).unwrap();
    drop(oversized);
    let err = decode_spool_file_for_tests(&oversized_path)
        .err()
        .unwrap_or_else(|| panic!("an oversized raw artifact must fail before allocation"));
    assert!(
        err.contains("hard") && err.contains("artifact bound"),
        "unexpected error: {err}"
    );
}

#[test]
fn peer_process_temp_is_quota_owned_and_never_a_replay_candidate() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    // A peer process's in-progress temp: a different process tag.
    let peer_tmp = day.join(format!(
        "{}.write-deadbeefdeadbeefdeadbeefdeadbeef-7.tmp",
        owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FAW")
    ));
    fs::write(&peer_tmp, b"peer-partial").unwrap();

    let owned = spool.list_owned_spool_files_for_tests().unwrap();
    assert!(
        owned.contains(&peer_tmp),
        "a peer temp still counts toward the quota"
    );
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "an in-progress temp is never a replay candidate"
    );

    // Test managers use a zero stale age, so a later generation's first prepare
    // reconciles the foreign temp instead of leaving it forever.
    let next = SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    assert!(
        !peer_tmp.exists(),
        "a stale peer temp is reconciled once past the stale age"
    );
    drop(next);
}

#[test]
fn atomic_spool_write_fault_injection_surfaces_before_success() {
    let temp = tempfile::tempdir().unwrap();
    let final_path = temp.path().join("batch.ndjson");
    let tmp_path = temp.path().join("batch.ndjson.tmp");
    let mut faults = vec![SpoolFsFault::FileSync, SpoolFsFault::Rename];
    if cfg!(unix) {
        faults.push(SpoolFsFault::DirOpen);
        faults.push(SpoolFsFault::DirSync);
    }
    for fault in faults {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&final_path);
        let err = write_private_file_atomically_with_fault_for_tests(
            &tmp_path,
            &final_path,
            b"{\"ok\":true}\n",
            fault,
            SpoolFinalOwnership::Unique,
        )
        .err()
        .unwrap_or_else(|| panic!("an injected durable-write fault must fail the write"));
        assert!(
            err.contains("injected fault"),
            "unexpected error for {fault:?}: {err}"
        );
        assert!(
            !final_path.exists(),
            "a faulted write must not publish for {fault:?}"
        );
        assert!(
            !tmp_path.exists(),
            "a faulted write must clean its temp for {fault:?}"
        );
    }
    // The unfaulted path still publishes durably.
    write_private_file_atomically_for_tests(
        &tmp_path,
        &final_path,
        b"{\"ok\":true}\n",
        SpoolFinalOwnership::Unique,
    )
    .unwrap();
    assert!(final_path.exists());
}

#[test]
fn rollback_before_rename_preserves_a_peer_published_shared_final() {
    // `spool.meta.json` is one shared name for every writer of a namespace, so a
    // writer that fails before its own rename must never unlink the manifest a
    // peer already published.
    let temp = tempfile::tempdir().unwrap();
    let final_path = temp.path().join("spool.meta.json");
    let peer_bytes: &[u8] = b"{\"published_by\":\"peer\"}\n";
    fs::write(&final_path, peer_bytes).unwrap();

    for fault in [SpoolFsFault::FileSync, SpoolFsFault::Rename] {
        let tmp_path = temp
            .path()
            .join(format!("spool.meta.json.write-{fault:?}.tmp"));
        let err = write_private_file_atomically_with_fault_for_tests(
            &tmp_path,
            &final_path,
            b"{\"published_by\":\"me\"}\n",
            fault,
            SpoolFinalOwnership::Shared,
        )
        .err()
        .unwrap_or_else(|| panic!("an injected pre-rename fault must fail the write"));
        assert!(
            err.contains("injected fault"),
            "unexpected error for {fault:?}: {err}"
        );
        assert!(
            !err.contains("rollback cleanup also failed"),
            "a clean rollback must not report a cleanup failure for {fault:?}: {err}"
        );
        assert!(
            !tmp_path.exists(),
            "rollback must still remove this attempt's own temp for {fault:?}"
        );
        assert_eq!(
            fs::read(&final_path).unwrap(),
            peer_bytes,
            "rollback must not unlink a final path this attempt never published ({fault:?})"
        );
    }
}

#[cfg(unix)]
#[test]
fn rollback_after_rename_never_unlinks_a_shared_final() {
    // Both post-rename interleavings of the shared manifest name. A path unlink
    // cannot be made atomic with any proof of which file the name currently
    // resolves to, so the shared final is simply never unlinked: with a peer
    // replacement the peer's newer publication survives, and without one this
    // attempt's own unsynced bytes stay put for the next prepare to validate or
    // regenerate. Either way the durability error is still reported.
    let temp = tempfile::tempdir().unwrap();

    // (a) A peer republishes the shared name between this attempt's rename and
    // its failing directory fsync.
    let raced_final = temp.path().join("raced.spool.meta.json");
    let raced_tmp = temp.path().join("raced.spool.meta.json.write-race.tmp");
    let err = write_private_file_atomically_with_fault_for_tests(
        &raced_tmp,
        &raced_final,
        b"{\"published_by\":\"me\"}\n",
        SpoolFsFault::PeerRepublishThenDirSync,
        SpoolFinalOwnership::Shared,
    )
    .err()
    .unwrap_or_else(|| panic!("an injected directory-sync fault must fail the write"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert!(
        !err.contains("rollback cleanup also failed"),
        "a clean rollback must not report a cleanup failure: {err}"
    );
    assert!(
        !raced_tmp.exists(),
        "rollback must still remove this attempt's own temp"
    );
    assert_eq!(
        fs::read(&raced_final).unwrap(),
        PEER_REPUBLISH_MARKER,
        "rollback must not unlink a peer publication that replaced this attempt's rename"
    );

    // (b) No peer replacement at all: the entry is still this attempt's bytes,
    // and it is still left in place rather than unlinked by path.
    let quiet_final = temp.path().join("quiet.spool.meta.json");
    let quiet_tmp = temp.path().join("quiet.spool.meta.json.write-quiet.tmp");
    let mine: &[u8] = b"{\"published_by\":\"me\"}\n";
    let err = write_private_file_atomically_with_fault_for_tests(
        &quiet_tmp,
        &quiet_final,
        mine,
        SpoolFsFault::DirSync,
        SpoolFinalOwnership::Shared,
    )
    .err()
    .unwrap_or_else(|| panic!("an injected directory-sync fault must fail the write"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert!(
        !quiet_tmp.exists(),
        "rollback must still remove this attempt's own temp"
    );
    assert_eq!(
        fs::read(&quiet_final).unwrap(),
        mine,
        "an unsynced shared final is left for the next prepare, not unlinked by path"
    );
}

#[cfg(unix)]
#[test]
fn rollback_after_rename_removes_a_unique_final() {
    // The counterpart to the shared case: a ULID-derived name has no other
    // legitimate protocol writer, so when the entry at it is still provably this
    // attempt's own unsynced publication, rollback of a post-rename failure
    // unlinks it. The "never delete" rule stays scoped to shared names only.
    let temp = tempfile::tempdir().unwrap();
    let final_path = temp.path().join(format!("{}.owner-tag.ndjson", new_ulid()));
    let tmp_path = temp.path().join("unique.write-own.tmp");

    let err = write_private_file_atomically_with_fault_for_tests(
        &tmp_path,
        &final_path,
        b"{\"ok\":true}\n",
        SpoolFsFault::DirSync,
        SpoolFinalOwnership::Unique,
    )
    .err()
    .unwrap_or_else(|| panic!("an injected directory-sync fault must fail the write"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert!(
        !err.contains("rollback cleanup also failed"),
        "a clean rollback must not report a cleanup failure: {err}"
    );
    assert!(
        !final_path.exists(),
        "an unsynced publication at a uniquely owned name must be rolled back"
    );
    assert!(
        !tmp_path.exists(),
        "rollback must still remove this attempt's own temp"
    );
}

#[cfg(unix)]
#[test]
fn rollback_after_rename_preserves_a_peer_replacement_at_a_unique_final() {
    // `Unique` says only that no other *legitimate protocol writer* publishes to
    // the generated name. It is not proof that a hostile same-UID actor cannot
    // atomically replace that pathname — and the window between this attempt's
    // rename and its failing parent-directory fsync is exactly where such a
    // replacement lands. Rollback is bound to the writer descriptor this attempt
    // keeps open across both steps, so the replacement survives byte-for-byte
    // and only the primary durability error comes back.
    let temp = tempfile::tempdir().unwrap();
    let final_path = temp.path().join(format!("{}.owner-tag.ndjson", new_ulid()));
    let tmp_path = temp.path().join("unique.write-raced.tmp");
    let mine: &[u8] = b"{\"ok\":true}\n";

    let err = write_private_file_atomically_with_fault_for_tests(
        &tmp_path,
        &final_path,
        mine,
        SpoolFsFault::PeerRepublishThenDirSync,
        SpoolFinalOwnership::Unique,
    )
    .err()
    .unwrap_or_else(|| panic!("an injected directory-sync fault must fail the write"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert!(
        !err.contains("rollback cleanup also failed"),
        "leaving a replaced pathname alone is not a cleanup failure: {err}"
    );
    let published = fs::read(&final_path).unwrap();
    assert_eq!(
        published, PEER_REPUBLISH_MARKER,
        "rollback must not unlink a replacement that took the unique final pathname"
    );
    assert_ne!(
        published, mine,
        "the replacement, not this attempt's bytes, must be what survives"
    );
    assert!(
        !tmp_path.exists(),
        "rollback must still remove this attempt's own temp"
    );
}

#[cfg(unix)]
#[test]
fn shared_manifest_rollback_leaves_live_storage_unprepared() {
    // A failed manifest publish must not be laundered into a successful prepare
    // just because the shared final is left on disk: the durability error is
    // still returned, no batch is accepted, and nothing is published.
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let faulted =
        SpoolManager::for_tests_with_owner_and_faults(settings, &spec, 31, SpoolFsFault::DirSync)
            .unwrap();

    let err = faulted
        .write_events(&[sample_event("evt-manifest-unsynced")])
        .err()
        .unwrap_or_else(|| panic!("an unsynced manifest publish must fail the write"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    let replayable = faulted.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "a failed prepare must not publish a replay candidate"
    );

    // The retry is the recovery path the shared-final rule relies on: the next
    // prepare revalidates the manifest left on disk against this sink's identity
    // rather than inheriting a "prepared" baseline, and the still-faulted
    // durable write keeps the batch uncommitted.
    let err = faulted
        .write_events(&[sample_event("evt-manifest-unsynced-2")])
        .err()
        .unwrap_or_else(|| panic!("a retry under the same fault must not silently succeed"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0,
        "no attempt may leave a committed or leftover owned byte behind"
    );
}

#[test]
fn injected_file_sync_failure_keeps_the_spool_batch_uncommitted() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let faulted =
        SpoolManager::for_tests_with_owner_and_faults(settings, &spec, 21, SpoolFsFault::FileSync)
            .unwrap();
    let err = faulted
        .write_events(&[sample_event("evt-not-durable")])
        .err()
        .unwrap_or_else(|| panic!("a failed durable handoff must be reported to the caller"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");

    let root = default_test_namespace_root(temp.path());
    assert_eq!(
        disk_owned_bytes(&root),
        0,
        "a write that reported failure must leave no committed or leftover bytes"
    );
    let replayable = faulted.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "a failed write must not publish a replay candidate"
    );
}

#[test]
fn injected_rename_failure_keeps_the_spool_batch_uncommitted() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let faulted =
        SpoolManager::for_tests_with_owner_and_faults(settings, &spec, 23, SpoolFsFault::Rename)
            .unwrap();
    let err = faulted
        .write_events(&[sample_event("evt-no-rename")])
        .err()
        .unwrap_or_else(|| panic!("a failed rename must be reported to the caller"));
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0,
        "a failed rename must leave no committed or leftover bytes"
    );
}

#[cfg(unix)]
#[test]
fn injected_directory_open_failure_rolls_back_the_publish() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let faulted =
        SpoolManager::for_tests_with_owner_and_faults(settings, &spec, 24, SpoolFsFault::DirOpen)
            .unwrap();
    let err = faulted
        .write_events(&[sample_event("evt-dir-open")])
        .err()
        .unwrap_or_else(|| {
            panic!("a directory-open failure must not be reported as a durable commit")
        });
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0,
        "an unpersisted rename must be rolled back, not left as a phantom batch"
    );
}

#[cfg(unix)]
#[test]
fn injected_directory_sync_failure_rolls_back_the_publish() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let faulted =
        SpoolManager::for_tests_with_owner_and_faults(settings, &spec, 22, SpoolFsFault::DirSync)
            .unwrap();
    let err = faulted
        .write_events(&[sample_event("evt-dir-sync")])
        .err()
        .unwrap_or_else(|| {
            panic!("a directory-sync failure must not be reported as a durable commit")
        });
    assert!(err.contains("injected fault"), "unexpected error: {err}");
    assert_eq!(
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        0,
        "an unpersisted rename must be rolled back, not left as a phantom batch"
    );
}

#[tokio::test]
async fn replay_claim_is_excluded_from_eviction_and_released_on_retryable() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[503]).await;

    let temp = tempfile::tempdir().unwrap();
    let probe = sample_event("evt-old");
    let encoded_len = encoded_event_len(&probe, SpoolCompression::None);
    let settings = spool_settings(temp.path(), encoded_len);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let oldest = spool.write_events(std::slice::from_ref(&probe)).unwrap();

    let claim = spool
        .hold_replay_claim_for_tests(&oldest)
        .unwrap()
        .expect("an uncontended claim must succeed");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    assert!(claim_path.exists());
    assert!(!oldest.exists());
    let claim_name = claim_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap()
        .to_string();
    assert!(claim_name.ends_with(".inflight"));

    // Quota pressure while the file is claimed must fail closed, never evict it.
    let err = spool
        .write_events(&[sample_event("evt-new")])
        .err()
        .unwrap_or_else(|| panic!("an in-flight claim is never an eviction candidate"));
    assert!(err.contains("in-flight"), "unexpected error: {err}");
    assert!(claim_path.exists(), "in-flight claim must survive eviction");
    // Retryable delivery releases the claim back to a durable replayable name.
    let released = spool.release_inflight_claim_for_tests(&claim).unwrap();
    drop(claim);
    assert_eq!(released.as_deref(), Some(oldest.as_path()));
    assert!(oldest.exists());
    assert!(!claim_path.exists());

    let err = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("503 must remain retryable"));
    assert!(!err.is_empty());
    assert!(
        oldest.exists(),
        "a retryable failure must leave the record durable and replayable"
    );
}

#[test]
fn contended_claim_returns_none_instead_of_stealing() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let old_gen =
        SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 31)
            .unwrap();
    let new_gen =
        SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &spec, 32)
            .unwrap();

    let record = old_gen
        .write_events(&[sample_event("evt-handoff")])
        .unwrap();
    // Both accepted generations see the same candidate.
    assert_eq!(
        old_gen.list_replayable_spool_files_for_tests().unwrap(),
        new_gen.list_replayable_spool_files_for_tests().unwrap()
    );

    let winner = old_gen
        .hold_replay_claim_for_tests(&record)
        .unwrap()
        .expect("the first claimer wins");
    let loser = new_gen.hold_replay_claim_for_tests(&record).unwrap();
    assert!(
        loser.is_none(),
        "a second accepted generation must not be able to claim the same file"
    );

    // The winner's live claim survives the peer generation's maintenance.
    new_gen.prepare_live_storage_for_tests().unwrap();
    let claim_path = winner.claim_path_for_tests().to_path_buf();
    assert!(
        claim_path.exists(),
        "peer maintenance must not reclaim a live claim"
    );

    // After the winner disappears, no descriptor remains that can authorize
    // restoring the claim pathname. The peer leaves it inert for an operator
    // rather than promoting an unproven artifact into the replayable namespace.
    drop(winner);
    new_gen.prepare_live_storage_for_tests().unwrap();
    assert!(
        claim_path.exists(),
        "a descriptor-free orphaned claim must remain inert"
    );
    assert!(
        new_gen
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "descriptor-free maintenance must not publish a claim for replay"
    );
    assert!(!record.exists());
}

#[test]
fn peer_claims_are_never_restored_without_a_live_descriptor() {
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let live_name = owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB1");
    let expired_name = owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB2");
    // 2100-01-01T00:00:00Z, comfortably beyond any test clock.
    let far_future = 4_102_444_800i64;
    let live_claim = day.join(format!(
        "{live_name}.claim-deadbeefdeadbeefdeadbeefdeadbeef-9-{far_future}.inflight"
    ));
    let expired_claim = day.join(format!(
        "{expired_name}.claim-deadbeefdeadbeefdeadbeefdeadbeef-9-1.inflight"
    ));
    fs::write(&live_claim, b"{}\n").unwrap();
    fs::write(&expired_claim, b"{}\n").unwrap();

    spool.prepare_live_storage_for_tests().unwrap();
    assert!(
        live_claim.exists(),
        "a peer process's unexpired lease must not be reclaimed"
    );
    assert!(
        expired_claim.exists(),
        "an expired lease is not pathname authority and must remain inert"
    );
    assert!(
        !day.join(&expired_name).exists(),
        "descriptor-free maintenance must not restore the replayable name"
    );
}

/// Lexical containment guard run before every managed create/rename/unlink.
fn within_root(candidate: &str) -> Result<(), String> {
    SpoolManager::ensure_path_within_root_for_tests(Path::new("spool"), Path::new(candidate))
}

#[test]
fn managed_path_containment_rejects_escape_and_absolute_replacement() {
    // Ordinary managed descendants, including a no-op `.` component and a `..`
    // that still resolves inside the root.
    within_root("spool/20260524/a.ndjson").expect("a managed descendant is inside");
    within_root("spool/./20260524").expect("a current-dir component is a no-op");
    within_root("spool/a/../b").expect("an interior parent segment is allowed");

    // `..` walking off the front of the candidate is rejected before any
    // filesystem call.
    let popped = within_root("spool/../../etc/passwd")
        .err()
        .unwrap_or_else(|| panic!("escape refused"));
    assert!(popped.contains("escapes root"), "{popped}");

    // A sibling tree that merely shares a parent is outside the root.
    let sibling = within_root("other/a.ndjson")
        .err()
        .unwrap_or_else(|| panic!("sibling refused"));
    assert!(sibling.contains("outside root"), "{sibling}");

    // An absolute component replaces the join instead of extending it.
    let absolute = within_root("/etc/shadow")
        .err()
        .unwrap_or_else(|| panic!("absolute refused"));
    assert!(absolute.contains("outside root"), "{absolute}");
}

#[test]
fn claiming_a_foreign_or_non_replayable_spool_file_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), 1 << 20), "node-a").unwrap();
    assert_eq!(spool.generation_for_tests(), 1);

    let record = spool
        .write_events(&[sample_event("evt-claimable")])
        .unwrap();
    let claim = spool
        .claim_replay_file_for_tests(&record)
        .unwrap()
        .expect("the owner claims its own durable record");
    assert!(claim.exists(), "the claim rename must have happened");
    assert!(!record.exists(), "the durable name is consumed");

    // A claim marker is not itself a replay candidate.
    let non_replayable = spool
        .claim_replay_file_for_tests(&claim)
        .err()
        .unwrap_or_else(|| panic!("an in-flight claim must not be re-claimed"));
    assert!(
        non_replayable.contains("refusing to claim non-replayable spool file"),
        "{non_replayable}"
    );

    // A record carrying another owner's tag is never claimable, read, or moved.
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let foreign_tag = "00112233445566778899aabbccddeeff";
    assert_ne!(foreign_tag, default_test_owner_tag());
    let foreign = day.join(format!("01ARZ3NDEKTSV4RRFFQ69G5FB7.{foreign_tag}.ndjson"));
    fs::write(&foreign, b"{}\n").unwrap();
    let refused = spool
        .claim_replay_file_for_tests(&foreign)
        .err()
        .unwrap_or_else(|| panic!("a foreign-tagged record must not be claimable"));
    assert!(refused.contains("owned by another identity"), "{refused}");
    assert!(foreign.exists(), "a foreign record must not be touched");

    // Releasing a path that carries no claim marker is refused rather than
    // renaming an arbitrary managed file.
    let not_a_claim = SpoolManager::claim_restore_path_for_tests(&foreign)
        .err()
        .unwrap_or_else(|| panic!("only claim markers can be restored"));
    assert!(
        not_a_claim.contains("missing a claim marker"),
        "{not_a_claim}"
    );
    assert!(foreign.exists(), "a refused release mutates nothing");
}

#[test]
fn unattributed_claim_is_never_restored_without_a_live_descriptor() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    // A long lease horizon: an unparseable claim marker is treated as a peer's
    // live work and left alone.
    let patient = SpoolManager::for_tests_with_owner_faults_and_ages(
        spool_settings(temp.path(), 1 << 20),
        &spec,
        41,
        SpoolFsFault::None,
        300,
        3_600,
    )
    .unwrap();
    let day = patient.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let data_name = owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB8");
    let mangled = day.join(format!("{data_name}.claim-not-a-valid-marker.inflight"));
    fs::write(&mangled, b"{}\n").unwrap();

    patient.prepare_live_storage_for_tests().unwrap();
    assert!(
        mangled.exists(),
        "an unattributable claim inside its lease horizon must be left alone"
    );
    assert!(
        !day.join(&data_name).exists(),
        "nothing may be published back to the replayable name yet"
    );

    // The same marker past its horizon is reported but remains inert. Age is
    // not proof that the pathname still names the originally claimed artifact.
    let impatient = SpoolManager::for_tests_with_owner_faults_and_ages(
        spool_settings(temp.path(), 1 << 20),
        &spec,
        42,
        SpoolFsFault::None,
        300,
        0,
    )
    .unwrap();
    assert!(
        mangled.exists(),
        "an unattributable descriptor-free claim must remain inert"
    );
    assert!(
        !day.join(&data_name).exists(),
        "maintenance must not restore an unproven replayable name"
    );
    assert!(
        impatient
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "the unproven record must never become replayable"
    );
}

#[test]
fn claim_renewal_moves_the_lease_deadline_without_releasing_the_record() {
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), 1 << 20), "node-a").unwrap();
    let record = spool.write_events(&[sample_event("evt-renew")]).unwrap();
    let mut claim = spool
        .hold_replay_claim_for_tests(&record)
        .unwrap()
        .expect("the owner claims its own durable record");
    let first = claim.claim_path_for_tests().to_path_buf();

    // 2100-01-01T00:00:00Z, unambiguously distinct from the initial deadline.
    let far_future = 4_102_444_800i64;
    spool
        .renew_claim_at_for_tests(&mut claim, far_future)
        .unwrap();
    let renewed = claim.claim_path_for_tests().to_path_buf();
    let renewed_name = renewed.file_name().unwrap().to_string_lossy().to_string();

    assert_ne!(first, renewed, "renewal moves the lease deadline");
    assert!(renewed_name.ends_with(&format!("-{far_future}.inflight")));
    assert!(!first.exists(), "the previous claim name is gone");
    assert!(renewed.exists(), "the renewed claim holds the record");
    assert!(!record.exists(), "the durable name stays claimed");

    // A live renewed claim is still protected from peer maintenance.
    spool.prepare_live_storage_for_tests().unwrap();
    assert!(
        renewed.exists(),
        "a live renewed claim must not be reclaimed by maintenance"
    );

    let released = spool
        .release_inflight_claim_for_tests(&claim)
        .unwrap()
        .expect("release restores the durable record");
    assert_eq!(released, record);
    assert!(record.exists(), "the payload is replayable again");
}

#[tokio::test]
async fn replay_removes_a_claimed_spool_file_with_no_rows() {
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), 1 << 20), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let empty = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FB9"));
    fs::write(&empty, b"\n   \n").unwrap();

    // The unreachable address proves no delivery is attempted: the claimed file
    // carries no rows, so it is finalized without a ClickHouse call.
    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/insert")
        .await
        .expect("a row-less spool file must not fail the replay tick");

    assert!(
        !empty.exists(),
        "a row-less spool file is claimed and removed"
    );
    assert!(
        spool
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "no claim or durable remnant may be left behind"
    );
}

#[tokio::test]
async fn replay_outcomes_delivered_permanent_and_claim_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);

    let server_ok = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server_ok)
        .await;
    let delivered = spool
        .write_events(&[sample_event("evt-delivered")])
        .unwrap();
    replay_spool_once_for_tests(&spool, &server_ok.uri())
        .await
        .unwrap();
    assert!(!delivered.exists(), "a delivered claim must be removed");
    let owned = spool.list_owned_spool_files_for_tests().unwrap();
    assert!(
        owned.is_empty(),
        "a delivered replay must leave no claim behind: {owned:?}"
    );

    let server_perm = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server_perm)
        .await;
    let poison = spool
        .write_events(&[sample_event("evt-permanent")])
        .unwrap();
    replay_spool_once_for_tests(&spool, &server_perm.uri())
        .await
        .unwrap();
    assert_rejected_sidecar(&poison, 400, "permanent_http");
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "a permanently rejected record must leave the replay set"
    );
}

#[test]
fn orphaned_namespaces_are_reported_but_never_replayed() {
    let temp = tempfile::tempdir().unwrap();
    let spec = test_owner_spec("node-a");
    let root = SpoolManager::namespace_root_path_for_tests(temp.path(), &spec).unwrap();
    let plugin_dir = root.parent().unwrap().to_path_buf();
    let node_dir = plugin_dir.parent().unwrap().to_path_buf();

    // A day directory directly under the node (no owner namespace) is not a
    // layout this format writes; it is neither reported nor touched.
    let stray_day = node_dir.join("20260101");
    fs::create_dir_all(&stray_day).unwrap();
    let stray = stray_day.join("00000000000000000000000000.ndjson");
    fs::write(&stray, b"{\"event_id\":\"stray\"}\n").unwrap();

    // A namespace orphaned by a destination change.
    let orphan_ns = plugin_dir.join("o00000000000000000000000000000000");
    let orphan_day = orphan_ns.join("20260102");
    fs::create_dir_all(&orphan_day).unwrap();
    let orphan = orphan_day.join("00000000000000000000000001.ndjson");
    fs::write(&orphan, b"{\"event_id\":\"old-destination\"}\n").unwrap();

    let settings = spool_settings(temp.path(), 1024 * 1024);
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let (files, namespaces) = spool.unbound_record_counts_for_tests();
    assert_eq!(files, 1, "only the orphaned namespace's record is reported");
    assert_eq!(namespaces, 1, "the orphaned namespace must be reported");
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "unbound records must never be replayed to the newly configured destination"
    );

    // Writing under the new identity leaves the unbound records untouched.
    spool.write_events(&[sample_event("evt-new")]).unwrap();
    assert!(
        stray.exists(),
        "records outside the namespace are never deleted"
    );
    assert!(orphan.exists(), "orphaned records must never be deleted");
}

#[test]
fn unbound_scan_shares_one_entry_budget_across_sibling_namespaces() {
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), 1 << 20), "node-a").unwrap();
    let root = spool.namespace_root_for_tests();
    let plugin_dir = root.parent().unwrap();

    let mut records = Vec::new();
    for index in 1..=4 {
        let day = plugin_dir.join(format!("o{index:032x}")).join("20260101");
        fs::create_dir_all(&day).unwrap();
        let record = day.join(format!("{index:026}.ndjson"));
        fs::write(&record, b"{\"event_id\":\"orphan\"}\n").unwrap();
        records.push(record);
    }

    // The node directory consumes one entry and the plugin directory contains
    // the live namespace plus these four siblings. Six entries therefore
    // exhaust one aggregate budget before any sibling can receive a fresh
    // recursive allowance.
    let (files, namespaces, truncated) = spool.scan_unbound_records_with_entry_limit_for_tests(6);
    assert!(truncated, "the aggregate scan must report its global cap");
    assert!(
        files < records.len() as u64 && namespaces < records.len() as u64,
        "a bounded scan must not restart the entry budget for every sibling namespace"
    );
    assert!(
        records.iter().all(|record| record.exists()),
        "a truncated unbound scan is observability-only and must not mutate records"
    );
}

#[test]
fn destination_change_moves_to_a_fresh_namespace_without_rerouting() {
    let temp = tempfile::tempdir().unwrap();
    let mut before = test_owner_spec("node-a");
    before.table = "charges_v1";
    let mut after = test_owner_spec("node-a");
    after.table = "charges_v2";

    let old = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &before, 1)
        .unwrap();
    let stranded = old.write_events(&[sample_event("evt-v1")]).unwrap();
    drop(old);

    let new = SpoolManager::for_tests_with_owner(spool_settings(temp.path(), 1 << 20), &after, 2)
        .unwrap();
    assert!(
        !stranded.starts_with(new.namespace_root_for_tests()),
        "a destination change must move to a fresh managed namespace"
    );
    let replayable = new.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.is_empty(),
        "records for the previous destination must not be replayed to the new one"
    );
    let (files, namespaces) = new.unbound_record_counts_for_tests();
    assert_eq!(files, 1);
    assert_eq!(namespaces, 1);
    assert!(
        stranded.exists(),
        "the stranded record is retained for the operator"
    );
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn staged_and_rejected_generations_never_touch_the_spool() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());

    // Stage a candidate without committing it: nothing may be created on disk.
    let staged = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    staged.start_background_tasks().unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let entries: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(
        entries.is_empty(),
        "a staged, never-accepted generation must not create spool state: {entries:?}"
    );
    assert!(
        !staged.owns_active_sink(),
        "staging must not publish an accepted sink"
    );

    // Dropping without commit models a rejected plugin-cache generation.
    drop(staged);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after: Vec<_> = fs::read_dir(temp.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(
        after.is_empty(),
        "a rejected generation must leave no spool side effects: {after:?}"
    );
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(
        requests.is_empty(),
        "a rejected generation must never deliver externally"
    );
}

#[test]
fn snapshot_call_count_preserves_values_above_u32_max() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    accumulator.seed_call_count_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        u32::MAX as u64,
    );
    let at_max = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-u32-max")
        .unwrap();
    assert_eq!(at_max.len(), 1);
    assert_eq!(at_max[0].call_count, u32::MAX as u64);

    let accumulator = SnapshotAccumulator::new();
    accumulator.seed_call_count_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        (u32::MAX as u64) + 1,
    );
    let above = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-u32-plus-one")
        .unwrap();
    assert_eq!(above.len(), 1);
    assert_eq!(above[0].call_count, (u32::MAX as u64) + 1);

    let encoded = serialize_json_each_row(&above).unwrap();
    assert!(
        encoded.contains(&format!("\"call_count\":{}", (u32::MAX as u64) + 1)),
        "JSONEachRow must serialize lossless u64 call_count: {encoded}"
    );
}

#[test]
fn snapshot_cleanup_preserves_pending_unemitted_totals() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        unit_call_charge(0.01),
    );
    // First-tick / never-emitted: TTL zero must not discard pending totals.
    assert_eq!(accumulator.cleanup_stale_for_tests(0), 0);
    let first = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-pending")
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].call_count, 1);

    // After durable baseline commit, idle cleanup may remove the entry.
    assert_eq!(accumulator.cleanup_stale_for_tests(0), 1);
}

#[test]
fn snapshot_cleanup_preserves_pending_during_spool_outage_baseline() {
    let config = snapshot_test_config();
    let accumulator = SnapshotAccumulator::new();
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        unit_call_charge(0.01),
    );
    let _ = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-1")
        .unwrap();
    // Additional charge after baseline: simulates failed spool leaving baseline
    // unadvanced while traffic stops.
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        unit_call_charge(0.01),
    );
    assert_eq!(
        accumulator.cleanup_stale_for_tests(0),
        0,
        "pending delta above durable baseline must survive stale cleanup"
    );
    let second = accumulator
        .compute_deltas(&config, "node-a", 200, "snap-2")
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].call_count, 1);
}

#[test]
fn config_validation_rejects_stale_ttl_shorter_than_snapshot_interval() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["mode"] = json!("snapshot");
    config["snapshot"] = json!({
        "interval_secs": 300,
        "cleanup_interval_secs": 1,
        "stale_entry_ttl_secs": 2
    });
    let err = match ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum") {
        Ok(_) => panic!("ttl shorter than interval must fail"),
        Err(err) => err,
    };
    assert!(
        err.contains("`snapshot.stale_entry_ttl_secs` must be >= `snapshot.interval_secs`"),
        "unexpected error: {err}"
    );
}

#[test]
fn snapshot_cardinality_overflow_bounds_entries_and_preserves_protocol_dimensions() {
    let temp = tempfile::tempdir().unwrap();
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 10 * 1024 * 1024,
        replay_interval_secs: 3600,
        delivery_queue_capacity: 128,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    let accumulator = SnapshotAccumulator::with_limits(1, 16 * 1024 * 1024);
    let charge = unit_call_charge(0.01);

    // Occupy the sole accumulator slot with an HTTP identity.
    accumulator.record_for_test("ferrum", "alice", "proxy-http", "HTTP", 200, "http", charge);
    assert_eq!(accumulator.entry_count(), 1);

    // Additional distinct identities must not expand cardinality.
    accumulator.record_for_test(
        "ferrum",
        "bob",
        "proxy-http-2",
        "HTTP2",
        200,
        "http",
        charge,
    );
    assert_eq!(
        accumulator.entry_count(),
        1,
        "hard max_entries must reject new identities into the map"
    );

    // Durable overflow staging preserves the billable event without merging.
    let overflow = sample_event("overflow-http");
    assert!(accumulator.stage_overflow_event_for_tests(overflow.clone()));
    spool.write_events(&[overflow]).unwrap();
    let files = spool.scan_stats_for_tests().unwrap();
    assert!(files.files >= 1, "overflow must be durably spooled");

    // Stream and websocket dimensions stay distinct when under budget.
    let config = snapshot_test_config();
    let wide = SnapshotAccumulator::with_limits(10, 16 * 1024 * 1024);
    wide.record_for_test("ferrum", "s1", "proxy-s", "Stream", 0, "tcp", charge);
    wide.record_for_test("ferrum", "w1", "proxy-w", "WS", 0, "ws", charge);
    let mut events = wide
        .compute_deltas(&config, "node-a", 100, "snap-dims")
        .unwrap();
    events.sort_by(|a, b| a.protocol.cmp(&b.protocol));
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].protocol, "tcp");
    assert_eq!(events[1].protocol, "ws");
}

/// Issue #7112: a billable record hook that runs after its snapshot generation
/// closed admission (a request that outlived a reload or shutdown) cannot be
/// accumulated or spooled, so it is counted instead of vanishing silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_charges_after_admission_closes_are_counted() {
    use ferrum_edge::_test_support::api_chargeback_sink_finalize_snapshot_for_test;

    const LATE: &str = "chargeback_sink_snapshot_late_charges_dropped_total";
    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("late-charge-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let mut config = valid_config(&spool_dir);
    config["mode"] = json!("snapshot");
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    let before = prometheus_counter(&render_prometheus(), LATE);
    plugin.log(&billable_summary("admitted-charge")).await;
    assert_eq!(
        prometheus_counter(&render_prometheus(), LATE),
        before,
        "an admitted charge is accumulated, not counted as late"
    );

    assert!(
        api_chargeback_sink_finalize_snapshot_for_test(&plugin)
            .await
            .is_some(),
        "finalization closes snapshot admission"
    );
    plugin.log(&billable_summary("late-charge")).await;
    plugin.log(&billable_summary("late-charge-2")).await;
    assert_eq!(
        prometheus_counter(&render_prometheus(), LATE),
        before + 2,
        "every billable hook after admission closed is counted"
    );
    drop(plugin);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn repeated_reload_under_permanent_spool_failure_bounds_full_generations() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_finalize_snapshot_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    // Point spool at a path that cannot accept durable writes after commit by
    // using a regular file where a directory is required.
    let blocked = temp.path().join("not-a-dir");
    fs::write(&blocked, b"blocked").unwrap();

    let mut plugins = Vec::new();
    for idx in 0..4 {
        let mut config = valid_config(temp.path());
        config["mode"] = json!("snapshot");
        config["spool"]["dir"] = json!(blocked.to_string_lossy());
        config["snapshot"] = json!({
            "interval_secs": 30,
            "cleanup_interval_secs": 300,
            "stale_entry_ttl_secs": 3600,
            "max_entries": 1000,
            "max_retained_bytes": 1_048_576
        });
        config["pricing_tiers"] = json!([{"status_codes": [200], "price_per_call": 0.01}]);
        // Unique plugin-config ids so each activation is a distinct generation.
        let plugin = ApiChargebackSink::new_with_config_id(
            &config,
            PluginHttpClient::default(),
            "ferrum",
            Some(&format!("cfg-{idx}")),
        );
        // Construction is shape-only; live spool prepare happens at start.
        match plugin {
            Ok(plugin) => {
                if plugin.start_background_tasks().is_err() {
                    // Fail-closed when spool cannot be prepared is acceptable.
                    continue;
                }
                plugin.commit_background_tasks();
                if let Some(acc) = api_chargeback_sink_snapshot_accumulator_for_test(&plugin) {
                    acc.record_for_test(
                        "ferrum",
                        "alice",
                        "proxy-a",
                        "Payments",
                        200,
                        "http",
                        unit_call_charge(0.01),
                    );
                }
                let _ = api_chargeback_sink_finalize_snapshot_for_test(&plugin).await;
                plugins.push(plugin);
            }
            Err(_) => {
                // Fail-closed admission when pending recovery budget is exhausted
                // is an acceptable outcome of repeated permanent spool failure.
            }
        }
    }

    let status: Value = serde_json::from_str(&render_status_json()).unwrap();
    let pending = status["snapshot_finalizations_pending"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        pending <= 64,
        "pending finalizations must stay count-bounded: {status}"
    );
    assert!(
        status["snapshot_finalization_recovery_policy"]
            .as_str()
            .unwrap_or("")
            .contains("restore_spool_writability"),
        "status must expose explicit recovery policy: {status}"
    );
    assert!(
        status.get("snapshot_finalizations_pending_bytes").is_some(),
        "status must expose pending recovery bytes: {status}"
    );
    drop(plugins);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn compact_recovery_survives_subsequent_full_finalize_after_mapping() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_finalize_snapshot_for_test,
        api_chargeback_sink_force_compact_snapshot_finalization_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
        api_chargeback_sink_snapshot_compact_recovery_registered_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();

    let mut config = valid_config(temp.path());
    config["mode"] = json!("snapshot");
    config["spool"]["dir"] = json!(spool_dir.to_string_lossy());
    config["snapshot"] = json!({
        "interval_secs": 30,
        "cleanup_interval_secs": 300,
        "stale_entry_ttl_secs": 3600,
        "max_entries": 1000,
        "max_retained_bytes": 1_048_576
    });
    config["pricing_tiers"] = json!([{"status_codes": [200], "price_per_call": 0.01}]);

    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("compact-mapping"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();
    if let Some(acc) = api_chargeback_sink_snapshot_accumulator_for_test(&plugin) {
        acc.record_for_test(
            "ferrum",
            "alice",
            "proxy-a",
            "Payments",
            200,
            "http",
            unit_call_charge(0.01),
        );
    }

    // Permanent write failure after admission: replace the spool directory with a
    // regular file so Compact retries cannot drain recovery state.
    fs::remove_dir_all(&spool_dir).unwrap();
    fs::write(&spool_dir, b"blocked").unwrap();

    // Transfer pending deltas to Compact while the Full handle remains alive.
    assert!(
        api_chargeback_sink_force_compact_snapshot_finalization_for_test(&plugin),
        "failed finalization must compact to durable recovery state"
    );
    assert_eq!(
        api_chargeback_sink_snapshot_compact_recovery_registered_for_test(&plugin),
        Some(true),
        "Compact recovery must own the generation after mapping"
    );

    let status_before: Value = serde_json::from_str(&render_status_json()).unwrap();
    let pending_before = status_before["snapshot_finalizations_pending"]
        .as_u64()
        .unwrap_or(0);
    let bytes_before = status_before["snapshot_finalizations_pending_bytes"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        pending_before >= 1 && bytes_before > 0,
        "compact recovery must remain observable: {status_before}"
    );

    // A later Full finalize against the cleared accumulator must not unregister
    // Compact or claim empty success that drops billable recovery state.
    let _ = api_chargeback_sink_finalize_snapshot_for_test(&plugin).await;
    assert_eq!(
        api_chargeback_sink_snapshot_compact_recovery_registered_for_test(&plugin),
        Some(true),
        "Full finalize after compaction must preserve Compact ownership while spool remains unwritable"
    );

    let status_after: Value = serde_json::from_str(&render_status_json()).unwrap();
    assert!(
        status_after["snapshot_finalizations_pending"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "pending compact recovery must survive Full remapping attempts: {status_after}"
    );
    assert!(
        status_after["snapshot_finalizations_pending_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "compact retained bytes must survive Full remapping attempts: {status_after}"
    );
    drop(plugin);
}

fn snapshot_sink_config(spool_dir: &Path, max_entries: usize) -> Value {
    let mut config = valid_config(spool_dir);
    config["mode"] = json!("snapshot");
    config["spool"]["dir"] = json!(spool_dir.to_string_lossy());
    config["snapshot"] = json!({
        "interval_secs": 30,
        "cleanup_interval_secs": 300,
        "stale_entry_ttl_secs": 3600,
        "max_entries": max_entries,
        "max_retained_bytes": 16_777_216
    });
    config["pricing_tiers"] = json!([{"status_codes": [200], "price_per_call": 0.01}]);
    config
}

/// Issue #1: overflow delivery is bounded, owned, non-blocking, and only counts
/// a durable success after the async worker's blocking write genuinely lands.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_overflow_delivery_is_nonblocking_and_durably_acknowledged() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_snapshot_overflow_counters_for_test,
        api_chargeback_sink_spool_snapshot_overflow_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("overflow-async"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    // Route a cardinality overflow charge through the non-blocking delivery path.
    assert!(api_chargeback_sink_spool_snapshot_overflow_for_test(
        &plugin,
        sample_event("overflow-async-1")
    ));

    // Durable-success counters advance only after the worker's blocking write.
    let mut spooled = 0u64;
    for _ in 0..200 {
        let (s, pending, rejections) =
            api_chargeback_sink_snapshot_overflow_counters_for_test(&plugin).unwrap();
        assert_eq!(rejections, 0, "a writable spool must never record a loss");
        assert_eq!(
            pending, 0,
            "a writable spool must not stage bounded overflow"
        );
        if s >= 1 {
            spooled = s;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        spooled, 1,
        "overflow charge must be durably spooled via the bounded async worker"
    );
    assert!(
        disk_owned_bytes(&spool_dir) > 0,
        "durable overflow acknowledgement must leave a spool file on disk"
    );
    drop(plugin);
}

/// Issue #1: when the async spool write fails, the exact overflow event is
/// re-staged in bounded overflow (not silently lost) and no cardinality loss is
/// recorded while bounded staging still has room.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_overflow_delivery_write_failure_stages_within_bound() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_snapshot_overflow_counters_for_test,
        api_chargeback_sink_spool_snapshot_overflow_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("overflow-async-fallback"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    // Make every spool write fail by replacing the directory with a file.
    fs::remove_dir_all(&spool_dir).unwrap();
    fs::write(&spool_dir, b"blocked").unwrap();

    assert!(api_chargeback_sink_spool_snapshot_overflow_for_test(
        &plugin,
        sample_event("overflow-async-fallback-1")
    ));

    let mut pending_seen = 0u64;
    for _ in 0..200 {
        let (spooled, pending, rejections) =
            api_chargeback_sink_snapshot_overflow_counters_for_test(&plugin).unwrap();
        assert_eq!(
            spooled, 0,
            "a failed write must not count a durable success"
        );
        assert_eq!(
            rejections, 0,
            "bounded staging still has room, so no cardinality loss"
        );
        if pending >= 1 {
            pending_seen = pending;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        pending_seen, 1,
        "a failed async write must re-stage the exact event in bounded overflow"
    );
    drop(plugin);
}

/// A queued overflow owns its recovery payload until durable success. Aborting
/// an uncommitted delivery worker must re-stage that payload before releasing
/// lifecycle delivery ownership.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_overflow_queue_abort_restages_before_delivery_release() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_abort_spool_delivery_for_test,
        api_chargeback_sink_snapshot_overflow_counters_for_test,
        api_chargeback_sink_spool_snapshot_overflow_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("overflow-abort-recovery"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");

    // Leave the worker behind its commit gate so the event is certainly queued
    // when abort drops the receiver.
    assert!(api_chargeback_sink_spool_snapshot_overflow_for_test(
        &plugin,
        sample_event("overflow-abort-recovery-1")
    ));
    assert!(api_chargeback_sink_abort_spool_delivery_for_test(&plugin));

    let mut pending_seen = 0u64;
    for _ in 0..200 {
        let (spooled, pending, rejections) =
            api_chargeback_sink_snapshot_overflow_counters_for_test(&plugin).unwrap();
        assert_eq!(spooled, 0, "an uncommitted worker cannot spool the event");
        assert_eq!(
            rejections, 0,
            "bounded recovery has room and must not record loss"
        );
        if pending >= 1 {
            pending_seen = pending;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        pending_seen, 1,
        "worker abort must re-stage its queued snapshot overflow payload"
    );
    drop(plugin);
}

/// Issue #2: compaction refuses to clear full-generation state while an
/// admission guard is held and succeeds on retry once the admitted hook drains.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn compaction_refuses_while_admitted_and_succeeds_after_drain() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_compact_refuses_while_admitted_then_succeeds_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1000);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("compaction-quiescence"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    // Seed a pending delta so compaction has real state to transfer.
    if let Some(acc) = api_chargeback_sink_snapshot_accumulator_for_test(&plugin) {
        acc.record_for_test(
            "ferrum",
            "alice",
            "proxy-a",
            "Payments",
            200,
            "http",
            unit_call_charge(0.01),
        );
    }

    let (refused_while_admitted, compacted_after_drain) =
        api_chargeback_sink_compact_refuses_while_admitted_then_succeeds_for_test(&plugin)
            .expect("snapshot lifecycle must exist");
    assert!(
        refused_while_admitted,
        "compaction must refuse to clear full state while an admission guard is held"
    );
    assert!(
        compacted_after_drain,
        "compaction must succeed once the admitted hook has drained"
    );
    drop(plugin);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn compaction_refuses_while_overflow_delivery_can_stage_back() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_compact_refuses_while_overflow_delivery_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1000);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("compaction-delivery-quiescence"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    if let Some(acc) = api_chargeback_sink_snapshot_accumulator_for_test(&plugin) {
        assert!(acc.stage_overflow_event_for_tests(sample_event("delivery-pending")));
    }

    let (refused_while_delivery, compacted_after_drain) =
        api_chargeback_sink_compact_refuses_while_overflow_delivery_for_test(&plugin)
            .expect("snapshot lifecycle");
    assert!(
        refused_while_delivery,
        "compaction must retain Full ownership while a delivery can stage back"
    );
    assert!(
        compacted_after_drain,
        "compaction should succeed after overflow delivery ownership drains"
    );
    drop(plugin);
}

/// A compaction that refuses *after* preparation drained the staged overflow
/// must give that overflow back and must not disable the generation's periodic
/// emitter. Preparation takes the staged overflow rather than cloning it, so a
/// refusal that simply dropped its local vector would destroy the only
/// authoritative copy of those billing deltas while the code claims the Full
/// generation is retained for a later retry.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn compaction_projection_shortfall_restages_overflow_and_keeps_retry_alive() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_compact_projection_shortfall_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1000);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("compaction-projection-shortfall"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    let accumulator =
        api_chargeback_sink_snapshot_accumulator_for_test(&plugin).expect("snapshot accumulator");
    assert!(accumulator.stage_overflow_event_for_tests(sample_event("shortfall-pending-a")));
    assert!(accumulator.stage_overflow_event_for_tests(sample_event("shortfall-pending-b")));
    let charged_before = accumulator.retained_bytes_for_tests();

    let (compacted, overflow_pending, periodic_task_alive) =
        api_chargeback_sink_compact_projection_shortfall_for_test(&plugin)
            .expect("snapshot lifecycle");

    assert!(
        !compacted,
        "a measured payload above the reserved projection must fail closed, not publish an undercharged compact recovery"
    );
    assert_eq!(
        overflow_pending, 2,
        "the refused compaction must return every staged overflow charge it borrowed"
    );
    assert!(
        periodic_task_alive,
        "a refused compaction must not abort the retained generation's periodic emitter; that task is its retry path"
    );
    assert_eq!(
        accumulator.retained_bytes_for_tests(),
        charged_before,
        "restaged overflow must re-reserve exactly the bytes preparation released"
    );

    drop(plugin);
}

/// Full→Compact compaction must own the generation's pending deltas for the
/// whole prepare→publish interval, not just at preparation.
///
/// The periodic and final emitters hold the generation's emission lock across
/// their own prepare-deltas → durable-spool → advance-baseline sequence. If
/// compaction only took that lock while preparing, an emitter could durably
/// emit and advance the same baseline after compaction snapshotted its deltas
/// and before it published them, so the same charge would be billed twice.
/// Holding the emission lock during this test must therefore block compaction
/// outright, and releasing it must let compaction complete.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn compaction_cannot_interleave_with_snapshot_emission() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_compact_excluded_by_emission_lock_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let config = snapshot_sink_config(&spool_dir, 1000);
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("compaction-emission-exclusion"),
    )
    .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    let accumulator =
        api_chargeback_sink_snapshot_accumulator_for_test(&plugin).expect("snapshot accumulator");
    assert!(accumulator.stage_overflow_event_for_tests(sample_event("exclusion-pending")));

    let (blocked_while_emission_held, compacted_after_release) =
        api_chargeback_sink_compact_excluded_by_emission_lock_for_test(
            &plugin,
            Duration::from_millis(250),
        )
        .expect("snapshot lifecycle");

    assert!(
        blocked_while_emission_held,
        "compaction must not reach its commit while an emission owns the generation's pending deltas"
    );
    assert!(
        compacted_after_release,
        "compaction must complete once the emission releases ownership"
    );

    drop(plugin);
}

/// Issue #3: concurrent new-key insertion, same-key refresh, and overflow
/// staging never push the accumulator past its hard entry/byte ceilings, and no
/// charge is double-counted or silently dropped.
#[test]
fn snapshot_admission_reservation_never_exceeds_hard_limits_under_concurrency() {
    const MAX_ENTRIES: usize = 64;
    // Small enough that the retained-byte ceiling also binds before max_entries.
    const MAX_BYTES: usize = 8 * 1024;
    const THREADS: usize = 8;
    const PER_THREAD: usize = 4_000;
    // More distinct identities than the entry ceiling forces overflow, and
    // reusing them across all threads forces new-key/refresh races on hot keys.
    const DISTINCT_KEYS: usize = 200;

    let accumulator = Arc::new(SnapshotAccumulator::with_limits(MAX_ENTRIES, MAX_BYTES));
    let barrier = Arc::new(Barrier::new(THREADS));
    let accumulated = Arc::new(AtomicU64::new(0));
    let overflowed = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for t in 0..THREADS {
        let acc = Arc::clone(&accumulator);
        let barrier = Arc::clone(&barrier);
        let accumulated = Arc::clone(&accumulated);
        let overflowed = Arc::clone(&overflowed);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..PER_THREAD {
                let key = (i + t) % DISTINCT_KEYS;
                let consumer = format!("consumer-{key}");
                let accepted = acc.record_accumulated_for_test(
                    "ferrum",
                    &consumer,
                    "proxy",
                    "Proxy",
                    200,
                    "http",
                    unit_call_charge(0.01),
                );
                if accepted {
                    accumulated.fetch_add(1, Ordering::Relaxed);
                } else {
                    overflowed.fetch_add(1, Ordering::Relaxed);
                }
                // Race overflow staging against entry admission on the shared
                // combined byte ceiling from some threads.
                if t % 2 == 0 && i % 8 == 0 {
                    let _ =
                        acc.stage_overflow_event_for_tests(sample_event(&format!("ov-{t}-{i}")));
                }
                // Hard ceilings must hold at every observation.
                assert!(
                    acc.entry_count() <= MAX_ENTRIES,
                    "entry count exceeded the hard ceiling"
                );
                assert!(
                    acc.retained_bytes_for_tests() <= MAX_BYTES,
                    "combined retained bytes exceeded the hard ceiling"
                );
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let total = (THREADS * PER_THREAD) as u64;
    let accumulated = accumulated.load(Ordering::Relaxed);
    let overflowed = overflowed.load(Ordering::Relaxed);
    assert_eq!(
        accumulated + overflowed,
        total,
        "every record must be accumulated or overflowed exactly once"
    );
    assert!(
        overflowed > 0,
        "the test must actually exercise the overflow path"
    );
    // No double-count and no silent drop: one call per accumulated record means
    // the summed call_count across live entries must equal the accumulated count.
    assert_eq!(
        accumulator.total_call_count_for_tests(),
        accumulated,
        "accumulated call_count must equal the accumulated record count"
    );
    assert!(accumulator.entry_count() <= MAX_ENTRIES);
    assert!(accumulator.retained_bytes_for_tests() <= MAX_BYTES);
}

// --- Billing identity integrity (GHSA-m28c-f3v5-26qg) ---

/// Two authenticated identities sharing a 512-byte prefix must produce two
/// snapshot accumulator entries and two exported `consumer_id` values. A
/// prefix-only bound merged their calls, bytes, and charges into one billed
/// principal.
#[test]
fn snapshot_keeps_shared_prefix_identities_separate() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let charge = ChargeComputation {
        call_count: 1,
        charge_call: 0.25,
        charge_total: 0.25,
        ..ChargeComputation::default()
    };

    let prefix = "p".repeat(512);
    let alice = format!("{prefix}alice");
    let bob = format!("{prefix}bob");
    let summary = grpc_summary("shared-prefix", "0");
    accumulator.record_http_for_test(&summary, &alice, charge);
    accumulator.record_http_for_test(&summary, &bob, charge);

    assert_eq!(
        accumulator.entry_count(),
        2,
        "shared-prefix identities must not share one accumulator entry"
    );

    let events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-identity")
        .unwrap();
    assert_eq!(events.len(), 2);
    let mut consumer_ids: Vec<&str> = events
        .iter()
        .map(|event| event.consumer_id.as_str())
        .collect();
    consumer_ids.sort_unstable();
    assert_ne!(
        consumer_ids[0], consumer_ids[1],
        "distinct principals must export distinct consumer_id values"
    );
    for consumer_id in &consumer_ids {
        assert!(consumer_id.len() <= 512, "consumer_id exceeded the bound");
        assert!(
            consumer_id.contains("~sha256:"),
            "oversized identity must carry a digest of the complete value"
        );
    }
    for event in &events {
        assert_eq!(event.call_count, 1, "charges must not be merged");
    }
}

/// A 512-byte identity is exactly at the bound and must be exported verbatim.
#[test]
fn snapshot_exports_at_limit_identity_verbatim() {
    let mut config = ApiChargebackSinkConfig {
        mode: ferrum_edge::plugins::api_chargeback_sink::SinkMode::Snapshot,
        ..Default::default()
    };
    config.currency = "USD".to_string();
    config.pricing_version = "test-v1".to_string();
    let accumulator = SnapshotAccumulator::new();
    let charge = ChargeComputation {
        call_count: 1,
        charge_call: 0.25,
        charge_total: 0.25,
        ..ChargeComputation::default()
    };

    let consumer = "u".repeat(512);
    accumulator.record_http_for_test(&grpc_summary("at-limit", "0"), &consumer, charge);

    let events = accumulator
        .compute_deltas(&config, "node-a", 100, "snap-at-limit")
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].consumer_id, consumer);
}

// ---------------------------------------------------------------------------
// JSONEachRow request-body retained-byte ownership — GHSA-83h5-52mw-f33p.
//
// The queued `ChargeEvent`s hold a per-instance lease covering one copy. The
// serialized insert body is a second attacker-shaped copy that coexists with
// them, so it is reserved against the retained-byte ceiling before serialization
// and released when the request (and every retry handle) is gone.
// ---------------------------------------------------------------------------

fn leaked_chargeback_test_ceiling(max_bytes: usize) -> &'static RetainedByteCeiling {
    let ceiling: &'static RetainedByteCeiling =
        Box::leak(Box::new(RetainedByteCeiling::new(max_bytes)));
    ceiling.set_max_unclamped_for_test(max_bytes);
    ceiling
}

#[test]
fn chargeback_insert_body_is_reserved_before_serialization_and_released_on_drop() {
    let ceiling = leaked_chargeback_test_ceiling(4 * 1024 * 1024);
    let events: Vec<ChargeEvent> = (0..8)
        .map(|index| sample_event(&format!("event-{index}")))
        .collect();

    let (bound, held, after) =
        probe_charge_body_materialization_for_tests(ceiling, &events).expect("body materialized");

    assert!(bound > 0);
    assert_eq!(
        held, bound,
        "the reserved bound stays charged for the request body's whole life"
    );
    assert_eq!(
        after, 0,
        "the body reservation releases exactly once, with no underflow"
    );
}

#[test]
fn chargeback_insert_body_is_refused_rather_than_serialized_under_a_saturated_ceiling() {
    let ceiling = leaked_chargeback_test_ceiling(1_024);
    let events: Vec<ChargeEvent> = (0..8)
        .map(|index| sample_event(&format!("event-{index}")))
        .collect();

    let error = probe_charge_body_materialization_for_tests(ceiling, &events)
        .err()
        .unwrap_or_else(|| panic!("a 1 KiB ceiling cannot admit an eight-row insert body"));
    assert!(
        error.contains("ceiling"),
        "the refusal must name the ceiling: {error}"
    );
    assert_eq!(
        ceiling.used(),
        0,
        "a refused body must not charge the ceiling"
    );
    assert!(ceiling.rejections() > 0);
}

// ---------------------------------------------------------------------------
// Spool replay retained-byte ownership — GHSA-83h5-52mw-f33p.
//
// Replay must not create an attacker-shaped representation outside the
// retained-byte ceiling. A fixed row scratch, decoder window, one bounded
// batch, its line index, and the isolation worklist are reserved before they
// exist. Peak retention is independent of artifact size.
// ---------------------------------------------------------------------------

/// A replay artifact big enough that its decoded bytes dominate every fixed
/// allowance in the accounting below.
fn spool_replay_events(count: usize) -> Vec<ChargeEvent> {
    (0..count)
        .map(|index| sample_event(&format!("evt-ceiling-{index:04}")))
        .collect()
}

fn fixed_width_json_rows(row_bytes: usize, count: usize) -> Vec<u8> {
    const PREFIX: &[u8] = b"{\"padding\":\"";
    const SUFFIX: &[u8] = b"\"}\n";
    assert!(row_bytes > PREFIX.len() + SUFFIX.len());
    let padding = row_bytes - PREFIX.len() - SUFFIX.len();
    let mut rows = Vec::with_capacity(row_bytes.saturating_mul(count));
    for _ in 0..count {
        rows.extend_from_slice(PREFIX);
        rows.resize(rows.len().saturating_add(padding), b'x');
        rows.extend_from_slice(SUFFIX);
    }
    rows
}

fn current_inflight_file(day: &Path) -> std::path::PathBuf {
    fs::read_dir(day)
        .expect("spool day remains readable during replay")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".inflight"))
        })
        .expect("replay owns one in-flight claim while delivering")
}

#[tokio::test]
async fn spool_replay_refuses_before_decoding_when_the_ceiling_cannot_hold_the_artifact() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool.write_events(&spool_replay_events(8)).unwrap();
    let encoded_len = usize::try_from(fs::metadata(&path).unwrap().len()).unwrap();

    // One byte short of the decoded artifact itself. The old replay decoded the
    // whole file into an owned `String` before anything was charged.
    let ceiling = leaked_chargeback_test_ceiling(encoded_len - 1);
    let error = replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| panic!("a ceiling below the artifact size must defer replay"));

    assert!(
        error.contains("ceiling"),
        "the refusal must name the ceiling: {error}"
    );
    assert!(
        !error.to_ascii_lowercase().contains("evt-"),
        "refusal diagnostics must not carry charge-record fields: {error}"
    );
    assert_eq!(
        ceiling.high_water(),
        0,
        "nothing may be decoded, indexed, or serialized before the refusal"
    );
    assert!(ceiling.rejections() > 0, "the refusal must be counted");
    assert_eq!(ceiling.used(), 0, "a refused replay leaks no reservation");
    assert!(
        path.exists(),
        "a ceiling refusal is retryable and must leave the durable record claimable"
    );
}

#[tokio::test]
async fn spool_replay_quarantines_row_length_and_row_count_violations_before_http() {
    let (row_limit, row_count_limit, _, _) = spool_streaming_limits_for_tests();
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let long_row = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FE1"));
    fs::write(&long_row, vec![b'x'; row_limit + 1]).unwrap();
    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("an oversized row is quarantined, not retried");
    assert!(!long_row.exists());
    assert!(
        long_row
            .with_file_name(format!(
                "{}.corrupt",
                long_row.file_name().unwrap().to_string_lossy()
            ))
            .exists()
    );

    let too_many_rows = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FE2"));
    let mut rows = Vec::with_capacity((row_count_limit + 1) * 3);
    for _ in 0..=row_count_limit {
        rows.extend_from_slice(b"{}\n");
    }
    fs::write(&too_many_rows, rows).unwrap();
    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("an over-row-count artifact is quarantined before delivery");
    assert!(!too_many_rows.exists());
    assert!(
        too_many_rows
            .with_file_name(format!(
                "{}.corrupt",
                too_many_rows.file_name().unwrap().to_string_lossy()
            ))
            .exists()
    );
}

#[tokio::test]
async fn spool_replay_quarantines_a_compressed_bomb_during_bounded_preflight() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let plain = vec![b' '; 2 * 1024 * 1024];
    let encoded = encode_spool_bytes_without_ratio_padding_for_tests(&plain).unwrap();
    assert!(
        spool_decompression_limit_for_tests(encoded.len() as u64) < plain.len() as u64,
        "fixture must exceed the encoded-ratio limit"
    );
    let source = day.join(format!(
        "01ARZ3NDEKTSV4RRFFQ69G5FE3.{}.ndjson.zst",
        default_test_owner_tag()
    ));
    fs::write(&source, encoded).unwrap();

    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("a compressed bomb is quarantined without an HTTP attempt");

    assert!(!source.exists());
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists()
    );
}

#[tokio::test]
async fn writer_zstd_artifact_replays_through_the_bounded_streaming_decoder() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let mut settings = spool_settings(temp.path(), 8 * 1024 * 1024);
    settings.compression = SpoolCompression::Zstd;
    let spool = SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap();
    let source = spool.write_events(&spool_replay_events(200)).unwrap();

    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 128, ceiling)
        .await
        .expect("writer-produced zstd must stream through bounded replay");

    assert!(!source.exists());
    assert_eq!(wait_for_requests(&server, 2).await.len(), 2);
    assert_eq!(ceiling.used(), 0);
    assert!(ceiling.high_water() <= ceiling.max());
}

#[tokio::test]
async fn large_uncompressed_replay_has_artifact_size_independent_peak_retention() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 16 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FE4"));
    let padding = "x".repeat(1_000);
    let mut artifact = Vec::new();
    for index in 0..5_000 {
        if index != 0 {
            artifact.push(b'\n');
        }
        artifact.extend_from_slice(
            format!(r#"{{"event_id":"large-{index}","padding":"{padding}"}}"#).as_bytes(),
        );
    }
    assert!(artifact.len() > 4 * 1024 * 1024);
    fs::write(&source, artifact).unwrap();
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);

    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 128, ceiling)
        .await
        .expect("large replay must stream under the fixed ceiling");

    assert!(!source.exists());
    assert_eq!(ceiling.used(), 0);
    assert!(
        ceiling.high_water() <= 6 * 1024 * 1024,
        "streaming peak {} must stay below fixed reader+batch headroom",
        ceiling.high_water()
    );
    assert_eq!(wait_for_requests(&server, 40).await.len(), 40);
}

#[tokio::test]
async fn spool_replay_413_split_does_not_multiply_retained_row_bytes() {
    let server = MockServer::start().await;
    // Whole 8-row file -> 413, then each half -> 413 again, then the quarters
    // deliver. Three levels of splitting over one decoded artifact.
    mount_status_sequence(&server, &[413, 413, 200, 200, 413, 200, 200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let events = spool_replay_events(8);
    let path = spool.write_events(&events).unwrap();
    let encoded_len = usize::try_from(fs::metadata(&path).unwrap().len()).unwrap();

    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 2, ceiling)
        .await
        .expect("split replay must succeed");

    assert!(!path.exists(), "split replay consumes the original file");
    assert_eq!(
        ceiling.used(),
        0,
        "every replay reservation releases exactly once"
    );
    assert_eq!(ceiling.rejections(), 0);

    // Peak retention is one fixed row/reader reservation plus one fixed-capacity
    // streaming batch and its bounded index/worklist, independent of split
    // depth and artifact size.
    assert!(
        ceiling.high_water() > 0,
        "the injected ceiling must really be on the replay path"
    );
    assert!(
        ceiling.high_water() <= 6 * 1024 * 1024,
        "413 splitting must stay inside fixed streaming headroom: high_water={} artifact={}",
        ceiling.high_water(),
        encoded_len
    );

    // Ordering, event identity, and dead-letter semantics are unchanged.
    let requests = wait_for_requests(&server, 7).await;
    let delivered: String = requests
        .iter()
        .map(|request| String::from_utf8(request.body.clone()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    for index in 0..8 {
        assert!(
            delivered.contains(&format!("evt-ceiling-{index:04}")),
            "split replay must preserve every event_id"
        );
    }
}

#[tokio::test]
async fn spool_replay_releases_its_reservations_on_success_and_on_retryable_failure() {
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);

    // Retryable path: unreachable ClickHouse. The artifact, index, worklist, and
    // body all release even though delivery never completed.
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let path = spool.write_events(&spool_replay_events(4)).unwrap();
    replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| panic!("unreachable ClickHouse must be retryable"));
    assert_eq!(
        ceiling.used(),
        0,
        "a retryable failure releases every replay reservation"
    );
    assert!(path.exists(), "the durable record stays claimable");

    // Permanent path: the file is dead-lettered, and that too releases.
    let server = MockServer::start().await;
    // Four rejected rows require the complete seven-node isolation tree.
    mount_status_sequence(&server, &[400, 400, 400, 400, 400, 400, 400]).await;
    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 4, ceiling)
        .await
        .expect("a permanent rejection is not a replay error");
    assert_eq!(
        ceiling.used(),
        0,
        "a dead-lettered replay releases every reservation"
    );
    assert_rejected_sidecar(&path, 400, "permanent_http");

    // Success path.
    let success_server = MockServer::start().await;
    mount_status_sequence(&success_server, &[200]).await;
    let delivered = spool.write_events(&spool_replay_events(3)).unwrap();
    replay_spool_once_with_ceiling_for_tests(&spool, &success_server.uri(), 4, ceiling)
        .await
        .expect("delivery must succeed");
    assert!(!delivered.exists(), "a delivered file is removed");
    assert_eq!(
        ceiling.used(),
        0,
        "a successful replay releases every reservation"
    );
}

// ---------------------------------------------------------------------------
// Fail-closed coverage for replay/dead-letter hardening (PR #3535).
//
// These probes exercise currently uncovered boundary and restoration branches:
// writer admission bounds, hostile on-disk shapes, durable dead-letter publish
// faults, and streaming range validation. Assertions stay behavioral — no
// ignore attributes and no vacuous threshold changes.
// ---------------------------------------------------------------------------

#[test]
fn spool_artifact_materialization_fails_closed_on_row_count_row_bytes_and_replay_ceiling() {
    let (_, max_rows, _, _) = spool_streaming_limits_for_tests();
    let temp = tempfile::tempdir().unwrap();
    let roomy = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let spool = ceiling_spool(&temp, roomy);

    let too_many = vec![sample_event("bound-row-count"); max_rows + 1];
    let error = spool
        .probe_spool_artifact_materialization_for_tests(&too_many)
        .err()
        .unwrap_or_else(|| panic!("row-count overflow must refuse before serialization"));
    assert!(
        error.contains("refusing to spool") && error.contains("row"),
        "unexpected row-count refusal: {error}"
    );
    assert!(
        !error.contains("bound-row-count"),
        "refusal diagnostics must not echo charge-record fields: {error}"
    );

    let mut oversized = sample_event("bound-row-bytes");
    oversized.request_id = Some("x".repeat(200 * 1024));
    let error = spool
        .probe_spool_artifact_materialization_for_tests(&[oversized])
        .err()
        .unwrap_or_else(|| panic!("an oversize conservative row bound must refuse"));
    assert!(
        error.contains("refusing to spool a row") && error.contains("byte"),
        "unexpected row-byte refusal: {error}"
    );

    // Large enough to serialize one JSON row, but below the streaming-replay
    // minimum the writer proves before publishing a durable artifact.
    let tight = leaked_chargeback_test_ceiling(64 * 1024);
    let tight_spool = ceiling_spool(&tempfile::tempdir().unwrap(), tight);
    let error = tight_spool
        .probe_spool_artifact_materialization_for_tests(&[sample_event("bound-replay-ceiling")])
        .err()
        .unwrap_or_else(|| {
            panic!("artifacts that cannot stream under the ceiling must be refused")
        });
    assert!(
        error.contains("streaming replay") || error.contains("retained bytes"),
        "unexpected replay-ceiling refusal: {error}"
    );
    assert_eq!(tight.used(), 0);
    assert_eq!(
        spool_split_worklist_max_entries_for_tests(),
        usize::BITS as usize + 4
    );
}

#[test]
fn streaming_replay_batch_range_validation_fails_closed() {
    let ceiling = leaked_chargeback_test_ceiling(64 * 1024);
    let [empty, out_of_range, inverted] =
        probe_streaming_replay_batch_range_errors_for_tests(ceiling)
            .expect("range probes must run under the test ceiling");
    assert!(empty.contains("empty batch range"), "{empty}");
    assert!(out_of_range.contains("out of range"), "{out_of_range}");
    assert!(inverted.contains("byte range is invalid"), "{inverted}");
    assert_eq!(ceiling.used(), 0);
}

#[test]
fn streaming_spool_reader_defensive_paths_fail_closed() {
    let ceiling = leaked_chargeback_test_ceiling(64 * 1024);
    let [
        batch_overflow,
        single_row,
        payload_charge,
        decoded_overflow,
        buffer_range,
        row_count,
    ] = probe_streaming_spool_reader_defensive_paths_for_tests(ceiling)
        .expect("streaming spool defensive probes must run");
    assert!(
        batch_overflow.contains("batch byte bound overflowed"),
        "{batch_overflow}"
    );
    assert!(
        single_row.contains("one row cannot fit the charged streaming batch"),
        "{single_row}"
    );
    assert!(
        payload_charge.contains("streaming spool batch violated its retained-byte bound"),
        "{payload_charge}"
    );
    assert!(
        decoded_overflow.contains("decoded byte count overflowed"),
        "{decoded_overflow}"
    );
    assert!(
        buffer_range.contains("invalid buffer range"),
        "{buffer_range}"
    );
    assert!(row_count.contains("row count overflowed"), "{row_count}");
    assert_eq!(ceiling.used(), 0);
}

#[test]
fn streaming_replay_batch_range_probe_releases_on_second_index_refusal() {
    let index_bytes = 2usize.saturating_mul(spool_index_entry_bytes_for_tests());
    let ceiling = leaked_chargeback_test_ceiling(128usize.saturating_add(index_bytes));

    let error = probe_streaming_replay_batch_range_errors_for_tests(ceiling)
        .err()
        .unwrap_or_else(|| {
            panic!("the second line index must be refused after both payloads are charged")
        });

    assert!(
        error.contains("ceiling") || error.contains("retained"),
        "unexpected second-index refusal: {error}"
    );
    assert_eq!(ceiling.used(), 0, "all partial probe charges must release");
}

#[cfg(unix)]
#[test]
fn streaming_reader_rejects_a_directory_descriptor_as_non_regular() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("directory.ndjson");
    fs::create_dir(&directory).unwrap();
    let replacement = temp.path().join("unused-replacement.ndjson");
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);

    let error = probe_streaming_replay_path_swap_for_tests(&directory, &replacement, ceiling)
        .err()
        .unwrap_or_else(|| panic!("a directory descriptor must fail before streaming preflight"));

    assert!(
        error.contains("not a regular file"),
        "unexpected error: {error}"
    );
    assert_eq!(ceiling.used(), 0);
}

#[cfg(unix)]
#[test]
fn namespace_coordination_lock_rejects_initial_non_files() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let directory_temp = tempfile::tempdir().unwrap();
    let directory_root = SpoolManager::namespace_root_path_for_tests(
        directory_temp.path(),
        &test_owner_spec("node-a"),
    )
    .unwrap();
    fs::create_dir_all(directory_root.join(".spool-quota.lock")).unwrap();
    let directory_error =
        match SpoolManager::for_tests(spool_settings(directory_temp.path(), 1024 * 1024), "node-a")
        {
            Ok(_) => panic!("a directory must never become the namespace coordination lock"),
            Err(error) => error,
        };
    assert!(
        directory_error.contains("securely open") || directory_error.contains("directory"),
        "unexpected initial directory refusal: {directory_error}"
    );

    let temp = tempfile::tempdir().unwrap();
    let namespace_root =
        SpoolManager::namespace_root_path_for_tests(temp.path(), &test_owner_spec("node-a"))
            .unwrap();
    fs::create_dir_all(&namespace_root).unwrap();
    let lock = namespace_root.join(".spool-quota.lock");
    let lock_c = CString::new(lock.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(lock_c.as_ptr(), 0o600) }, 0);

    let error = match SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a") {
        Ok(_) => panic!("a FIFO must never become the namespace coordination lock"),
        Err(error) => error,
    };

    assert!(
        error.contains("not a regular file") || error.contains("securely open"),
        "unexpected FIFO refusal: {error}"
    );
}

#[tokio::test]
async fn streaming_replay_rejects_concatenated_zstd_past_the_declared_first_frame() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(format!(
        "01ARZ3NDEKTSV4RRFFQ69G5FG1.{}.ndjson.zst",
        default_test_owner_tag()
    ));
    let first = encode_spool_bytes_without_ratio_padding_for_tests(b"{}\n").unwrap();
    let second = encode_spool_bytes_without_ratio_padding_for_tests(b"{}\n").unwrap();
    let mut concatenated = first;
    concatenated.extend_from_slice(&second);
    fs::write(&source, concatenated).unwrap();

    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("bytes beyond the declared first frame are quarantined, not delivered");

    assert!(!source.exists());
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists(),
        "concatenated decoded bytes must fail the complete preflight bound"
    );
}

#[tokio::test]
async fn streaming_replay_quarantines_an_in_place_row_count_change() {
    let server = MockServer::start().await;
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FG2"));
    // A row including its newline is exactly one 64 KiB replay-reader buffer.
    // The first 64 rows fill the 4 MiB HTTP batch, while row 65 remains fully
    // validated and ready without any bytes from row 66 buffered behind it.
    fs::write(&source, fixed_width_json_rows(64 * 1024, 66)).unwrap();
    let mutated = Arc::new(AtomicBool::new(false));
    let mutated_for_mock = Arc::clone(&mutated);
    let day_for_mock = day.clone();
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if !mutated_for_mock.swap(true, Ordering::SeqCst) {
                let claim = current_inflight_file(&day_for_mock);
                std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(claim)
                    .expect("the replay mutation truncates the claimed inode in place");
            }
            ResponseTemplate::new(200)
        })
        .mount(&server)
        .await;

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("a changed second-pass row count is quarantined without retrying delivery");

    assert!(mutated.load(Ordering::SeqCst));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        2,
        "only the completely buffered first batch and row 65 may be delivered"
    );
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists(),
        "the changed artifact must leave the live replay set"
    );
}

#[tokio::test]
async fn streaming_replay_quarantines_a_partial_row_after_in_place_truncation() {
    let server = MockServer::start().await;
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FG3"));
    // One byte beyond the reader buffer deliberately leaves a partial following
    // row buffered when the first 4 MiB batch is sent. Truncating the same inode
    // must reject that partial row before a second HTTP request is attempted.
    fs::write(&source, fixed_width_json_rows(64 * 1024 + 1, 66)).unwrap();
    let mutated = Arc::new(AtomicBool::new(false));
    let mutated_for_mock = Arc::clone(&mutated);
    let day_for_mock = day.clone();
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if !mutated_for_mock.swap(true, Ordering::SeqCst) {
                let claim = current_inflight_file(&day_for_mock);
                std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(claim)
                    .expect("the replay mutation truncates the claimed inode in place");
            }
            ResponseTemplate::new(200)
        })
        .mount(&server)
        .await;

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("a partial second-pass row is quarantined without aborting the replay tick");

    assert!(mutated.load(Ordering::SeqCst));
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the partial buffered row must fail closed before a second delivery"
    );
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists(),
        "the malformed second-pass artifact must be quarantined"
    );
}

#[tokio::test]
async fn streaming_replay_defers_when_the_second_batch_index_is_starved() {
    let server = MockServer::start().await;
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests_with_ceiling(
        spool_settings(temp.path(), 8 * 1024 * 1024),
        "node-a",
        ceiling,
    )
    .unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FG4"));
    fs::write(&source, fixed_width_json_rows(64 * 1024, 66)).unwrap();
    let (_, _, batch_bytes, _) = spool_streaming_limits_for_tests();
    let index_entry_bytes = spool_index_entry_bytes_for_tests();
    let fixed_index_bytes = 128usize.saturating_mul(index_entry_bytes);
    let fixed_worklist_bytes =
        spool_split_worklist_max_entries_for_tests().saturating_mul(index_entry_bytes);
    let narrowed = Arc::new(AtomicBool::new(false));
    let narrowed_for_mock = Arc::clone(&narrowed);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if !narrowed_for_mock.swap(true, Ordering::SeqCst) {
                let used = ceiling.used();
                let narrowed_max = used
                    .checked_sub(fixed_index_bytes)
                    .and_then(|value| value.checked_sub(fixed_worklist_bytes))
                    .expect("the active batch holds both fixed reservations");
                assert!(narrowed_max >= batch_bytes);
                ceiling.set_max_unclamped_for_test(narrowed_max);
            }
            ResponseTemplate::new(200)
        })
        .mount(&server)
        .await;

    let error = replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("the second batch body may fit while its fixed index is refused")
        });

    assert!(narrowed.load(Ordering::SeqCst));
    assert!(
        error.contains("ceiling") || error.contains("deferred"),
        "unexpected second-index refusal: {error}"
    );
    assert!(
        source.exists(),
        "an index refusal must restore the source claim"
    );
    assert_eq!(ceiling.used(), 0);
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn dead_letter_publish_refuses_a_final_planted_after_writer_open() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-dead-letter-publish-race")])
        .unwrap();
    let namespace_root = spool.namespace_root_for_tests().to_path_buf();
    let source_parent = source.parent().unwrap().to_path_buf();
    let payload_final = dead_letter_payload_path(&source);
    let payload_name = payload_final
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let planted = Arc::new(AtomicBool::new(false));
    let planted_for_hook = Arc::clone(&planted);
    let payload_for_hook = payload_final.clone();
    let _clear_hook = ClearSpoolWriteHookGuard;
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, root| {
        if point != SpoolWriteHookPoint::BeforeNamespaceLock
            || root != namespace_root.as_path()
            || planted_for_hook.load(Ordering::SeqCst)
        {
            return;
        }
        let writer_is_open = fs::read_dir(&source_parent)
            .expect("dead-letter race hook reads the spool day")
            .filter_map(Result::ok)
            .any(|entry| {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    return false;
                };
                name.starts_with(&format!("{payload_name}.write-")) && name.ends_with(".tmp")
            });
        if writer_is_open {
            fs::create_dir(&payload_for_hook)
                .expect("the race plants a non-file final after writer preflight");
            planted_for_hook.store(true, Ordering::SeqCst);
        }
    })));

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a post-open non-file final must fail dead-letter publication"));
    set_spool_write_hook_for_tests(None);

    assert!(planted.load(Ordering::SeqCst));
    assert!(
        error.contains("failed to replace prior dead-letter payload")
            || error.contains("directory"),
        "unexpected post-open publish refusal: {error}"
    );
    assert!(
        source.exists(),
        "the complete source claim must be restored"
    );
    assert!(
        payload_final.is_dir(),
        "the planted final is never replaced"
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn dead_letter_publish_refuses_a_completed_temp_path_replacement() {
    use std::os::unix::fs::PermissionsExt;

    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let event = sample_event("evt-dead-letter-temp-replacement");
    let expected_payload = serialize_json_each_row(std::slice::from_ref(&event)).unwrap();
    let source = spool.write_events(&[event]).unwrap();
    let namespace_root = spool.namespace_root_for_tests().to_path_buf();
    let source_parent = source.parent().unwrap().to_path_buf();
    let payload_final = dead_letter_payload_path(&source);
    let payload_name = payload_final
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let displaced_writer = temp.path().join("displaced-dead-letter-writer");
    let displaced_for_hook = displaced_writer.clone();
    let hostile_payload = b"hostile-planted-dead-letter".to_vec();
    let hostile_for_hook = hostile_payload.clone();
    let planted_temp = Arc::new(Mutex::new(None));
    let planted_for_hook = Arc::clone(&planted_temp);
    let replaced = Arc::new(AtomicBool::new(false));
    let replaced_for_hook = Arc::clone(&replaced);
    let _clear_hook = ClearSpoolWriteHookGuard;
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, root| {
        if point != SpoolWriteHookPoint::BeforeNamespaceLock
            || root != namespace_root.as_path()
            || replaced_for_hook.load(Ordering::SeqCst)
        {
            return;
        }
        let completed_temp = fs::read_dir(&source_parent)
            .expect("dead-letter replacement hook reads the spool day")
            .filter_map(Result::ok)
            .find_map(|entry| {
                let name = entry.file_name();
                let name = name.to_str()?;
                let metadata = entry.metadata().ok()?;
                (name.starts_with(&format!("{payload_name}.write-"))
                    && name.ends_with(".tmp")
                    && metadata.len() > 0)
                    .then_some(entry.path())
            });
        let Some(completed_temp) = completed_temp else {
            return;
        };
        fs::rename(&completed_temp, &displaced_for_hook)
            .expect("the race preserves the completed writer inode outside the managed path");
        fs::write(&completed_temp, &hostile_for_hook)
            .expect("the race plants hostile bytes at the predictable temp path");
        fs::set_permissions(&completed_temp, fs::Permissions::from_mode(0o600))
            .expect("the planted replacement has valid owner-only permissions");
        *planted_for_hook.lock().expect("planted temp path") = Some(completed_temp);
        replaced_for_hook.store(true, Ordering::SeqCst);
    })));

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a replaced completed dead-letter temp must fail publication"));
    set_spool_write_hook_for_tests(None);

    assert!(replaced.load(Ordering::SeqCst));
    assert!(
        error.contains("metadata changed")
            || error.contains("does not name the opened writer file")
            || error.contains("file identity"),
        "unexpected completed-temp replacement refusal: {error}"
    );
    assert!(
        source.exists(),
        "the authoritative source must remain replayable"
    );
    assert!(
        !payload_final.exists(),
        "hostile temp bytes must never be accepted as the dead-letter payload"
    );
    assert!(
        !dead_letter_meta_path(&source).exists(),
        "metadata must not publish for a rejected payload identity"
    );
    assert_eq!(
        fs::read_to_string(&displaced_writer).unwrap(),
        expected_payload,
        "the displaced original descriptor target must not be modified"
    );
    let planted_temp = planted_temp
        .lock()
        .unwrap()
        .clone()
        .expect("the hostile temp path was recorded");
    assert_eq!(
        fs::read(planted_temp).unwrap(),
        hostile_payload,
        "the planted replacement must not be removed or rewritten"
    );
}

/// A directory planted at the claim pathname is present, wrong type, and never
/// any honest writer's artifact — but the `.rejected.*` names are derived from
/// that pathname, so a handoff that can no longer prove it owns the pathname
/// owns none of those names either. Nothing is opened, appended, published,
/// removed, or accounted; the claim is left inert for operator reconciliation.
#[tokio::test]
async fn dead_letter_handoff_publishes_nothing_when_the_source_path_becomes_a_directory() {
    let server = MockServer::start().await;
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-dead-letter-source-race")])
        .unwrap();
    let before = spool.cached_stats_for_tests();
    let day = source.parent().unwrap().to_path_buf();
    let day_for_mock = day.clone();
    let displaced = temp.path().join("displaced-authoritative-source.ndjson");
    let displaced_for_mock = displaced.clone();
    let changed = Arc::new(AtomicBool::new(false));
    let changed_for_mock = Arc::clone(&changed);
    let planted_claim: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let planted_claim_for_mock = Arc::clone(&planted_claim);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if !changed_for_mock.swap(true, Ordering::SeqCst) {
                let claim = current_inflight_file(&day_for_mock);
                fs::rename(&claim, &displaced_for_mock)
                    .expect("the race preserves the original claimed inode");
                fs::create_dir(&claim).expect("the race plants a directory at the claim path");
                *planted_claim_for_mock.lock().expect("planted claim slot") = Some(claim);
            }
            ResponseTemplate::new(400)
        })
        .mount(&server)
        .await;

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("the dead-letter handoff must refuse a replaced claim pathname"));

    assert!(changed.load(Ordering::SeqCst));
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected terminal claim refusal: {error}"
    );
    let planted = planted_claim
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim path");
    assert!(
        planted.is_dir(),
        "the planted directory must be left exactly where it was planted"
    );
    assert!(
        !source.exists(),
        "a claim pathname that stopped resolving to the pinned artifact must never be released back to the replayable name"
    );
    let displaced_bytes = fs::read(&displaced).unwrap();
    assert!(
        String::from_utf8_lossy(&displaced_bytes).contains("evt-dead-letter-source-race"),
        "the displaced authoritative evidence must remain intact"
    );
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "a wrong-type claim pathname must authorize no rejected-payload publication"
    );
    assert!(
        !dead_letter_meta_path(&source).exists(),
        "a wrong-type claim pathname must authorize no rejected-metadata publication"
    );
    let quarantined = fs::read_dir(&day)
        .expect("spool day remains readable")
        .filter_map(Result::ok)
        .any(|entry| entry.file_name().to_string_lossy().ends_with(".corrupt"));
    assert!(
        !quarantined,
        "a wrong-type claim pathname must never be quarantined"
    );
    assert_eq!(
        spool.cached_stats_for_tests(),
        before,
        "a refused handoff must not change the maintained owned-file/byte accounting"
    );
}

// ---------------------------------------------------------------------------
// Same-UID substitution of the claim pathname through the production replay
// path. The authoritative artifact is a descriptor this replay opened and
// validated, not a metadata snapshot, so a planted regular file at the claim
// pathname must never be renamed, removed, quarantined, released, or accounted
// out — while the dead-letter evidence this attempt constructed must still be
// published durably.
// ---------------------------------------------------------------------------

/// Bytes of the file a same-UID racer plants at the claim pathname.
#[cfg(unix)]
const PLANTED_CLAIM_SUBSTITUTE: &[u8] = b"{\"event_id\":\"planted-not-the-claimed-artifact\"}\n";

/// Clears the process-global replay hook on every exit path, panics included.
#[cfg(unix)]
struct ClearReplayHookOnDrop;

#[cfg(unix)]
impl Drop for ClearReplayHookOnDrop {
    fn drop(&mut self) {
        set_spool_replay_hook_for_tests(None);
    }
}

/// Install a one-shot substitution of the claim pathname at `point`.
///
/// The authoritative artifact is renamed out of the managed tree first, so its
/// inode survives exactly as a hostile racer would leave it, and a *different*
/// regular file then occupies the claim pathname. Returns the "fired" flag and
/// the claim pathname the race observed.
#[cfg(unix)]
fn install_claim_substitution_hook(
    namespace_root: std::path::PathBuf,
    displaced: std::path::PathBuf,
    point: SpoolReplayHookPoint,
) -> (Arc<AtomicBool>, Arc<Mutex<Option<std::path::PathBuf>>>) {
    let fired = Arc::new(AtomicBool::new(false));
    let claim_slot: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let fired_for_hook = Arc::clone(&fired);
    let claim_for_hook = Arc::clone(&claim_slot);
    set_spool_replay_hook_for_tests(Some(Arc::new(move |observed, claimed| {
        if observed != point || !claimed.starts_with(&namespace_root) {
            return;
        }
        if fired_for_hook.swap(true, Ordering::SeqCst) {
            return;
        }
        fs::rename(claimed, &displaced).expect("the race preserves the claimed inode");
        fs::write(claimed, PLANTED_CLAIM_SUBSTITUTE)
            .expect("the race plants a substitute regular file");
        *claim_for_hook.lock().expect("planted claim slot") = Some(claimed.to_path_buf());
    })));
    (fired, claim_slot)
}

/// Install a one-shot *wrong-type* replacement of the claim pathname at `point`.
///
/// Companion to [`install_claim_substitution_hook`]. The authoritative artifact
/// is renamed out of the managed tree first, and a directory then occupies the
/// claim pathname: present, wrong type, and never any honest writer's artifact.
/// Shape is still not authority — the `.rejected.*` names are derived from this
/// pathname, so a handoff that can no longer prove it owns the pathname may not
/// publish into that namespace either.
#[cfg(unix)]
fn install_claim_directory_substitution_hook(
    namespace_root: std::path::PathBuf,
    displaced: std::path::PathBuf,
    point: SpoolReplayHookPoint,
) -> (Arc<AtomicBool>, Arc<Mutex<Option<std::path::PathBuf>>>) {
    let fired = Arc::new(AtomicBool::new(false));
    let claim_slot: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let fired_for_hook = Arc::clone(&fired);
    let claim_for_hook = Arc::clone(&claim_slot);
    set_spool_replay_hook_for_tests(Some(Arc::new(move |observed, claimed| {
        if observed != point || !claimed.starts_with(&namespace_root) {
            return;
        }
        if fired_for_hook.swap(true, Ordering::SeqCst) {
            return;
        }
        fs::rename(claimed, &displaced).expect("the race preserves the claimed inode");
        fs::create_dir(claimed).expect("the race plants a directory at the claim pathname");
        *claim_for_hook.lock().expect("planted claim slot") = Some(claimed.to_path_buf());
    })));
    (fired, claim_slot)
}

#[cfg(unix)]
fn spool_day_has_quarantine(day: &Path) -> bool {
    fs::read_dir(day)
        .expect("spool day remains readable")
        .filter_map(Result::ok)
        .any(|entry| entry.file_name().to_string_lossy().ends_with(".corrupt"))
}

/// Any published or half-published dead-letter artifact left in `day`.
///
/// Covers the `.rejected.ndjson` payload, the `.rejected.meta` record, and the
/// generation-attributed handoff temps of either, whose exact names depend on
/// the process tag and generation.
#[cfg(unix)]
fn spool_day_has_dead_letter_residue(day: &Path) -> bool {
    fs::read_dir(day)
        .expect("spool day remains readable")
        .filter_map(Result::ok)
        .any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.contains(".rejected") || name.ends_with(".tmp")
        })
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn claim_substituted_after_the_validated_replay_open_is_never_mutated() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-substitute-after-validated-open")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::AfterMatchingReplayOpen,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a substituted claim pathname must fail the tick"));
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    // The refusal can surface either at claim renewal (a rename of the claim
    // pathname) or at the terminal claim operation, depending on whether this
    // batch crosses a lease second. Both are the same fail-closed decision and
    // both must leave the substitute alone, so the assertions below hold either
    // way; the deterministic pre-finalization publication refusal is covered by
    // `claim_substituted_before_finalization_publishes_nothing_and_never_mutates`.
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected substituted-claim diagnostic: {error}"
    );
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the planted regular file must be byte-identical and never rewritten"
    );
    assert!(
        !source.exists(),
        "a substituted claim must never be released back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "a substituted claim must never be quarantined"
    );
    assert_eq!(
        fs::read(&displaced).unwrap(),
        authoritative_bytes,
        "the displaced authoritative artifact must remain intact"
    );
    let after = spool.cached_stats_for_tests();
    assert!(
        after.files >= before.files && after.bytes >= before.bytes,
        "no owned-file or owned-byte accounting may be released for a pathname that stopped resolving to the pinned artifact"
    );
    spool
        .prepare_live_storage_for_tests()
        .expect("maintenance reports the abandoned claim without restoring it");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "descriptor-free maintenance must leave the substitute inert under the claim name"
    );
    assert!(
        !source.exists(),
        "maintenance must never promote the substitute into the replayable namespace"
    );
    assert!(
        spool
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "the substituted artifact must remain absent from the replay worklist"
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn claim_substituted_before_finalization_publishes_nothing_and_never_mutates() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-substitute-before-finalize")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeReplayFinalize,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("the terminal claim operation must refuse a substituted claim pathname")
        });
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    // The first claim-bound step finalization reaches is the rejected-payload
    // publication, and its own stage diagnostic is what must come back: a
    // retryable classification here would send the tick into the claim-release
    // path, where the release is correctly refused but its refusal replaces the
    // message that says where authorization was lost.
    assert!(
        error.contains("unauthorized dead-letter payload publish"),
        "the payload publish stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected terminal-claim diagnostic: {error}"
    );

    // Payload and metadata publication both end in a rename that can replace an
    // existing sibling. They are destructive mutations too, so the substituted
    // claim authorizes neither one.
    let payload_path = dead_letter_payload_path(&source);
    let meta_path = dead_letter_meta_path(&source);
    assert!(
        !payload_path.exists(),
        "a substituted claim must not authorize rejected-payload publication"
    );
    assert!(
        !meta_path.exists(),
        "a substituted claim must not authorize rejected-metadata publication"
    );

    // Refusing publication also authorizes nothing against the substitute.
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the planted regular file must be byte-identical and never rewritten"
    );
    assert!(
        !source.exists(),
        "the substitute must never be released back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "the substitute must never be quarantined"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    // Nothing was published or accounted out.
    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files, before.files,
        "the substituted claim must not change the owned-file accounting"
    );
    assert_eq!(
        after.bytes, before.bytes,
        "the substituted claim must not change the owned-byte accounting"
    );
}

/// Same boundary as
/// `claim_substituted_before_finalization_publishes_nothing_and_never_mutates`,
/// but with the cheapest hostile substitution of all: a directory. The payload
/// writer was opened and appended while the claim was still live, so this is the
/// exact interleaving in which a publication that trusted an earlier stage's
/// proof would reach the derived `.rejected.*` names.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn wrong_type_claim_before_finalization_publishes_nothing_and_never_mutates() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-wrong-type-before-finalize")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_directory_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeReplayFinalize,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("finalization must refuse a wrong-type claim pathname"));
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    assert!(
        error.contains("unauthorized dead-letter payload publish"),
        "the payload publish stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected wrong-type finalization diagnostic: {error}"
    );

    // Publication of either sibling ends in a rename that can replace whatever
    // now holds the derived name. Shape is not authority, so a planted directory
    // authorizes neither one.
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "a wrong-type claim must not authorize rejected-payload publication"
    );
    assert!(
        !dead_letter_meta_path(&source).exists(),
        "a wrong-type claim must not authorize rejected-metadata publication"
    );

    let planted = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert!(
        planted.is_dir(),
        "the planted directory must be left exactly where it was planted"
    );
    assert!(
        !source.exists(),
        "the planted directory must never be released back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "the planted directory must never be quarantined"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files, before.files,
        "a refused wrong-type handoff must not change the owned-file accounting"
    );
    assert_eq!(
        after.bytes, before.bytes,
        "a refused wrong-type handoff must not change the owned-byte accounting"
    );
}

/// Claim authorization lost *during* streaming dead-letter staging, at the
/// append stage: the payload writer was already opened while the claim was live,
/// and a wrong-type replacement then takes the pathname before the rejected rows
/// are admitted and appended.
///
/// That loss is not a transient delivery or storage failure, so it must not be
/// reported as retryable. A retryable classification sends the tick into the
/// exact-claim-bound release path, which correctly refuses — but returns the
/// refusal's own diagnostic in place of the one that says *where* authorization
/// was lost. The stage-named diagnostic below is what proves no release was
/// attempted and no result was substituted for it.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn wrong_type_claim_during_dead_letter_append_is_unauthorized_not_retryable() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-wrong-type-during-append")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_directory_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeDeadLetterPayloadAppend,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a wrong-type claim during dead-letter append must fail the tick")
        });
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    // The append stage's own diagnostic, not a release refusal standing in for
    // it. Both messages are produced by the same claim predicate and are
    // otherwise textually identical, so this prefix is the discriminator.
    assert!(
        error.contains("unauthorized dead-letter payload append"),
        "the append stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "the original authorization diagnostic must be preserved verbatim: {error}"
    );

    // No publication, no eviction, no accounting, and no handoff residue: the
    // opened temp is removed by its descriptor-bound drop.
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "an unauthorized append must not authorize rejected-payload publication"
    );
    assert!(
        !dead_letter_meta_path(&source).exists(),
        "an unauthorized append must not authorize rejected-metadata publication"
    );
    assert!(
        !spool_day_has_dead_letter_residue(&day),
        "an unauthorized append must leave no dead-letter payload, record, or handoff temp"
    );

    let planted = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert!(
        planted.is_dir(),
        "the planted directory must be left exactly where it was planted"
    );
    assert!(
        !source.exists(),
        "an unauthorized append must never release the pathname back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "an unauthorized append must never quarantine the pathname"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files, before.files,
        "an unauthorized append must not change the owned-file accounting"
    );
    assert_eq!(
        after.bytes, before.bytes,
        "an unauthorized append must not change the owned-byte accounting"
    );
}

/// The same boundary one stage earlier, with the cheaper substitution: a
/// same-UID regular file takes the claim pathname before the dead-letter payload
/// writer is even opened, so not even a handoff temp may be created for it.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn substituted_claim_during_dead_letter_open_is_unauthorized_not_retryable() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-substitute-during-open")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeDeadLetterPayloadOpen,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a substituted claim during dead-letter open must fail the tick")
        });
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    assert!(
        error.contains("unauthorized dead-letter payload open"),
        "the open stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "the original authorization diagnostic must be preserved verbatim: {error}"
    );
    assert!(
        !spool_day_has_dead_letter_residue(&day),
        "an unauthorized open must not create a handoff temp or publish either sibling"
    );

    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the planted regular file must be byte-identical and never rewritten"
    );
    assert!(
        !source.exists(),
        "an unauthorized open must never release the substitute back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "an unauthorized open must never quarantine the substitute"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files, before.files,
        "an unauthorized open must not change the owned-file accounting"
    );
    assert_eq!(
        after.bytes, before.bytes,
        "an unauthorized open must not change the owned-byte accounting"
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn finalize_authorization_precedes_generic_publication_failure() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-generic-finalize-failure")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let meta_path = dead_letter_meta_path(&source);
    // Ordinary I/O failure inside finalization: the metadata temp name is
    // occupied by a directory, exactly as in
    // `replay_keeps_original_when_dead_letter_metadata_cannot_be_written`.
    let meta_temp = meta_path.with_file_name(format!(
        "{}.tmp",
        meta_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
    ));
    fs::create_dir(&meta_temp).unwrap();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeReplayFinalize,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a blocked metadata store must still fail the tick"));
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    // Claim authorization is checked before payload/meta publication can reach
    // the unrelated occupied metadata-temp path, so the authorization refusal —
    // not the blocked metadata store, and not a release refusal standing in for
    // either — is what the tick reports.
    assert!(
        error.contains("unauthorized dead-letter payload publish"),
        "the payload publish stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "the authorization refusal must be reported: {error}"
    );
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the finalize path must not rewrite the substitute"
    );
    assert!(
        !source.exists(),
        "the finalize path must not rename the substitute into the replayable namespace"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "the finalize path must not quarantine the substitute"
    );
    assert!(
        !meta_path.exists(),
        "claim authorization must run before rejected-metadata publication"
    );
    assert!(
        !dead_letter_payload_path(&source).exists(),
        "claim authorization must run before rejected-payload publication"
    );
}

/// Claim authorization lost at the *metadata* publication, after the durable
/// rejected payload was already published under a live claim.
///
/// Metadata publication ends in a replacing rename of a name derived from the
/// claim pathname, so it is claim-bound like every other destructive step. A
/// retryable classification here would send the tick into the release path,
/// where the release is correctly refused but replaces the diagnostic that says
/// authorization was lost at metadata publication.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn substituted_claim_before_metadata_publish_is_unauthorized_not_retryable() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-substitute-before-meta-publish")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeDeadLetterMetaPublish,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a substituted claim at metadata publication must fail the tick")
        });
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    assert!(
        error.contains("unauthorized dead-letter metadata publish"),
        "the metadata publish stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "the original authorization diagnostic must be preserved verbatim: {error}"
    );

    // Evidence completed while the claim was still live stays published; the
    // record derived from a pathname this handoff can no longer prove it owns
    // does not, and neither does its handoff temp.
    let payload_path = dead_letter_payload_path(&source);
    assert!(
        payload_path.is_file(),
        "the payload published under a live claim must stay published"
    );
    assert!(
        !dead_letter_meta_path(&source).exists(),
        "an unauthorized metadata publish must publish no record"
    );
    assert!(
        !dead_letter_meta_temp_path(&source).exists(),
        "an unauthorized metadata publish must leave no handoff temp"
    );

    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(
        fs::read(&claim).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the planted regular file must be byte-identical and never rewritten"
    );
    assert!(
        !source.exists(),
        "an unauthorized metadata publish must never release the substitute back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "an unauthorized metadata publish must never quarantine the substitute"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    // Exactly the live-claim payload publication is accounted: the refused
    // record adds nothing, and the still-present source is never accounted out.
    let payload_bytes = fs::metadata(&payload_path).unwrap().len();
    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files,
        before.files + 1,
        "only the payload published under a live claim may be accounted"
    );
    assert_eq!(
        after.bytes,
        before.bytes + payload_bytes,
        "only the payload published under a live claim may be accounted"
    );
}

/// Claim authorization lost at the *terminal* claim removal, with both durable
/// dead-letter siblings already published under a live claim.
///
/// This is the last window in the handoff, and the most destructive step: it
/// unlinks the authoritative artifact and accounts its bytes out. Shape is not
/// authority, so a planted directory holding the claim pathname authorizes
/// neither the unlink nor a release, and the completed evidence beside it is not
/// a substitute for the missing proof.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn wrong_type_claim_before_terminal_removal_is_unauthorized_not_retryable() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400]).await;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-wrong-type-before-terminal-removal")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let before = spool.cached_stats_for_tests();
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_directory_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeTerminalClaimRemoval,
    );

    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a wrong-type claim at terminal removal must fail the tick"));
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    assert!(
        error.contains("unauthorized terminal claim removal"),
        "the terminal removal stage's unauthorized diagnostic must be the one returned: {error}"
    );
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "the original authorization diagnostic must be preserved verbatim: {error}"
    );

    let payload_path = dead_letter_payload_path(&source);
    let meta_path = dead_letter_meta_path(&source);
    assert!(
        payload_path.is_file(),
        "evidence published under a live claim must stay published"
    );
    assert!(
        meta_path.is_file(),
        "evidence published under a live claim must stay published"
    );

    let planted = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert!(
        planted.is_dir(),
        "the planted directory must be left exactly where it was planted"
    );
    assert!(
        !source.exists(),
        "an unauthorized terminal removal must never release the pathname back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "an unauthorized terminal removal must never quarantine the pathname"
    );
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);

    // Both siblings published under the live claim are accounted; the source the
    // terminal step refused to unlink is never accounted out.
    let payload_bytes = fs::metadata(&payload_path).unwrap().len();
    let meta_bytes = fs::metadata(&meta_path).unwrap().len();
    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files,
        before.files + 2,
        "a refused terminal removal must not account the source out"
    );
    assert_eq!(
        after.bytes,
        before.bytes + payload_bytes + meta_bytes,
        "a refused terminal removal must not account the source out"
    );
}

/// Claim renewal renames the claim pathname onto a fresh lease deadline, so a
/// pathname that stopped resolving to the pinned artifact must refuse it as an
/// authorization loss rather than an ordinary storage failure.
///
/// Driven through the explicit-deadline seam because the production renewal
/// renames only when the deadline actually moves — an end-to-end tick reaches
/// the rename only when a delivery chunk boundary happens to cross a wall-clock
/// second, which is exactly the nondeterminism this classification must not
/// depend on. A retryable classification here would send the tick into the
/// claim-release path.
#[cfg(unix)]
#[test]
fn claim_renewal_refuses_a_substituted_pathname_as_unauthorized() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-renewal-substitution")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let mut claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("the owner claims its own durable record");
    let claim_path = claim.claim_path_for_tests().to_path_buf();

    // Same-UID substitution: the authoritative artifact keeps its inode outside
    // the managed tree and a different regular file takes the claim pathname.
    let displaced = outside.path().join("displaced-authoritative-source.ndjson");
    fs::rename(&claim_path, &displaced).unwrap();
    fs::write(&claim_path, PLANTED_CLAIM_SUBSTITUTE).unwrap();
    let before = spool.cached_stats_for_tests();

    // 2100-01-01T00:00:00Z, unambiguously distinct from the initial deadline, so
    // the renewal rename is always attempted.
    let far_future = 4_102_444_800i64;
    let renewed_suffix = format!("-{far_future}.inflight");
    match spool
        .probe_renew_claim_at_for_tests(&mut claim, far_future)
        .err()
        .unwrap_or_else(|| panic!("a substituted claim pathname must not be renewed"))
    {
        ClaimMutationOutcomeForTests::Unauthorized(message) => {
            assert!(
                message.contains("no longer resolves to the authoritative claimed artifact"),
                "unexpected renewal refusal diagnostic: {message}"
            );
            assert!(
                message.contains(&claim_path.display().to_string()),
                "the refusal must name the claim pathname it refused: {message}"
            );
        }
        ClaimMutationOutcomeForTests::Retryable(message) => panic!(
            "renewal must not report an authorization loss as a retryable failure: {message}"
        ),
    }

    assert_eq!(
        fs::read(&claim_path).unwrap(),
        PLANTED_CLAIM_SUBSTITUTE,
        "the planted regular file must be byte-identical and never rewritten"
    );
    assert_eq!(
        claim.claim_path_for_tests(),
        claim_path,
        "a refused renewal must not move the live claim handle onto a new lease name"
    );
    assert!(
        !fs::read_dir(&day)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .ends_with(&renewed_suffix)),
        "a refused renewal must not create the renewed lease name"
    );
    assert!(
        !source.exists(),
        "a refused renewal must never release the substitute back to the replayable name"
    );
    assert!(
        !spool_day_has_quarantine(&day),
        "a refused renewal must never quarantine the substitute"
    );
    assert!(
        !spool_day_has_dead_letter_residue(&day),
        "a refused renewal must publish no dead-letter evidence"
    );
    assert_eq!(
        fs::read(&displaced).unwrap(),
        authoritative_bytes,
        "the displaced authoritative artifact must remain intact"
    );
    assert!(
        spool
            .list_replayable_spool_files_for_tests()
            .unwrap()
            .is_empty(),
        "the substituted artifact must never enter the replay worklist"
    );

    let after = spool.cached_stats_for_tests();
    assert_eq!(
        after.files, before.files,
        "a refused renewal must not change the owned-file accounting"
    );
    assert_eq!(
        after.bytes, before.bytes,
        "a refused renewal must not change the owned-byte accounting"
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn initial_ceiling_release_never_promotes_a_substituted_claim() {
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, ceiling);
    let source = spool
        .write_events(&[sample_event("evt-initial-ceiling-substitution")])
        .unwrap();
    let day = source.parent().unwrap().to_path_buf();
    let authoritative_bytes = fs::read(&source).unwrap();
    let displaced = outside
        .path()
        .join("displaced-before-ceiling-release.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeInitialCeilingRelease,
    );
    let peer_hold = ceiling
        .try_acquire(ceiling.max())
        .expect("a peer reservation saturates the replay ceiling");

    let error = replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| panic!("the bound initial release must refuse a substituted claim"));
    drop(peer_hold);
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected initial-release diagnostic: {error}"
    );
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(fs::read(&claim).unwrap(), PLANTED_CLAIM_SUBSTITUTE);
    assert!(
        !source.exists(),
        "the initial ceiling path must not promote the substitute into the replayable name"
    );
    assert!(!spool_day_has_quarantine(&day));
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);
    assert_eq!(ceiling.used(), 0);
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn initial_unreadable_quarantine_never_renames_a_substituted_claim() {
    let hard_limit = spool_artifact_byte_limit_for_tests();
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(
        spool_settings(temp.path(), hard_limit.saturating_mul(2)),
        "node-a",
    )
    .unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FG0"));
    let source_file = fs::File::create(&source).unwrap();
    source_file.set_len(hard_limit.saturating_add(1)).unwrap();
    drop(source_file);
    let displaced = outside
        .path()
        .join("displaced-before-initial-quarantine.ndjson");

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::BeforeInitialUnreadableQuarantine,
    );

    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("a refused quarantine leaves the substitute untouched and ends this candidate");
    drop(clear);

    assert!(fired.load(Ordering::SeqCst));
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(fs::read(&claim).unwrap(), PLANTED_CLAIM_SUBSTITUTE);
    assert!(
        !source.exists(),
        "initial quarantine must not rename the substitute onto any durable source name"
    );
    assert!(!spool_day_has_quarantine(&day));
    assert_eq!(
        fs::metadata(&displaced).unwrap().len(),
        hard_limit.saturating_add(1)
    );
}

#[cfg(unix)]
#[test]
fn streaming_replay_refuses_a_path_swap_after_bounded_preflight() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source.ndjson");
    let replacement = temp.path().join("replacement.ndjson");
    fs::write(&source, b"{\"event_id\":\"validated-row\"}\n").unwrap();
    fs::write(&replacement, b"{\"event_id\":\"replaced-row!\"}\n").unwrap();
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);

    let error = probe_streaming_replay_path_swap_for_tests(&source, &replacement, ceiling)
        .expect("a replaced replay path must fail closed after preflight");

    assert!(error.contains("changed file identity"), "{error}");
    assert!(!error.contains("validated-row"), "{error}");
    assert!(!error.contains("replaced-row"), "{error}");
    assert_eq!(
        fs::read(&source).unwrap(),
        b"{\"event_id\":\"replaced-row!\"}\n"
    );
    assert_eq!(ceiling.used(), 0);
}

#[test]
fn preallocated_payload_capacity_guard_refuses_undersized_reservations() {
    let ceiling = leaked_chargeback_test_ceiling(64 * 1024);
    probe_preallocated_payload_capacity_guard_for_tests(ceiling)
        .expect("capacity guard must refuse an undersized reservation");
    assert_eq!(ceiling.used(), 0);
}

#[tokio::test]
async fn spool_replay_quarantines_hostile_json_shapes_and_whitespace_only_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    for (ulid, payload, label) in [
        (
            "01ARZ3NDEKTSV4RRFFQ69G5FF1",
            &b"[1,2,3]\n"[..],
            "non-object JSONEachRow",
        ),
        (
            "01ARZ3NDEKTSV4RRFFQ69G5FF2",
            &b"{not-json}\n"[..],
            "malformed JSONEachRow",
        ),
        (
            "01ARZ3NDEKTSV4RRFFQ69G5FF3",
            &b"   "[..],
            "whitespace-only artifact",
        ),
    ] {
        let source = day.join(owned_data_name(ulid));
        fs::write(&source, payload).unwrap();
        replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
            .await
            .unwrap_or_else(|error| panic!("{label} must not become a retryable tick: {error}"));
        if label.contains("whitespace-only") {
            // Whitespace-only content yields zero billable rows and is removed.
            assert!(
                !source.exists(),
                "{label} must leave no durable claim behind"
            );
        } else {
            assert!(
                !source.exists(),
                "{label} must be removed from the replay set"
            );
            assert!(
                source
                    .with_file_name(format!(
                        "{}.corrupt",
                        source.file_name().unwrap().to_string_lossy()
                    ))
                    .exists(),
                "{label} must be quarantined for operator review"
            );
        }
    }
}

/// The unreachable ClickHouse endpoint every hostile-artifact scenario below
/// replays against: reaching it at all would mean an artifact was admitted for
/// delivery, and the resulting `network` deferral would mask the fail-closed
/// decision under test.
#[cfg(unix)]
const UNREACHABLE_INSERT_URL: &str = "http://127.0.0.1:1/";

/// Prepare one isolated spool namespace and its day directory.
///
/// `replay_spool_once` processes the whole owned inventory rather than a named
/// target, so scenarios may not share a spool: a case that legitimately leaves a
/// replayable record behind (a mode-000 file carries no descriptor to bind, so
/// it is left exactly where it is) would otherwise be selected by a later
/// case's tick, reach the unreachable endpoint, and return `network` before the
/// artifact under test was ever inspected.
#[cfg(unix)]
fn isolated_replay_fixture(temp: &tempfile::TempDir) -> (SpoolManager, std::path::PathBuf) {
    let spool = test_spool(temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    (spool, day)
}

#[cfg(unix)]
fn quarantine_sibling(path: &Path) -> std::path::PathBuf {
    path.with_file_name(format!(
        "{}.corrupt",
        path.file_name().unwrap().to_string_lossy()
    ))
}

#[cfg(unix)]
#[tokio::test]
async fn spool_replay_fails_closed_on_non_file_hardlink_symlink_and_declared_zstd_size() {
    use std::fs::hard_link;
    use std::os::unix::fs::{PermissionsExt, symlink};

    // A directory wearing a durable data name is never a replay candidate: the
    // inventory walk enumerates real nodes and only regular files reach a claim.
    {
        let temp = tempfile::tempdir().unwrap();
        let (spool, day) = isolated_replay_fixture(&temp);
        let directory = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FF4"));
        fs::create_dir(&directory).unwrap();

        replay_spool_once_for_tests(&spool, UNREACHABLE_INSERT_URL)
            .await
            .expect("a directory planted as a spool artifact must not abort the tick");

        assert!(
            directory.is_dir(),
            "the planted directory must be left exactly where it was planted"
        );
        assert!(
            !quarantine_sibling(&directory).exists(),
            "a wrong-type pathname must never be quarantined"
        );
        assert!(
            spool
                .list_replayable_spool_files_for_tests()
                .unwrap()
                .is_empty(),
            "a directory must never enter the replay worklist"
        );
    }

    // Both names of a hard-linked pair fail the single-link claim proof. Each is
    // demoted to its own `.corrupt` sibling, bound to the exact inode the
    // refusal opened, and neither is ever delivered.
    {
        let temp = tempfile::tempdir().unwrap();
        let (spool, day) = isolated_replay_fixture(&temp);
        let linked = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FF5"));
        fs::write(&linked, br#"{"event_id":"hardlink"}"#).unwrap();
        let alias = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FF6"));
        hard_link(&linked, &alias).unwrap();

        replay_spool_once_for_tests(&spool, UNREACHABLE_INSERT_URL)
            .await
            .expect("hard-linked artifacts are unreadable and must not abort the tick");

        assert!(
            quarantine_sibling(&linked).is_file() && quarantine_sibling(&alias).is_file(),
            "every hard-linked name must be demoted to its own quarantine sibling"
        );
        assert!(
            !linked.exists() && !alias.exists(),
            "no hard-linked name may remain under a replayable name"
        );
        assert!(
            spool
                .list_replayable_spool_files_for_tests()
                .unwrap()
                .is_empty(),
            "quarantined artifacts must leave the live replay set"
        );
    }

    // A symlink under a durable data name is ignored by the walk, so nothing it
    // points at — inside or outside the managed tree — is read or mutated.
    {
        let temp = tempfile::tempdir().unwrap();
        let (spool, day) = isolated_replay_fixture(&temp);
        let outside = temp.path().join("outside-symlink-target");
        fs::write(&outside, br#"{"event_id":"symlink"}"#).unwrap();
        let linked_path = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FF7"));
        symlink(&outside, &linked_path).unwrap();

        replay_spool_once_for_tests(&spool, UNREACHABLE_INSERT_URL)
            .await
            .expect("symlink inventory entries must not abort the tick");

        assert_eq!(fs::read(&outside).unwrap(), br#"{"event_id":"symlink"}"#);
        assert!(
            linked_path
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink must be left exactly as planted"
        );
        assert!(
            !quarantine_sibling(&linked_path).exists(),
            "a symlink must never be quarantined"
        );
        assert!(
            spool
                .list_replayable_spool_files_for_tests()
                .unwrap()
                .is_empty(),
            "a symlink must never enter the replay worklist"
        );
    }

    // A same-UID mode-000 data file appears in inventory but fails the secure
    // open. That refusal carries no descriptor, so the candidate is left exactly
    // where it is, reported, and never delivered — and it is not a retry.
    // (The suite runs unprivileged; as root the open would succeed and this is
    // no longer the case under test.)
    {
        let temp = tempfile::tempdir().unwrap();
        let (spool, day) = isolated_replay_fixture(&temp);
        let denied = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFB"));
        fs::write(&denied, br#"{"event_id":"mode-denied"}"#).unwrap();
        let mut denied_perms = fs::metadata(&denied).unwrap().permissions();
        denied_perms.set_mode(0o000);
        fs::set_permissions(&denied, denied_perms).unwrap();

        replay_spool_once_for_tests(&spool, UNREACHABLE_INSERT_URL)
            .await
            .expect("permission-denied opens are unreadable, not retryable");

        assert!(
            denied.is_file(),
            "an unopenable candidate must be left inert under its own name"
        );
        assert!(
            !quarantine_sibling(&denied).exists(),
            "a refusal that opened no descriptor must not rename anything"
        );

        // Restore the mode so the fixture directory is removable.
        let mut restore = fs::metadata(&denied).unwrap().permissions();
        restore.set_mode(0o600);
        fs::set_permissions(&denied, restore).unwrap();
    }

    // A zstd frame declaring a content size past the artifact ceiling is refused
    // before any decode is attempted, and quarantined.
    {
        let temp = tempfile::tempdir().unwrap();
        let (spool, day) = isolated_replay_fixture(&temp);
        let declared = day.join(format!(
            "01ARZ3NDEKTSV4RRFFQ69G5FF8.{}.ndjson.zst",
            default_test_owner_tag()
        ));
        let frame =
            encode_zstd_declaring_content_size_for_tests(spool_artifact_byte_limit_for_tests() + 1);
        fs::write(&declared, frame).unwrap();

        replay_spool_once_for_tests(&spool, UNREACHABLE_INSERT_URL)
            .await
            .expect("an oversized declared zstd size is quarantined before decode");

        assert!(
            quarantine_sibling(&declared).is_file(),
            "declared-size overflow must quarantine the planted frame"
        );
        assert!(
            !declared.exists(),
            "the refused frame must not remain under a replayable name"
        );
        assert!(
            spool
                .list_replayable_spool_files_for_tests()
                .unwrap()
                .is_empty(),
            "the refused frame must leave the live replay set"
        );
    }
}

/// An unpinnable candidate whose quarantine name is already occupied must be
/// left exactly where it is rather than clobbering the existing evidence, and it
/// must still not abort replay of a healthy later record.
#[cfg(unix)]
#[tokio::test]
async fn hardlinked_candidate_never_clobbers_an_existing_quarantine_sibling() {
    use std::fs::hard_link;

    let server = MockServer::start().await;
    mount_status_sequence(&server, &[200]).await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let linked = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FC1"));
    fs::write(&linked, br#"{"event_id":"hardlink-occupied-quarantine"}"#).unwrap();
    let alias = temp.path().join("outside-alias.ndjson");
    hard_link(&linked, &alias).unwrap();
    let occupied = linked.with_file_name(format!(
        "{}.corrupt",
        linked.file_name().unwrap().to_string_lossy()
    ));
    let existing_evidence = b"prior-quarantined-evidence\n";
    fs::write(&occupied, existing_evidence).unwrap();

    // A healthy record must still be delivered and removed in the same tick.
    let healthy = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FC2"));
    fs::write(
        &healthy,
        br#"{"event_id":"healthy-after-hostile-hardlink"}"#,
    )
    .unwrap();

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("an unquarantinable hard link must not abort the tick");

    assert!(
        linked.is_file(),
        "the hostile hard link must be left inert under its own name"
    );
    assert_eq!(
        fs::read(&occupied).unwrap(),
        existing_evidence,
        "an existing quarantine sibling must never be clobbered"
    );
    assert_eq!(
        fs::read(&alias).unwrap(),
        br#"{"event_id":"hardlink-occupied-quarantine"}"#,
        "the out-of-namespace alias must not be touched"
    );
    assert!(
        !healthy.exists(),
        "an unrelated healthy record must still replay in the same tick"
    );
}

#[tokio::test]
async fn spool_replay_defers_when_ceiling_cannot_hold_stream_and_batch() {
    let temp = tempfile::tempdir().unwrap();
    // Between one small-file stream reservation (~row + 64 KiB reader) and the
    // full row+batch+index+worklist+dead-letter budget proven at open.
    let ceiling = leaked_chargeback_test_ceiling(100 * 1024);
    let spool = ceiling_spool(&temp, ceiling);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FF9"));
    fs::write(&source, br#"{"event_id":"ceiling-stream-batch"}"#).unwrap();

    let error = replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| panic!("a ceiling that cannot hold one row and batch must defer"));
    assert!(
        error.contains("ceiling") || error.contains("streaming"),
        "unexpected deferral diagnostic: {error}"
    );
    assert!(
        source.exists(),
        "ceiling deferral must leave the durable record claimable"
    );
    assert_eq!(ceiling.used(), 0);
}

#[tokio::test]
async fn spool_replay_defers_when_a_peer_reservation_starves_batch_admission() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let ceiling = leaked_chargeback_test_ceiling(2 * 1024 * 1024);
    let spool = ceiling_spool(&temp, ceiling);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFC"));
    fs::write(&source, br#"{"event_id":"peer-starved-batch"}"#).unwrap();

    // Leave enough headroom for the fixed stream reservation and dead-letter
    // tally, but not for the batch body the open path still sizes from max().
    let leave = 200 * 1024;
    let peer_hold = ceiling
        .try_acquire(ceiling.max().saturating_sub(leave))
        .expect("peer reservation must fit");

    let error = replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| panic!("a peer-saturated ceiling must defer before delivery"));
    assert!(
        error.contains("ceiling") || error.contains("deferred"),
        "unexpected peer-starvation diagnostic: {error}"
    );
    assert!(
        !error.to_ascii_lowercase().contains("peer-starved"),
        "deferral diagnostics must not echo charge-record fields: {error}"
    );
    assert!(source.exists(), "deferral must leave the claimable source");
    drop(peer_hold);
    assert_eq!(ceiling.used(), 0);

    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 4, ceiling)
        .await
        .expect("replay must recover after the peer reservation releases");
    assert!(!source.exists());
}

#[tokio::test]
async fn spool_replay_defers_when_a_peer_reservation_starves_dead_letter_tally() {
    let temp = tempfile::tempdir().unwrap();
    let ceiling = leaked_chargeback_test_ceiling(2 * 1024 * 1024);
    let spool = ceiling_spool(&temp, ceiling);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFD"));
    fs::write(&source, br#"{"event_id":"peer-starved-tally"}"#).unwrap();

    // Enough for the stream reservation alone after open, but not for the
    // fixed dead-letter tally that replay allocates before the first batch.
    let leave = 70 * 1024;
    let peer_hold = ceiling
        .try_acquire(ceiling.max().saturating_sub(leave))
        .expect("peer reservation must fit");

    let error = replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a peer-saturated ceiling must defer before isolation state exists")
        });
    assert!(
        error.contains("ceiling") || error.contains("deferred"),
        "unexpected tally-starvation diagnostic: {error}"
    );
    assert!(source.exists());
    drop(peer_hold);
    assert_eq!(ceiling.used(), 0);
}

#[tokio::test]
async fn dead_letter_publish_faults_restore_the_authoritative_source() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[400, 400, 400, 400, 400, 400, 400, 400]).await;

    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 1024 * 1024);
    let clean = SpoolManager::for_tests(settings.clone(), "node-a").unwrap();
    let generation = clean.generation_for_tests();
    let source = clean
        .write_events(&[sample_event("evt-dead-letter-fault")])
        .unwrap();
    drop(clean);

    // Block create_new on the dead-letter payload temp.
    let blocked = SpoolManager::for_tests_with_owner_and_faults(
        settings.clone(),
        &test_owner_spec("node-a"),
        generation,
        SpoolFsFault::None,
    )
    .unwrap();
    let payload_final = dead_letter_payload_path(&source);
    let payload_temp = blocked
        .write_temp_path_for_tests(&payload_final)
        .expect("dead-letter temp path must resolve");
    fs::write(&payload_temp, b"blocker").unwrap();
    let error = replay_spool_once_for_tests(&blocked, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| panic!("a blocked dead-letter temp must fail closed"));
    assert!(
        error.contains("failed to create dead-letter payload temp")
            || error.contains("dead-letter"),
        "unexpected create failure: {error}"
    );
    assert!(source.exists(), "source must remain authoritative");
    let _ = fs::remove_file(&payload_temp);
    drop(blocked);

    // Prior payload path occupied by a directory: replace/remove fails closed.
    let occupied = SpoolManager::for_tests_with_owner_and_faults(
        settings.clone(),
        &test_owner_spec("node-a"),
        generation,
        SpoolFsFault::None,
    )
    .unwrap();
    fs::create_dir(&payload_final).unwrap();
    let error = replay_spool_once_for_tests(&occupied, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a directory planted at the dead-letter payload path must fail closed")
        });
    assert!(
        error.contains("failed to replace prior dead-letter payload")
            || error.contains("dead-letter")
            || error.contains("Is a directory")
            || error.contains("directory"),
        "unexpected replace failure: {error}"
    );
    assert!(source.exists(), "source must remain authoritative");
    let _ = fs::remove_dir(&payload_final);
    drop(occupied);

    for fault in [
        SpoolFsFault::FileSync,
        #[cfg(unix)]
        SpoolFsFault::DirOpen,
        #[cfg(unix)]
        SpoolFsFault::DirSync,
    ] {
        let faulted = SpoolManager::for_tests_with_owner_and_faults(
            settings.clone(),
            &test_owner_spec("node-a"),
            generation,
            fault,
        )
        .unwrap();
        let error = match replay_spool_once_for_tests(&faulted, &server.uri()).await {
            Err(error) => error,
            Ok(()) => panic!("{fault:?} during dead-letter publish must fail the tick"),
        };
        assert!(
            error.contains("injected fault")
                || error.contains("dead-letter")
                || error.contains("fsync")
                || error.contains("directory"),
            "unexpected {fault:?} diagnostic: {error}"
        );
        assert!(
            source.exists(),
            "{fault:?} must restore the authoritative source claim"
        );
        drop(faulted);
    }

    let empty_probe = SpoolManager::for_tests_with_owner_and_faults(
        settings.clone(),
        &test_owner_spec("node-a"),
        generation,
        SpoolFsFault::None,
    )
    .unwrap();
    let empty_error = probe_empty_dead_letter_publish_for_tests(&empty_probe, &source)
        .err()
        .unwrap_or_else(|| panic!("empty dead-letter payloads must not publish"));
    assert!(
        empty_error.contains("refusing to publish an empty dead-letter payload"),
        "unexpected empty-publish diagnostic: {empty_error}"
    );
    assert!(source.exists());
    drop(empty_probe);

    // Recovery after the faulted attempts: a clean manager finishes the handoff.
    let recovered = SpoolManager::for_tests_with_owner_and_faults(
        settings,
        &test_owner_spec("node-a"),
        generation,
        SpoolFsFault::None,
    )
    .unwrap();
    replay_spool_once_for_tests(&recovered, &server.uri())
        .await
        .expect("dead-letter handoff must recover once the store is writable");
    assert_rejected_sidecar(&source, 400, "permanent_http");
}

#[tokio::test]
async fn spool_replay_continues_when_quarantine_rename_is_blocked() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();

    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFA"));
    fs::write(&source, b"{not-json}\n").unwrap();
    let quarantine = source.with_file_name(format!(
        "{}.corrupt",
        source.file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir(&quarantine).unwrap();
    fs::write(quarantine.join("blocker"), b"x").unwrap();

    let newer = spool
        .write_events(&[sample_event("evt-after-quarantine-block")])
        .unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("a blocked quarantine must not abort the tick after the unreadable artifact");
    assert!(
        !source.exists(),
        "the unreadable artifact remains under its in-flight claim until prepare recovers it"
    );
    let retained_claims: Vec<_> = spool
        .list_owned_spool_files_for_tests()
        .unwrap()
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".inflight"))
        })
        .collect();
    assert_eq!(retained_claims.len(), 1);
    assert_eq!(fs::read(&retained_claims[0]).unwrap(), b"{not-json}\n");
    assert!(
        !newer.exists(),
        "later valid artifacts must still replay after a quarantine failure"
    );
    spool
        .prepare_live_storage_for_tests()
        .expect("the next prepare reports the abandoned claim without restoring it");
    assert!(
        retained_claims[0].exists(),
        "the unquarantinable poison row must remain inert under its claim name"
    );
    assert!(!source.exists());
}

#[cfg(unix)]
#[test]
fn namespace_coordination_lock_rejects_nonempty_and_repairs_insecure_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let lock = spool.namespace_root_for_tests().join(".spool-quota.lock");

    fs::write(&lock, b"not-empty").unwrap();
    let error = spool
        .write_events(&[sample_event("nonempty-quota-lock")])
        .err()
        .unwrap_or_else(|| panic!("a non-empty coordination lock must fail closed"));
    assert!(
        error.contains("not empty") || error.contains("coordination"),
        "unexpected nonempty-lock diagnostic: {error}"
    );
    fs::write(&lock, b"").unwrap();

    let mut perms = fs::metadata(&lock).unwrap().permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&lock, perms).unwrap();
    let written = spool
        .write_events(&[sample_event("insecure-mode-repaired")])
        .expect("an insecure but empty coordination lock must be repaired and admitted");
    assert!(written.exists());
    let repaired = fs::metadata(&lock).unwrap().permissions().mode() & 0o777;
    assert_eq!(repaired, 0o600, "replay must restore private lock mode");
}

#[cfg(unix)]
#[test]
fn namespace_coordination_lock_open_refuses_a_directory_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 1024 * 1024), "node-a").unwrap();
    let lock = spool.namespace_root_for_tests().join(".spool-quota.lock");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();

    let error = spool
        .write_events(&[sample_event("directory-quota-lock")])
        .err()
        .unwrap_or_else(|| panic!("a directory planted as the coordination lock must fail closed"));
    assert!(
        error.contains("coordination")
            || error.contains("Is a directory")
            || error.contains("directory"),
        "unexpected directory-lock diagnostic: {error}"
    );
}

#[tokio::test]
async fn streaming_replay_quarantines_an_oversized_sparse_artifact_before_http() {
    let hard_limit = spool_artifact_byte_limit_for_tests();
    let temp = tempfile::tempdir().unwrap();
    let spool = SpoolManager::for_tests(
        spool_settings(temp.path(), hard_limit.saturating_mul(2)),
        "node-a",
    )
    .unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFE"));
    let file = fs::File::create(&source).unwrap();
    file.set_len(hard_limit.saturating_add(1)).unwrap();
    drop(file);

    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("an oversized sparse artifact is quarantined, not retried");
    assert!(!source.exists());
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists(),
        "streaming open must quarantine past the hard artifact bound"
    );
}

#[tokio::test]
async fn streaming_replay_quarantines_undecodable_zstd_frames_before_http() {
    let temp = tempfile::tempdir().unwrap();
    let spool =
        SpoolManager::for_tests(spool_settings(temp.path(), 8 * 1024 * 1024), "node-a").unwrap();
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(format!(
        "01ARZ3NDEKTSV4RRFFQ69G5FFF.{}.ndjson.zst",
        default_test_owner_tag()
    ));
    // Valid-looking magic/header prefix that still fails decoder construction.
    fs::write(&source, [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xff, 0xff, 0xff]).unwrap();

    replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .expect("an undecodable zstd frame is quarantined without HTTP delivery");
    assert!(
        source
            .with_file_name(format!(
                "{}.corrupt",
                source.file_name().unwrap().to_string_lossy()
            ))
            .exists(),
        "decoder open failure must quarantine the planted frame"
    );
}

#[test]
fn probe_helpers_fail_closed_on_ceiling_starvation_and_invalid_rows() {
    // Capacity guard reserves 8 bytes first; a one-byte ceiling refuses before
    // the undersized-reservation probe body runs.
    let exhausted = leaked_chargeback_test_ceiling(1);
    let capacity_error = probe_preallocated_payload_capacity_guard_for_tests(exhausted)
        .err()
        .unwrap_or_else(|| panic!("a one-byte ceiling must refuse the preallocated probe"));
    assert!(
        capacity_error.contains("ceiling") || capacity_error.contains("retained"),
        "unexpected capacity-guard diagnostic: {capacity_error}"
    );
    assert_eq!(exhausted.used(), 0);

    // Materialize the 64-byte probe body, then refuse the line-index reservation.
    let range_ceiling = leaked_chargeback_test_ceiling(64);
    let range_error = probe_streaming_replay_batch_range_errors_for_tests(range_ceiling)
        .err()
        .unwrap_or_else(|| panic!("a 64-byte ceiling must refuse the batch index reservation"));
    assert!(
        range_error.contains("ceiling") || range_error.contains("retained"),
        "unexpected range-probe diagnostic: {range_error}"
    );
    assert_eq!(range_ceiling.used(), 0);

    let temp = tempfile::tempdir().unwrap();
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let spool = ceiling_spool(&temp, ceiling);
    let source = spool
        .write_events(&[sample_event("evt-dead-letter-probe-bounds")])
        .unwrap();
    let empty_error = publish_dead_letter_payload_for_tests(&spool, &source, b"")
        .err()
        .unwrap_or_else(|| panic!("empty dead-letter probe rows must fail closed"));
    assert!(
        empty_error.contains("outside the hard row bound"),
        "unexpected empty-row diagnostic: {empty_error}"
    );
    let (row_limit, _, _, _) = spool_streaming_limits_for_tests();
    let oversized = vec![b'x'; row_limit + 1];
    let oversized_error = publish_dead_letter_payload_for_tests(&spool, &source, &oversized)
        .err()
        .unwrap_or_else(|| panic!("oversized dead-letter probe rows must fail closed"));
    assert!(
        oversized_error.contains("outside the hard row bound"),
        "unexpected oversized-row diagnostic: {oversized_error}"
    );

    let hold = ceiling
        .try_acquire(ceiling.max())
        .expect("spool ceiling must fill completely");
    let materialize_error = publish_dead_letter_payload_for_tests(&spool, &source, b"{\"a\":1}")
        .err()
        .unwrap_or_else(|| panic!("a saturated ceiling must refuse dead-letter materialization"));
    assert!(
        materialize_error.contains("ceiling")
            || materialize_error.contains("retained")
            || materialize_error.contains("materialize")
            || materialize_error.contains("reserve"),
        "unexpected materialize diagnostic: {materialize_error}"
    );
    drop(hold);

    let row = br#"{"a":1}"#;
    let leave = row.len();
    let hold = ceiling
        .try_acquire(ceiling.max().saturating_sub(leave))
        .expect("index-starvation hold must fit");
    let index_error = publish_dead_letter_payload_for_tests(&spool, &source, row)
        .err()
        .unwrap_or_else(|| {
            panic!("a ceiling that only fits the row must refuse the index reservation")
        });
    assert!(
        index_error.contains("reserve")
            || index_error.contains("ceiling")
            || index_error.contains("index"),
        "unexpected index-reservation diagnostic: {index_error}"
    );
    drop(hold);
    assert_eq!(ceiling.used(), 0);
}

#[test]
fn stale_dead_letter_claim_cannot_delete_completed_handoff() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-stale-dead-letter-claim")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let stale_claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-stale-dead-letter-claim"}"#;

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &stale_claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    fs::write(&meta_path, b"{}").expect("completed metadata should model a recovered peer handoff");
    fs::remove_file(&stale_claim_path).expect("completed handoff removes source claim");

    let error = publish_dead_letter_payload_for_tests(&spool, &stale_claim_path, row)
        .err()
        .unwrap_or_else(|| panic!("stale claim must not reopen dead-letter writer"));
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected stale-claim diagnostic: {error}"
    );
    assert!(
        payload_path.exists(),
        "stale peer must not delete completed rejected payload"
    );
    assert!(
        meta_path.exists(),
        "stale peer must not delete completed rejected metadata"
    );
}

#[test]
fn substituted_regular_file_at_claim_cannot_clear_completed_dead_letter_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-claim-identity-swap")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-claim-identity-swap"}"#;
    // Pinned exactly where replay pins it: while the claim path still names the
    // authoritative artifact the bounded preflight validated.
    let pinned = pin_dead_letter_claim_identity_for_tests(&claim_path);

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    let completed_payload = b"completed-rejected-payload\n";
    let completed_meta = b"{\"completed\":true}\n";
    fs::write(&payload_path, completed_payload).unwrap();
    fs::write(&meta_path, completed_meta).unwrap();

    // Same-UID substitution: a DIFFERENT regular file now occupies the claim
    // pathname. Shape alone (`metadata.is_file()`) would still read as
    // authoritative, so only exact identity can refuse this.
    fs::remove_file(&claim_path).unwrap();
    fs::write(&claim_path, b"planted-not-the-claimed-artifact\n").unwrap();
    assert!(
        claim_path.is_file(),
        "the substitute must be a regular file for this to be the identity case"
    );

    let error =
        probe_empty_dead_letter_publish_with_identity_for_tests(&spool, &claim_path, &pinned)
            .err()
            .unwrap_or_else(|| panic!("a substituted claim must be refused before publication"));
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected claim-authorization diagnostic: {error}"
    );
    assert_eq!(
        fs::read(&payload_path).unwrap(),
        completed_payload,
        "a substituted regular file must not delete the completed rejected payload"
    );
    assert_eq!(
        fs::read(&meta_path).unwrap(),
        completed_meta,
        "a substituted regular file must not delete the completed rejected metadata"
    );
}

#[test]
fn exact_live_claim_identity_still_clears_prior_dead_letter_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-claim-identity-exact")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-claim-identity-exact"}"#;
    let pinned = pin_dead_letter_claim_identity_for_tests(&claim_path);

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    fs::write(&meta_path, b"{\"prior\":true}\n").unwrap();

    // The claim is untouched, so the pinned identity still matches and the
    // intended partial-handoff replacement must go ahead.
    let error =
        probe_empty_dead_letter_publish_with_identity_for_tests(&spool, &claim_path, &pinned)
            .err()
            .unwrap_or_else(|| panic!("empty publish must still be refused"));
    assert!(
        error.contains("refusing to publish an empty"),
        "unexpected empty-publish diagnostic: {error}"
    );
    assert!(
        !payload_path.exists(),
        "the exact live claim must still authorize clearing a prior rejected payload"
    );
    assert!(
        !meta_path.exists(),
        "the exact live claim must still authorize clearing a prior rejected metadata sibling"
    );
    assert!(claim_path.is_file(), "the live claim itself stays intact");
}

#[test]
fn substituted_regular_file_at_claim_cannot_replace_dead_letter_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-claim-identity-accounting")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-claim-identity-accounting"}"#;
    let pinned = pin_dead_letter_claim_identity_for_tests(&claim_path);

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let meta_path = write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 1)
        .expect("initial dead-letter metadata should publish");

    // Same-UID substitution after a legitimate handoff established both siblings.
    fs::remove_file(&claim_path).unwrap();
    fs::write(&claim_path, b"planted-not-the-claimed-artifact\n").unwrap();

    let payload_before = fs::read(&payload_path).unwrap();
    let meta_before = fs::read(&meta_path).unwrap();
    let stats_before = spool.cached_stats_for_tests();
    let prior_payload = b"prior-rejected-payload-marker-bytes\n";
    let payload_error = publish_dead_letter_payload_with_identity_for_tests(
        &spool,
        &claim_path,
        &pinned,
        row,
        Some(prior_payload),
    )
    .err()
    .unwrap_or_else(|| panic!("a substituted claim must not authorize payload replacement"));
    assert!(
        payload_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected payload authorization diagnostic: {payload_error}"
    );
    assert_eq!(fs::read(&payload_path).unwrap(), payload_before);

    let meta_error = write_dead_letter_meta_with_identity_for_tests(
        &spool,
        &claim_path,
        &pinned,
        &payload_path,
        row,
        2,
    )
    .err()
    .unwrap_or_else(|| panic!("a substituted claim must not authorize metadata replacement"));
    assert!(
        meta_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected metadata authorization diagnostic: {meta_error}"
    );
    assert_eq!(fs::read(&meta_path).unwrap(), meta_before);
    assert_eq!(spool.cached_stats_for_tests(), stats_before);
    assert!(
        claim_path.is_file(),
        "refusing destructive cleanup must leave the planted claim file untouched"
    );
}

#[test]
fn directory_at_claim_cannot_publish_or_clear_dead_letter_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-dir-claim-siblings")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-dir-claim-siblings"}"#;

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    let prior_payload = b"prior-rejected-payload-marker\n";
    let prior_meta = b"{\"prior\":true}\n";
    fs::write(&payload_path, prior_payload).unwrap();
    fs::write(&meta_path, prior_meta).unwrap();

    // Hostile race: claim path becomes a directory (present, wrong type), not
    // a completed-handoff disappearance.
    fs::remove_file(&claim_path).unwrap();
    fs::create_dir(&claim_path).unwrap();

    // Opening must reject the entire publication transaction before any
    // destructive sibling cleanup.
    let empty_error = probe_empty_dead_letter_publish_for_tests(&spool, &claim_path)
        .err()
        .unwrap_or_else(|| panic!("a directory claim must be refused before publication"));
    assert!(
        empty_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected claim-authorization diagnostic: {empty_error}"
    );
    assert_eq!(
        fs::read(&payload_path).unwrap(),
        prior_payload,
        "directory at claim must not delete a prior rejected payload"
    );
    assert_eq!(
        fs::read(&meta_path).unwrap(),
        prior_meta,
        "directory at claim must not delete a prior rejected metadata sibling"
    );

    let payload_error = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .err()
        .unwrap_or_else(|| panic!("a directory claim must not authorize payload publication"));
    assert!(
        payload_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected payload authorization diagnostic: {payload_error}"
    );
    assert_eq!(fs::read(&payload_path).unwrap(), prior_payload);
    assert_eq!(
        fs::read(&meta_path).unwrap(),
        prior_meta,
        "refused payload publish must preserve the prior metadata sibling"
    );

    let meta_error = write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 1)
        .err()
        .unwrap_or_else(|| panic!("a directory claim must not authorize metadata publication"));
    assert!(
        meta_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected metadata authorization diagnostic: {meta_error}"
    );
    assert_eq!(fs::read(&meta_path).unwrap(), prior_meta);
    assert!(
        claim_path.is_dir(),
        "refused handoff must leave the planted directory claim untouched"
    );
}

#[test]
fn dead_letter_open_fails_closed_when_prior_rejected_payload_is_a_directory() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-prior-payload-dir")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-prior-payload-dir"}"#;

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    // Hostile race: prior final is a directory while the claim remains a
    // regular file, so authorized cleanup must fail closed on remove_file.
    fs::remove_file(&payload_path).unwrap();
    fs::create_dir(&payload_path).unwrap();

    let error = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .err()
        .unwrap_or_else(|| panic!("directory at prior rejected payload must fail open cleanup"));
    assert!(
        error.contains("failed to remove prior partial dead-letter payload"),
        "unexpected prior-payload cleanup diagnostic: {error}"
    );
    assert!(
        claim_path.is_file(),
        "failed open cleanup must leave the live claim untouched"
    );
    assert!(
        payload_path.is_dir(),
        "failed open cleanup must leave the planted prior payload directory"
    );
}

#[test]
fn dead_letter_open_fails_closed_when_prior_rejected_meta_is_a_directory() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-prior-meta-dir")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-prior-meta-dir"}"#;

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    fs::create_dir(&meta_path).unwrap();

    let error = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .err()
        .unwrap_or_else(|| panic!("directory at prior rejected meta must fail open cleanup"));
    assert!(
        error.contains("failed to remove prior partial dead-letter metadata"),
        "unexpected prior-meta cleanup diagnostic: {error}"
    );
    assert!(
        claim_path.is_file(),
        "failed open cleanup must leave the live claim untouched"
    );
    assert!(
        meta_path.is_dir(),
        "failed open cleanup must leave the planted prior meta directory"
    );
}

#[test]
fn dead_letter_replace_decrements_usage_for_prior_rejected_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-replace-usage")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-replace-usage"}"#;
    let prior_payload = b"prior-rejected-payload-marker-bytes\n";
    let prior_payload_len = prior_payload.len() as u64;
    let before_payload = spool.cached_stats_for_tests();

    // Claim stays a regular file so publish authorizes replace. Open clears any
    // prior sibling, so the helper plants an accounted final between append and
    // publish — the only way to exercise publish's successful account_sub.
    let (payload_path, after_prior_payload) =
        publish_dead_letter_payload_replacing_prior_for_tests(
            &spool,
            &claim_path,
            row,
            prior_payload,
        )
        .expect("live claim must replace an accounted prior payload");
    assert_eq!(fs::read(&payload_path).unwrap(), row);
    assert_eq!(
        after_prior_payload.files,
        before_payload.files.saturating_add(1),
        "planted prior must enter the maintained file gauge before publish"
    );
    assert_eq!(
        after_prior_payload.bytes,
        before_payload.bytes.saturating_add(prior_payload_len),
        "planted prior must enter the maintained byte gauge before publish"
    );
    let after_payload = spool.cached_stats_for_tests();
    assert_eq!(
        after_payload.files, after_prior_payload.files,
        "payload replace must account_sub the prior file rather than stacking"
    );
    assert_eq!(
        after_payload.bytes,
        after_prior_payload
            .bytes
            .saturating_sub(prior_payload_len)
            .saturating_add(row.len() as u64),
        "payload replace must decrement exactly the prior length before adding the new payload"
    );

    let meta_path = write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 1)
        .expect("initial dead-letter metadata should publish");
    let before_meta = spool.cached_stats_for_tests();
    let prior_meta_len = fs::metadata(&meta_path).unwrap().len();
    assert!(
        prior_meta_len > 0,
        "prior metadata must occupy accounted bytes"
    );

    write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 2)
        .expect("live claim must replace prior dead-letter metadata");
    let new_meta_len = fs::metadata(&meta_path).unwrap().len();
    let after_meta = spool.cached_stats_for_tests();
    let meta: Value = serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    assert_eq!(meta["rejected_rows"], 2);
    assert_eq!(
        after_meta.files, before_meta.files,
        "metadata replace must account_sub the prior file rather than stacking"
    );
    assert_eq!(
        after_meta.bytes,
        before_meta
            .bytes
            .saturating_sub(prior_meta_len)
            .saturating_add(new_meta_len),
        "metadata replace must decrement exactly the prior metadata length"
    );
    assert!(
        claim_path.is_file(),
        "replacement must leave the live claim untouched"
    );
}

#[test]
fn dead_letter_meta_publish_fails_closed_when_prior_meta_is_a_directory() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-meta-replace-dir")])
        .unwrap();
    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let row = br#"{"event_id":"evt-meta-replace-dir"}"#;

    let payload_path = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .expect("initial dead-letter payload should publish");
    let payload_name = payload_path.file_name().unwrap().to_string_lossy();
    let base = payload_name
        .strip_suffix(".rejected.ndjson")
        .expect("dead-letter payload suffix");
    let meta_path = payload_path.with_file_name(format!("{base}.rejected.meta"));
    // Claim remains a regular file so metadata publish authorizes prior-meta
    // replacement; a planted directory makes that remove_file fail closed.
    fs::create_dir(&meta_path).unwrap();

    let error = write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 1)
        .err()
        .unwrap_or_else(|| panic!("directory at prior meta must fail metadata replace"));
    assert!(
        error.contains("failed to replace dead-letter metadata"),
        "unexpected meta-replace diagnostic: {error}"
    );
    assert!(
        claim_path.is_file(),
        "failed meta replace must leave the live claim untouched"
    );
    assert!(
        meta_path.is_dir(),
        "failed meta replace must leave the planted prior meta directory"
    );
}

// ---------------------------------------------------------------------------
// Wrong-type substitution of the claim pathname at each dead-letter boundary.
//
// A directory is the cheapest hostile replacement a same-UID actor can make:
// present, wrong type, and never any honest writer's artifact. It is still not
// authority. The `.rejected.ndjson` / `.rejected.meta` names are *derived from
// the claim pathname*, so a handoff that can no longer prove it owns that
// pathname owns none of those names either — and every boundary re-proves the
// claim on its own rather than inheriting an earlier stage's proof.
// ---------------------------------------------------------------------------

/// Claim `source`, then replace the claim pathname with a directory.
///
/// The claim handle is dropped here on purpose — every probe below re-derives
/// the claim state from the pathname exactly as replay does.
fn claim_then_plant_directory(spool: &SpoolManager, source: &Path) -> std::path::PathBuf {
    let claim = spool
        .hold_replay_claim_for_tests(source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    fs::remove_file(&claim_path).unwrap();
    fs::create_dir(&claim_path).unwrap();
    claim_path
}

/// Replace the claim pathname with a directory from inside a probe's staged
/// interference window.
fn plant_directory_at_claim(claim: &Path) {
    fs::remove_file(claim).expect("the race removes the live claim");
    fs::create_dir(claim).expect("the race plants a directory at the claim pathname");
}

#[test]
fn directory_at_claim_publishes_no_dead_letter_evidence_at_all() {
    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-dir-claim-inert")])
        .unwrap();
    let payload_path = dead_letter_payload_path(&source);
    let payload_temp = spool
        .write_temp_path_for_tests(&payload_path)
        .expect("dead-letter payload temp path must resolve");
    let meta_path = dead_letter_meta_path(&source);
    let meta_temp = dead_letter_meta_temp_path(&source);
    let row = br#"{"event_id":"evt-dir-claim-inert"}"#;
    let claim_path = claim_then_plant_directory(&spool, &source);

    // No `.rejected.*` sibling exists at all here, so this is exactly the state
    // a "constructive evidence is harmless" exception would have admitted.
    let before = spool.cached_stats_for_tests();
    let payload_error = publish_dead_letter_payload_for_tests(&spool, &claim_path, row)
        .err()
        .unwrap_or_else(|| {
            panic!("a wrong-type claim pathname must authorize no payload publication")
        });
    assert!(
        payload_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected payload authorization diagnostic: {payload_error}"
    );
    assert!(
        !payload_path.exists(),
        "a refused handoff must publish no dead-letter payload"
    );
    assert!(
        !payload_temp.exists(),
        "a refused handoff must not even create its payload temp"
    );

    let meta_error = write_dead_letter_meta_for_tests(&spool, &claim_path, &payload_path, row, 1)
        .err()
        .unwrap_or_else(|| {
            panic!("a wrong-type claim pathname must authorize no metadata publication")
        });
    assert!(
        meta_error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected metadata authorization diagnostic: {meta_error}"
    );
    assert!(
        !meta_path.exists(),
        "a refused handoff must publish no dead-letter metadata record"
    );
    assert!(
        !meta_temp.exists(),
        "a refused handoff must not even create its metadata temp"
    );
    assert!(
        claim_path.is_dir(),
        "the planted claim must stay inert for operator reconciliation"
    );
    assert_eq!(
        spool.cached_stats_for_tests(),
        before,
        "a refused handoff must not change the maintained owned-file/byte accounting"
    );
}

#[test]
fn wrong_type_claim_between_open_and_append_admits_no_bytes_and_evicts_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("evt-dir-claim-append");
    let encoded = serialize_json_each_row(std::slice::from_ref(&event)).unwrap();
    let spare = sample_event("evt-unrelated-eviction-candidate");
    let spare_encoded = serialize_json_each_row(std::slice::from_ref(&spare)).unwrap();
    let row = br#"{"event_id":"evt-dir-claim-append"}"#;
    // The namespace holds exactly the claimed source plus one unrelated
    // replayable record, and that record is the only eviction candidate: the
    // claim is in-flight and the handoff temp is a live path. Admitting even
    // this one appended row would therefore have to evict it.
    assert!(
        spare_encoded.len() > row.len(),
        "the unrelated record must be large enough that evicting it would admit the append"
    );
    let max_bytes = (encoded.len() + spare_encoded.len()) as u64;
    let spool = SpoolManager::for_tests(spool_settings(temp.path(), max_bytes), "node-a").unwrap();
    let source = spool.write_events(&[event]).unwrap();
    let unrelated = spool.write_events(&[spare]).unwrap();
    let payload_path = dead_letter_payload_path(&source);
    let payload_temp = spool
        .write_temp_path_for_tests(&payload_path)
        .expect("dead-letter payload temp path must resolve");

    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let before = spool.cached_stats_for_tests();

    let error = probe_dead_letter_handoff_interference_for_tests(
        &spool,
        &claim_path,
        row,
        DeadLetterHandoffStageForTests::BeforeAppend,
        &plant_directory_at_claim,
    )
    .err()
    .unwrap_or_else(|| panic!("a claim replaced between open and append must admit no rows"));
    drop(claim);
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected append authorization diagnostic: {error}"
    );
    assert!(
        unrelated.exists(),
        "the append refusal must precede quota admission, so no unrelated record is evicted"
    );
    assert!(
        !payload_path.exists(),
        "a refused append must publish no dead-letter payload"
    );
    assert!(
        !payload_temp.exists(),
        "the refused handoff must drop its own payload temp"
    );
    assert!(
        claim_path.is_dir(),
        "the planted claim must stay inert for operator reconciliation"
    );
    assert_eq!(
        spool.cached_stats_for_tests(),
        before,
        "a refused append must not change the maintained owned-file/byte accounting"
    );
}

#[test]
fn wrong_type_claim_between_append_and_publish_never_clobbers_the_final_name() {
    const PEER_REJECTED_PAYLOAD: &[u8] = b"{\"peer_rejected_payload\":true}\n";

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let source = spool
        .write_events(&[sample_event("evt-dir-claim-publish")])
        .unwrap();
    let payload_path = dead_letter_payload_path(&source);
    let payload_temp = spool
        .write_temp_path_for_tests(&payload_path)
        .expect("dead-letter payload temp path must resolve");
    let meta_path = dead_letter_meta_path(&source);
    let row = br#"{"event_id":"evt-dir-claim-publish"}"#;

    let claim = spool
        .hold_replay_claim_for_tests(&source)
        .unwrap()
        .expect("claim should be acquired");
    let claim_path = claim.claim_path_for_tests().to_path_buf();
    let before = spool.cached_stats_for_tests();

    let error = probe_dead_letter_handoff_interference_for_tests(
        &spool,
        &claim_path,
        row,
        DeadLetterHandoffStageForTests::BeforePublish,
        &|path: &Path| {
            plant_directory_at_claim(path);
            // A peer publishes real evidence at the derived final name, in the
            // window this handoff's `open` had just cleared. A publication that
            // still believed it owned that name would replace it.
            fs::write(&payload_path, PEER_REJECTED_PAYLOAD)
                .expect("the peer publishes its own rejected payload");
        },
    )
    .err()
    .unwrap_or_else(|| panic!("a claim replaced between append and publish must publish nothing"));
    drop(claim);
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected publish authorization diagnostic: {error}"
    );
    assert_eq!(
        fs::read(&payload_path).unwrap(),
        PEER_REJECTED_PAYLOAD,
        "the peer's rejected payload must survive byte-for-byte"
    );
    assert!(
        !payload_temp.exists(),
        "the refused handoff must drop its own payload temp"
    );
    assert!(
        !meta_path.exists(),
        "a refused payload publication must not leave a metadata record"
    );
    assert!(
        claim_path.is_dir(),
        "the planted claim must stay inert for operator reconciliation"
    );
    assert_eq!(
        spool.cached_stats_for_tests(),
        before,
        "a refused publication must not change the maintained owned-file/byte accounting"
    );
}

#[test]
fn decode_spool_helper_and_path_swap_probe_fail_closed_on_missing_inputs() {
    let missing = std::env::temp_dir().join(format!(
        "ferrum-chargeback-missing-{}.ndjson",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing);
    let decode_error = decode_spool_file_for_tests(&missing)
        .err()
        .unwrap_or_else(|| panic!("a missing spool path must fail closed before allocation"));
    assert!(
        decode_error.contains("failed to open") || decode_error.contains("No such file"),
        "unexpected missing-decode diagnostic: {decode_error}"
    );

    #[cfg(unix)]
    {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.ndjson");
        let replacement = temp.path().join("missing-replacement.ndjson");
        fs::write(&source, b"{\"event_id\":\"validated-row\"}\n").unwrap();
        let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
        let error = probe_streaming_replay_path_swap_for_tests(&source, &replacement, ceiling)
            .err()
            .unwrap_or_else(|| {
                panic!("a missing replacement path must fail the identity probe setup")
            });
        assert!(
            error.contains("failed to replace preflight path"),
            "unexpected path-swap setup diagnostic: {error}"
        );
        assert_eq!(ceiling.used(), 0);
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn streaming_replay_refuses_a_post_preflight_path_swap_without_mutating_it() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFG"));
    fs::write(&source, br#"{"event_id":"validated-before-swap"}"#).unwrap();
    let authoritative_bytes = fs::read(&source).unwrap();
    let displaced = outside.path().join("displaced-after-preflight.ndjson");
    let newer = spool
        .write_events(&[sample_event("evt-after-post-preflight-swap")])
        .unwrap();

    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::AfterStreamingPreflight,
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let error = replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a post-preflight substitute must not be quarantined or delivered")
        });
    drop(clear);

    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected post-preflight substitution diagnostic: {error}"
    );
    assert!(fired.load(Ordering::SeqCst));
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(fs::read(&claim).unwrap(), PLANTED_CLAIM_SUBSTITUTE);
    assert!(!spool_day_has_quarantine(&day));
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);
    assert!(
        newer.exists(),
        "the failed tick must preserve later records for a future replay"
    );
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn streaming_replay_defers_when_ceiling_starves_between_preflight_and_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let spool = ceiling_spool(&temp, ceiling);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFH"));
    fs::write(&source, br#"{"event_id":"ceiling-between-passes"}"#).unwrap();

    let namespace_root = spool.namespace_root_for_tests().to_path_buf();
    type TestReservation = ferrum_edge::plugins::utils::byte_budget::ProcessByteReservation;
    let peer_hold: Arc<Mutex<Option<TestReservation>>> = Arc::new(Mutex::new(None));
    let peer_slot = Arc::clone(&peer_hold);
    set_spool_replay_hook_for_tests(Some(Arc::new(move |point, claimed| {
        if point != SpoolReplayHookPoint::AfterStreamingPreflight {
            return;
        }
        if !claimed.starts_with(&namespace_root) {
            return;
        }
        let reservation = ceiling
            .try_acquire(ceiling.max())
            .expect("post-preflight peer must be able to saturate the ceiling");
        *peer_slot.lock().expect("peer hold mutex") = Some(reservation);
    })));
    struct ClearReplayHook;
    impl Drop for ClearReplayHook {
        fn drop(&mut self) {
            set_spool_replay_hook_for_tests(None);
        }
    }
    let _clear = ClearReplayHook;

    let error = replay_spool_once_with_ceiling_for_tests(&spool, "http://127.0.0.1:1/", 4, ceiling)
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("ceiling starvation between passes must defer without quarantine")
        });
    assert!(
        error.contains("ceiling") || error.contains("deferred"),
        "unexpected between-pass deferral diagnostic: {error}"
    );
    assert!(
        source.exists(),
        "between-pass ceiling deferral must leave the durable record claimable"
    );
    drop(_clear);
    drop(peer_hold.lock().expect("peer hold mutex").take());
    assert_eq!(ceiling.used(), 0);

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 4, ceiling)
        .await
        .expect("replay must recover after the between-pass reservation releases");
    assert!(!source.exists());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn streaming_replay_never_uses_a_quarantine_target_for_a_substituted_claim() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let source = day.join(owned_data_name("01ARZ3NDEKTSV4RRFFQ69G5FFI"));
    fs::write(
        &source,
        br#"{"event_id":"validated-before-blocked-quarantine"}"#,
    )
    .unwrap();
    let authoritative_bytes = fs::read(&source).unwrap();
    // Plant a sentinel at the quarantine destination. A substituted claim is
    // unauthorized before destination handling, so this tree must stay intact.
    let quarantine = source.with_file_name(format!(
        "{}.corrupt",
        source.file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir(&quarantine).unwrap();
    fs::write(quarantine.join("blocker"), b"x").unwrap();
    let displaced = outside.path().join("displaced-blocked-quarantine.ndjson");
    let clear = ClearReplayHookOnDrop;
    let (fired, claim_slot) = install_claim_substitution_hook(
        spool.namespace_root_for_tests().to_path_buf(),
        displaced.clone(),
        SpoolReplayHookPoint::AfterStreamingPreflight,
    );

    let error = replay_spool_once_for_tests(&spool, "http://127.0.0.1:1/")
        .await
        .err()
        .unwrap_or_else(|| {
            panic!("a substituted artifact must fail before quarantine is authorized")
        });
    drop(clear);
    assert!(
        error.contains("no longer resolves to the authoritative claimed artifact"),
        "unexpected substituted-claim diagnostic: {error}"
    );
    assert!(fired.load(Ordering::SeqCst));
    let claim = claim_slot
        .lock()
        .expect("planted claim slot")
        .clone()
        .expect("the race plants exactly one claim pathname");
    assert_eq!(fs::read(&claim).unwrap(), PLANTED_CLAIM_SUBSTITUTE);
    assert_eq!(fs::read(&displaced).unwrap(), authoritative_bytes);
    assert!(
        quarantine.join("blocker").exists(),
        "the unauthorized path must not touch even an existing quarantine target"
    );
}

// ---------------------------------------------------------------------------
// ClickHouse endpoint credential handling — advisory GHSA-8594-2xhc-8g38
// ---------------------------------------------------------------------------

/// Sentinel planted in an `insert_query_params` value. Parameter *values* stay
/// arbitrary (ClickHouse settings are operator tuning), so the guarantee is
/// that the INSERT query string never reaches a diagnostic.
const CH_VALUE_SENTINEL: &str = "clickhouse-setting-value-canary";

#[test]
fn insert_query_params_reject_credential_bearing_names() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    for name in [
        "user",
        "password",
        "access_token",
        "session_id",
        "USER",
        "Password",
        "x_api_key",
        "myapikey",
        "vendor_secret",
        "svc_credential",
        "db_passwd",
        "refresh_token",
    ] {
        let mut config = valid_config(temp.path());
        config["clickhouse"]["insert_query_params"] = json!({ name: CH_VALUE_SENTINEL });
        let err = validate_plugin_config("api_chargeback_sink", &config)
            .err()
            .unwrap_or_else(|| panic!("credential-bearing parameter names must be rejected"));
        assert!(
            err.contains("names a credential"),
            "rejection must explain the contract for {name}: {err}"
        );
        assert!(
            err.contains("password_ref"),
            "rejection must point at the supported channel for {name}: {err}"
        );
        assert!(
            !err.contains(CH_VALUE_SENTINEL),
            "rejection must not echo the value for {name}: {err}"
        );
    }
}

#[test]
fn insert_query_params_still_accept_ordinary_clickhouse_settings() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["insert_query_params"] = json!({
        "async_insert": "1",
        "wait_for_async_insert": "1",
        "max_insert_threads": "4",
        "date_time_input_format": "best_effort",
    });
    validate_plugin_config("api_chargeback_sink", &config)
        .expect("ordinary ClickHouse settings must remain admitted");
}

/// The INSERT URL carries every configured parameter (so the export works),
/// while the diagnostic rendering keeps only scheme/host/port.
#[test]
fn insert_url_carries_params_but_redacted_form_does_not() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://clickhouse.example.com:8443/base-path");
    config["clickhouse"]["insert_query_params"] = json!({ "async_insert": CH_VALUE_SENTINEL });
    let parsed: ApiChargebackSinkConfig = serde_json::from_value(config).unwrap();

    let insert_url = clickhouse_insert_url_for_tests(&parsed).unwrap();
    assert!(
        insert_url.contains(CH_VALUE_SENTINEL),
        "the real request must still carry the configured parameter: {insert_url}"
    );

    let redacted = ferrum_edge::plugins::utils::redacted_endpoint_url_str(&insert_url);
    assert_eq!(redacted, "https://clickhouse.example.com:8443/redacted");
    assert!(!redacted.contains(CH_VALUE_SENTINEL));
    assert!(
        !redacted.contains("base-path"),
        "redaction is structural: the path is dropped, not substring-replaced"
    );
    assert!(!redacted.contains("INSERT"));
}

/// Issue #7112: spool replay reuses the live delivery client, so activating a
/// custom-TLS sink builds one dedicated ClickHouse client — its TLS files are
/// read and its insecure-TLS warning is logged once, not once per pool.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn custom_tls_sink_builds_one_clickhouse_client_for_delivery_and_replay() {
    const WARNING: &str = "ClickHouse TLS hostname verification is disabled";
    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://clickhouse.example:8443");
    // reqwest's rustls backend only disables hostname verification together
    // with a pinned CA or with certificate verification off; this test needs
    // no CA file, so it turns both off.
    config["clickhouse"]["tls"] = json!({ "verify_hostname": false, "insecure_skip_verify": true });
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("custom-TLS sink with spool");

    let (logs, guard) = super::plugin_utils::capture_logs();
    plugin
        .start_background_tasks()
        .expect("activate custom-TLS sink");
    drop(guard);

    assert_eq!(
        logs.contents().matches(WARNING).count(),
        1,
        "one dedicated client serves live delivery and spool replay"
    );
    drop(plugin);
}

/// The custom-TLS (`Dedicated`) client path classifies its transport failure
/// rather than rendering the `reqwest::Error`, so the INSERT URL cannot reach a
/// log line or the returned replay error.
#[tokio::test(flavor = "current_thread")]
async fn spool_replay_failure_does_not_leak_insert_url() {
    let (logs, guard) = super::plugin_utils::capture_logs();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let insert_url =
        format!("http://{addr}/?database=ferrum&query=INSERT&password={CH_VALUE_SENTINEL}");

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    spool
        .write_events(&[sample_event("evt-redaction")])
        .unwrap();

    let outcome = replay_spool_once_for_tests(&spool, &insert_url).await;
    drop(guard);

    if let Err(error) = &outcome {
        assert!(
            !error.contains(CH_VALUE_SENTINEL),
            "replay error leaked the INSERT credential: {error}"
        );
    }
    let captured = logs.contents();
    super::plugin_utils::assert_no_secrets(
        &captured,
        "chargeback spool replay",
        &[CH_VALUE_SENTINEL],
    );
}

// ---------------------------------------------------------------------------
// Spool-write, snapshot, and dead-letter retained-byte ownership —
// GHSA-83h5-52mw-f33p residuals.
//
// The advertised process ceiling only holds if *every* attacker-shaped
// representation is reserved before it exists: the durable spool artifact's
// JSON and compressed forms, the snapshot accumulator's identities and staged
// overflow, the Full -> Compact recovery payload, the replay worklist, and the
// dead-letter accumulation. These tests assert exact reservation and release on
// success, refusal, retry, transfer, and drop.
// ---------------------------------------------------------------------------

fn ceiling_spool(temp: &tempfile::TempDir, ceiling: &'static RetainedByteCeiling) -> SpoolManager {
    let settings = spool_settings(temp.path(), 1024 * 1024);
    SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap()
}

fn compressing_ceiling_spool(
    temp: &tempfile::TempDir,
    ceiling: &'static RetainedByteCeiling,
) -> SpoolManager {
    let mut settings = spool_settings(temp.path(), 1024 * 1024);
    settings.compression = SpoolCompression::Zstd;
    SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap()
}

#[test]
fn spool_write_charges_its_json_and_compressed_representations_and_releases_them() {
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = compressing_ceiling_spool(&temp, ceiling);
    let events = spool_replay_events(16);
    let json_len = serialize_json_each_row(&events).unwrap().len();

    let (encoded_len, held, after) = spool
        .probe_spool_artifact_materialization_for_tests(&events)
        .expect("artifact materializes");

    assert!(encoded_len > 0);
    assert!(
        held >= encoded_len,
        "the encoded artifact stays charged for its whole life: held={held} encoded={encoded_len}"
    );
    assert!(
        ceiling.high_water() >= json_len + encoded_len,
        "the JSON and compressed representations coexist and must both be charged: \
         high_water={} json={json_len} encoded={encoded_len}",
        ceiling.high_water()
    );
    assert_eq!(
        after, 0,
        "every spool-write reservation releases exactly once, with no underflow"
    );
    assert_eq!(ceiling.rejections(), 0);
}

#[test]
fn spool_write_is_refused_rather_than_materialized_under_a_saturated_ceiling() {
    // Far below one serialized row: the JSON reservation must be refused before
    // a single byte is serialized.
    let ceiling = leaked_chargeback_test_ceiling(512);
    let temp = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, ceiling);

    let error = spool
        .write_events(&spool_replay_events(8))
        .err()
        .unwrap_or_else(|| panic!("a saturated ceiling must refuse the spool artifact"));

    assert!(
        error.contains("ceiling"),
        "the refusal must name the ceiling: {error}"
    );
    assert!(
        !error.contains("evt-ceiling-"),
        "refusal diagnostics must not carry charge-record fields: {error}"
    );
    assert_eq!(ceiling.used(), 0, "a refused write leaks no reservation");
    assert!(ceiling.rejections() > 0);
    assert_eq!(
        spool.list_owned_spool_files_for_tests().unwrap().len(),
        0,
        "a refused write must not publish a partial artifact"
    );
}

#[tokio::test]
async fn spool_replay_of_a_written_artifact_fits_under_the_proven_liveness_bound() {
    let server = MockServer::start().await;
    mount_status_sequence(&server, &[200]).await;

    let events = spool_replay_events(256);
    let write_ceiling = leaked_chargeback_test_ceiling(64 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, write_ceiling);
    let path = spool.write_events(&events).expect("artifact is admitted");

    // Replay against fixed streaming headroom rather than an artifact-sized
    // decoded-buffer formula.
    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 128, ceiling)
        .await
        .expect("a written artifact must be replayable under the same ceiling");

    assert!(!path.exists(), "a delivered artifact is removed");
    assert_eq!(ceiling.used(), 0, "replay releases every reservation");
    assert_eq!(
        ceiling.rejections(),
        0,
        "the proven bound must leave no room for a structural refusal"
    );
    assert!(ceiling.high_water() <= 6 * 1024 * 1024);
}

#[tokio::test]
async fn spool_replay_dead_letter_accounting_is_aggregated_not_per_row() {
    let server = MockServer::start().await;
    // Every node in the 64-row isolation tree rejects permanently: one
    // aggregate outcome is retained after 127 bounded attempts, not one
    // metadata allocation per row.
    let statuses = vec![400; 127];
    mount_status_sequence(&server, &statuses).await;

    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, ceiling);
    let events = spool_replay_events(64);
    let path = spool.write_events(&events).unwrap();

    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 128, ceiling)
        .await
        .expect("a permanent rejection is not a replay error");

    let meta_path = dead_letter_meta_path(&path);
    let meta: Value = serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    assert_eq!(
        meta["rejected_rows"].as_u64().unwrap(),
        64,
        "every rejected row must still be counted"
    );
    let outcomes = meta["outcomes"].as_array().unwrap();
    assert_eq!(
        outcomes.len(),
        1,
        "64 rejected rows must aggregate into one outcome: {outcomes:?}"
    );
    assert_eq!(outcomes[0]["http_status"], 400);
    assert_eq!(outcomes[0]["reason"], "permanent_http");
    assert_eq!(outcomes[0]["row_count"].as_u64().unwrap(), 64);
    assert_eq!(ceiling.used(), 0);
}

#[tokio::test]
async fn spool_replay_dead_letter_tally_preserves_distinct_statuses() {
    let server = MockServer::start().await;
    // 403 is retryable here, so distinct *permanent* statuses come from 400/404:
    // (0,4) 413 -> (0,1) 413 (single-row dead letter), (1,4) 413 -> (1,2) 400,
    // (2,4) 413 -> (2,3) 404, (3,4) 200.
    mount_status_sequence(&server, &[413, 413, 413, 400, 413, 404, 200]).await;

    let ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, ceiling);
    let path = spool.write_events(&spool_replay_events(4)).unwrap();

    replay_spool_once_with_ceiling_for_tests(&spool, &server.uri(), 1, ceiling)
        .await
        .expect("permanent rejections are not replay errors");

    let meta_path = dead_letter_meta_path(&path);
    let meta: Value = serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    let outcomes = meta["outcomes"].as_array().unwrap();
    let statuses: Vec<u64> = outcomes
        .iter()
        .filter_map(|outcome| outcome["http_status"].as_u64())
        .collect();
    assert!(
        statuses.contains(&400) && statuses.contains(&404),
        "distinct permanent statuses must survive aggregation: {outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|outcome| {
            outcome["reason"] == "payload_too_large" && outcome["http_status"] == 413
        }),
        "a single-row 413 must still be recorded as its own reason: {outcomes:?}"
    );
    let total: u64 = outcomes
        .iter()
        .map(|outcome| outcome["row_count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, meta["rejected_rows"].as_u64().unwrap());
    assert_eq!(ceiling.used(), 0);
}

#[test]
fn snapshot_accumulators_share_one_process_ceiling_across_instances() {
    // Below the sum of the two per-instance budgets, so the shared ceiling —
    // not the private one — is what stops the second instance.
    let ceiling = leaked_chargeback_test_ceiling(48 * 1024);
    let charge = unit_call_charge(0.01);

    let first = SnapshotAccumulator::with_limits_shards_and_ceiling(4_096, 32 * 1024, 8, ceiling);
    let second = SnapshotAccumulator::with_limits_shards_and_ceiling(4_096, 32 * 1024, 8, ceiling);

    let mut first_accumulated = 0usize;
    for index in 0..4_096 {
        if !first.record_accumulated_for_test(
            "ns",
            &format!("first-{index}"),
            "proxy",
            "proxy-name",
            200,
            "http",
            charge,
        ) {
            break;
        }
        first_accumulated += 1;
    }
    assert!(first_accumulated > 0, "the first instance must admit work");
    assert_eq!(
        first.process_retained_bytes_for_tests(),
        first.retained_bytes_for_tests(),
        "the process charge must track the per-instance counter exactly"
    );

    let mut second_accumulated = 0usize;
    for index in 0..4_096 {
        if !second.record_accumulated_for_test(
            "ns",
            &format!("second-{index}"),
            "proxy",
            "proxy-name",
            200,
            "http",
            charge,
        ) {
            break;
        }
        second_accumulated += 1;
    }

    assert!(
        ceiling.used() <= ceiling.max(),
        "N instances must not multiply past the shared ceiling: used={} max={}",
        ceiling.used(),
        ceiling.max()
    );
    assert!(
        second_accumulated < first_accumulated,
        "the second instance must be squeezed by the shared ceiling, not get its own \
         private budget: first={first_accumulated} second={second_accumulated}"
    );
    assert!(
        ceiling.rejections() > 0,
        "shared-ceiling refusals must be counted"
    );

    // Clear and drop both release exactly what they took, with no underflow.
    first.clear_for_compaction_for_tests();
    assert_eq!(first.process_retained_bytes_for_tests(), 0);
    let after_first = ceiling.used();
    assert_eq!(after_first, second.process_retained_bytes_for_tests());
    drop(second);
    assert_eq!(ceiling.used(), 0, "drop releases the remaining charge");
    drop(first);
    assert_eq!(
        ceiling.used(),
        0,
        "a cleared accumulator cannot double-release"
    );
}

#[test]
fn snapshot_accumulator_releases_its_process_charge_when_overflow_is_drained() {
    let ceiling = leaked_chargeback_test_ceiling(1024 * 1024);
    let accumulator =
        SnapshotAccumulator::with_limits_shards_and_ceiling(4, 512 * 1024, 4, ceiling);

    for index in 0..8 {
        assert!(
            accumulator.stage_overflow_event_for_tests(sample_event(&format!("overflow-{index}"))),
            "staging must be admitted below the ceiling"
        );
    }
    let staged = accumulator.process_retained_bytes_for_tests();
    assert!(
        staged > 0,
        "staged overflow must charge the process ceiling"
    );
    assert_eq!(staged, ceiling.used());

    accumulator.clear_for_compaction_for_tests();
    assert_eq!(
        ceiling.used(),
        0,
        "draining staged overflow releases exactly the staged bytes"
    );
    assert_eq!(accumulator.retained_bytes_for_tests(), 0);
}

#[test]
fn borrowed_snapshot_overflow_keeps_its_process_reservation_until_commit() {
    let ceiling = leaked_chargeback_test_ceiling(1024 * 1024);
    let accumulator =
        SnapshotAccumulator::with_limits_shards_and_ceiling(4, 512 * 1024, 4, ceiling);

    assert!(
        accumulator.stage_overflow_event_for_tests(sample_event("borrowed-overflow")),
        "staging must be admitted below the ceiling"
    );
    let staged_bytes = accumulator.process_retained_bytes_for_tests();
    assert!(staged_bytes > 0);
    ceiling.set_max_unclamped_for_test(staged_bytes);

    let (
        taken_events,
        taken_bytes,
        held_while_taken,
        competing_byte_admitted,
        pending_after_restore,
        held_after_restore,
    ) = accumulator.probe_taken_overflow_ownership_for_tests(ceiling);

    assert_eq!(taken_events, 1);
    assert_eq!(taken_bytes, staged_bytes);
    assert_eq!(
        held_while_taken, staged_bytes,
        "borrowing staged billing deltas must not release their shared charge"
    );
    assert!(
        !competing_byte_admitted,
        "another sink must not consume capacity owned by borrowed billing deltas"
    );
    assert_eq!(
        pending_after_restore, 1,
        "failed handoff restoration must preserve the exact billing event"
    );
    assert_eq!(
        held_after_restore, staged_bytes,
        "restoration must reuse the continuous reservation without a second admission"
    );

    accumulator.clear_for_compaction_for_tests();
    assert_eq!(
        ceiling.used(),
        0,
        "the restored charge releases exactly once"
    );
}

#[test]
fn compact_snapshot_recovery_owns_its_reservation_and_restores_deltas_on_a_failed_retry() {
    let ceiling = leaked_chargeback_test_ceiling(1024 * 1024);
    let events: Vec<ChargeEvent> = (0..12)
        .map(|index| sample_event(&format!("compact-{index}")))
        .collect();

    let (reserved, held_after_retry, pending, after_drop) =
        probe_compact_recovery_retry_for_tests(ceiling, events)
            .expect("the probe must observe a failed handoff");

    assert!(reserved > 0);
    assert_eq!(
        held_after_retry, reserved,
        "a failed retry must neither release the reservation nor take a second one \
         for a clone of the pending set"
    );
    assert_eq!(
        pending, 12,
        "a failed handoff must restore every pending billing delta"
    );
    assert_eq!(
        after_drop, 0,
        "dropping the recovery releases its reservation exactly once"
    );
}

/// Shared-owner `SpoolJob::Events` recovery (#3029): when the delivery worker
/// cannot take unique ownership of the failed-batch Arc, it must reserve the
/// duplicate ChargeEvent payload against the process ceiling before cloning,
/// hold that reservation through the blocking write, and release it afterward.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn shared_spool_batch_clone_reserves_duplicate_bytes_until_write_completes() {
    let spool_ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let clone_ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = Arc::new(ceiling_spool(&temp, spool_ceiling));
    let events = vec![sample_event("shared-clone-admit")];

    let probe =
        probe_shared_spool_batch_clone_for_tests(Arc::clone(&spool), events, clone_ceiling).await;

    assert!(probe.clone_bytes > 0);
    let held = probe
        .ceiling_used_while_clone_held
        .expect("BeforeWrite must observe the clone reservation");
    assert!(
        held >= probe
            .ceiling_used_baseline
            .saturating_add(probe.clone_bytes),
        "clone reservation must charge the injected ceiling before the duplicate \
         payload is written; baseline={} held={} clone_bytes={}",
        probe.ceiling_used_baseline,
        held,
        probe.clone_bytes
    );
    assert_eq!(
        probe.ceiling_used_after, probe.ceiling_used_baseline,
        "clone reservation must release exactly once after the blocking write"
    );
    assert_eq!(
        probe.jobs_written, 1,
        "admitted shared clone must write once"
    );
    assert_eq!(
        probe.jobs_lost, 0,
        "admitted shared clone must not count as loss"
    );
    assert_eq!(
        probe.durable_owned_files, 1,
        "admitted shared clone must leave one durable spool artifact"
    );
    assert_eq!(
        spool_ceiling.used(),
        0,
        "spool artifact reservations release after the write completes"
    );
    assert_eq!(
        clone_ceiling.used(),
        0,
        "the isolated clone ceiling must return to zero"
    );
}

/// Shared-owner recovery must fail closed when its clone ceiling cannot admit
/// the duplicate payload: no durable write, one spool-job loss, no lasting charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn shared_spool_batch_clone_refuses_with_an_isolated_saturated_ceiling() {
    let spool_ceiling = leaked_chargeback_test_ceiling(8 * 1024 * 1024);
    let clone_ceiling = leaked_chargeback_test_ceiling(1);
    let temp = tempfile::tempdir().unwrap();
    let spool = Arc::new(ceiling_spool(&temp, spool_ceiling));
    let events = vec![sample_event("shared-clone-refuse")];

    let probe =
        probe_shared_spool_batch_clone_for_tests(Arc::clone(&spool), events, clone_ceiling).await;

    assert!(probe.clone_bytes > 0);
    assert!(
        probe.ceiling_used_while_clone_held.is_none(),
        "refused clone must never reach the spool write hook"
    );
    assert_eq!(
        probe.jobs_written, 0,
        "ceiling refusal must not produce a durable write"
    );
    assert_eq!(
        probe.jobs_lost, 1,
        "ceiling refusal must record exactly one spool job loss"
    );
    assert_eq!(
        probe.durable_owned_files, 0,
        "ceiling refusal must leave no owned spool artifacts"
    );
    assert_eq!(
        probe.ceiling_used_after, probe.ceiling_used_baseline,
        "a refused clone must not leave a lasting injected-ceiling charge"
    );
    assert_eq!(clone_ceiling.used(), 0);
    assert_eq!(spool_ceiling.used(), 0);
}

#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn compact_snapshot_recovery_serializes_take_write_restore_attempts() {
    let ceiling = leaked_chargeback_test_ceiling(1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let spool = ceiling_spool(&temp, ceiling);
    let events: Vec<ChargeEvent> = (0..12)
        .map(|index| sample_event(&format!("compact-concurrent-{index}")))
        .collect();
    let recovery = Arc::new(
        compact_recovery_probe_for_tests(ceiling, events, spool)
            .expect("compact recovery must fit below the test ceiling"),
    );

    let gate = SpoolBeforeWriteGate::new();
    let _clear_hook = ClearSpoolWriteHookOnDrop {
        gate: Arc::clone(&gate),
    };
    let hook_gate = Arc::clone(&gate);
    let hook_spool_dir = temp.path().to_path_buf();
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        // The hook slot is process-global: only gate this test's own spool.
        if !namespace_root.starts_with(&hook_spool_dir) {
            return;
        }
        match point {
            SpoolWriteHookPoint::BeforeWrite => hook_gate.on_before_write(),
            SpoolWriteHookPoint::AfterWrite => hook_gate.on_after_write(),
            SpoolWriteHookPoint::BeforeNamespaceLock
            | SpoolWriteHookPoint::QuotaAdmissionReady
            | SpoolWriteHookPoint::QuotaInventoryTaken => {}
        }
    })));

    let first_recovery = Arc::clone(&recovery);
    let first = thread::spawn(move || first_recovery.try_spool_for_tests());
    gate.wait_until_parked(1, Duration::from_secs(5))
        .expect("first retry must park after taking the pending set");

    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let second_recovery = Arc::clone(&recovery);
    let second = thread::spawn(move || {
        started_tx.send(()).expect("publish second retry start");
        let durable = second_recovery.try_spool_for_tests();
        done_tx.send(durable).expect("publish second retry outcome");
    });
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second retry must start");
    assert!(
        matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "a concurrent retry must wait rather than treating the borrowed empty set as success"
    );

    gate.release_all();
    assert!(
        first.join().expect("first retry thread must not panic"),
        "the first retry must durably spool the pending set"
    );
    assert!(
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second retry must finish after the first"),
        "the serialized second retry must observe durable completion"
    );
    second.join().expect("second retry thread must not panic");
    assert_eq!(recovery.pending_len_for_tests(), 0);
    drop(recovery);
    assert_eq!(
        ceiling.used(),
        0,
        "dropping the drained recovery releases its reservation"
    );
}

#[test]
fn compact_snapshot_recovery_is_refused_rather_than_built_under_a_saturated_ceiling() {
    let ceiling = leaked_chargeback_test_ceiling(256);
    let events: Vec<ChargeEvent> = (0..12)
        .map(|index| sample_event(&format!("compact-refused-{index}")))
        .collect();

    let error = probe_compact_recovery_retry_for_tests(ceiling, events)
        .err()
        .unwrap_or_else(|| panic!("a saturated ceiling must refuse the recovery payload"));
    assert!(error.contains("ceiling"), "{error}");
    assert_eq!(ceiling.used(), 0);
    assert!(ceiling.rejections() > 0);
}

#[test]
fn a_zstd_artifact_without_a_frame_content_size_still_decodes_via_the_ratio_clamp() {
    // Legacy and foreign archives carry no decompressed size in the frame
    // header. Replay must fall back to the ratio clamp rather than refusing
    // them, and the clamp must still fail closed on a high-ratio bomb.
    let temp = tempfile::tempdir().unwrap();

    let (plain, rows) = compressible_json_rows(512 * 1024);
    let legacy = zstd_frame_within_ratio_window(&plain, false);
    let legacy_path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FC1.ndjson.zst");
    fs::write(&legacy_path, &legacy).unwrap();
    let decoded = decode_spool_file_for_tests(&legacy_path)
        .expect("a frame without a content size must still decode");
    assert_eq!(decoded, rows);

    let bomb_plain = vec![b'\n'; 2 * 1024 * 1024];
    let bomb = zstd_frame_within_ratio_window(&bomb_plain, false);
    let bomb_path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FC2.ndjson.zst");
    fs::write(&bomb_path, &bomb).unwrap();
    let err = decode_spool_file_for_tests(&bomb_path)
        .err()
        .unwrap_or_else(|| {
            panic!("the ratio clamp must still bound a header-less high-ratio archive")
        });
    assert!(
        err.contains("decoded-byte bound"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_zstd_artifact_this_build_writes_declares_its_decompressed_size() {
    // Ordinary one-shot artifacts carry a declared size, but replay still
    // applies the ratio limit because the frame header is unauthenticated.
    let plain = vec![b'\n'; 512 * 1024];
    let one_shot = encode_spool_bytes_for_tests(&plain, SpoolCompression::Zstd).unwrap();
    let streamed =
        encode_spool_bytes_without_content_size_for_tests(&plain, SpoolCompression::Zstd).unwrap();
    assert_ne!(
        one_shot, streamed,
        "the production encoder must record the decompressed size the streaming one omits"
    );
    let ratio_bound = spool_decompression_limit_for_tests(one_shot.len() as u64);
    assert!(
        ratio_bound > plain.len() as u64,
        "the heuristic must really over-reserve for this fixture: ratio={ratio_bound} \
         actual={}",
        plain.len()
    );
}

#[test]
fn a_declared_zstd_size_cannot_bypass_the_decompression_ratio_limit() {
    // Frame content sizes are unauthenticated. Even a truthful declaration
    // must not let a planted high-ratio archive bypass the ratio limit.
    let temp = tempfile::tempdir().unwrap();
    let plain = vec![b'\n'; 2 * 1024 * 1024];
    let encoded = zstd_frame_within_ratio_window(&plain, true);
    let ratio_bound = spool_decompression_limit_for_tests(encoded.len() as u64);
    assert!(
        ratio_bound < plain.len() as u64,
        "fixture must exceed the fallback ratio bound: ratio={ratio_bound} actual={}",
        plain.len()
    );

    let path = temp.path().join("01ARZ3NDEKTSV4RRFFQ69G5FC3.ndjson.zst");
    fs::write(&path, encoded).unwrap();
    let err = decode_spool_file_for_tests(&path)
        .err()
        .unwrap_or_else(|| panic!("a declared size must not bypass the decompression-ratio limit"));
    assert!(
        err.contains("decoded-byte bound"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_legitimate_high_ratio_batch_is_padded_and_remains_replayable() {
    let ceiling = leaked_chargeback_test_ceiling(16 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let mut settings = spool_settings(temp.path(), 4 * 1024 * 1024);
    settings.compression = SpoolCompression::Zstd;
    let spool = SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap();
    let mut event = sample_event("evt-high-ratio");
    event.request_id = Some("\0".repeat(100 * 1024));
    let decoded_len = serialize_json_each_row(std::slice::from_ref(&event))
        .unwrap()
        .len() as u64;

    let path = spool
        .write_events(&[event])
        .expect("a legitimate high-ratio batch must remain durable");
    assert!(
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".ndjson.zst")),
        "a high-ratio batch must remain a zstd artifact: {}",
        path.display()
    );
    let encoded_len = fs::metadata(&path).unwrap().len();
    assert!(
        spool_decompression_limit_for_tests(encoded_len) >= decoded_len,
        "writer padding must make its own artifact satisfy the replay ratio"
    );
    let decoded = decode_spool_file_for_tests(&path).expect("the padded artifact must replay");
    assert!(
        decoded.contains("evt-high-ratio"),
        "the padded artifact must preserve the billing event"
    );
}

// ---------------------------------------------------------------------------
// Charge-event schema projection (issue #3313)
// ---------------------------------------------------------------------------

fn sink_config_with(extra: Value) -> Value {
    // Spool disabled so admission does not depend on creating the default
    // on-disk spool directory in the unit-test environment.
    let mut config = json!({
        "mode": "per_event",
        "clickhouse": { "url": "https://clickhouse.example:8443" },
        "spool": { "enabled": false },
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.01 }],
        "pricing_version": "test-v1",
        "currency": "USD"
    });
    if let Some(object) = extra.as_object() {
        for (key, value) in object {
            config[key.as_str()] = value.clone();
        }
    }
    config
}

fn projected_row(schema: Value, event: &ChargeEvent) -> Value {
    let projection =
        compile_charge_event_projection(&sink_config_with(json!({ "schema": schema })))
            .expect("schema compiles")
            .expect("schema present");
    let rendered =
        serialize_json_each_row_projected(std::slice::from_ref(event), Some(&projection))
            .expect("row serializes");
    serde_json::from_str(&rendered).expect("row is valid JSON")
}

#[test]
fn charge_event_default_wire_shape_is_unprojected() {
    // No schema configured — the native JSONEachRow representation is
    // byte-for-byte what it has always been.
    let event = sample_event("evt-native");
    let native = serialize_json_each_row(std::slice::from_ref(&event)).expect("native row");
    assert_eq!(
        native,
        serde_json::to_string(&event).expect("serde round trip")
    );
    let value: Value = serde_json::from_str(&native).unwrap();
    assert_eq!(value["proxy_id"], json!("proxy-a"));
    assert_eq!(value["received_at"], json!("1774000000.000000000"));
    // Absent optionals stay absent.
    assert!(value.get("trace_id").is_none());
    assert!(value.get("snapshot_id").is_none());
}

/// Issue #7643: ClickHouse 26.8+ reads an unquoted number bound for a
/// `DateTime64` column as Unix *seconds*, so a bare epoch-nanosecond integer
/// overflows (`Code: 407`) and every INSERT fails. `received_at` must go out as
/// the version-neutral decimal-seconds string, on both the native and the
/// projected path.
#[test]
fn charge_event_received_at_is_decimal_seconds_string() {
    let mut event = sample_event("evt-received-at");
    event.received_at = 1_797_217_874_424_645_200;

    let native = serialize_json_each_row(std::slice::from_ref(&event)).expect("native row");
    let value: Value = serde_json::from_str(&native).unwrap();
    assert_eq!(value["received_at"], json!("1797217874.424645200"));

    let projected = projected_row(json!({ "rename": { "proxy_id": "route_key" } }), &event);
    assert_eq!(projected["received_at"], json!("1797217874.424645200"));
    let renamed = projected_row(json!({ "rename": { "received_at": "ts" } }), &event);
    assert_eq!(renamed["ts"], json!("1797217874.424645200"));

    // Leading zeros in the fractional part are kept, so the string always
    // carries exactly nine fractional digits.
    event.received_at = 1_797_217_874_000_000_005;
    let value: Value =
        serde_json::from_str(&serialize_json_each_row(std::slice::from_ref(&event)).unwrap())
            .unwrap();
    assert_eq!(value["received_at"], json!("1797217874.000000005"));

    assert_eq!(ReceivedAtWire(0).to_string(), "0.000000000");
    assert_eq!(ReceivedAtWire(-1).to_string(), "-0.000000001");
    assert_eq!(ReceivedAtWire(i64::MAX).to_string(), "9223372036.854775807");
    assert_eq!(
        ReceivedAtWire(i64::MIN).to_string(),
        "-9223372036.854775808"
    );
}

#[test]
fn charge_event_received_at_deserializes_current_and_legacy_forms() {
    let event = sample_event("evt-round-trip");
    let rendered = serde_json::to_string(&event).unwrap();
    let parsed: ChargeEvent = serde_json::from_str(&rendered).unwrap();
    assert_eq!(parsed.received_at, event.received_at);

    // Rows written before #7643 carried a bare epoch-nanosecond integer.
    let mut legacy: Value = serde_json::from_str(&rendered).unwrap();
    legacy["received_at"] = json!(1_797_217_874_424_645_200_i64);
    let parsed: ChargeEvent = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(parsed.received_at, 1_797_217_874_424_645_200);

    for (wire, nanos) in [
        ("1797217874.4246452", 1_797_217_874_424_645_200_i64),
        ("-0.000000001", -1),
        ("9223372036.854775807", i64::MAX),
        ("-9223372036.854775808", i64::MIN),
    ] {
        legacy["received_at"] = json!(wire);
        let parsed: ChargeEvent = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(parsed.received_at, nanos, "{wire}");
    }
    for bad in [
        "1797217874",
        "1797217874.",
        ".5",
        "1797217874.4246452001",
        "9223372036.854775808",
        "1e9.0",
        "+1.0",
    ] {
        legacy["received_at"] = json!(bad);
        assert!(
            serde_json::from_value::<ChargeEvent>(legacy.clone()).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn charge_event_projection_renames_omits_and_adds_fields() {
    let event = sample_event("evt-projected");
    let value = projected_row(
        json!({
            "rename": { "proxy_id": "route_key", "charge_total": "amount" },
            "omit": ["node_id", "pricing_version"],
            "static_fields": { "ledger": "prod", "shard": 3 },
            "derived_fields": [
                { "name": "status_group", "kind": "status_class" },
                { "name": "record_kind", "kind": "summary_kind" },
                { "name": "call_outcome", "kind": "outcome" }
            ]
        }),
        &event,
    );
    assert_eq!(value["route_key"], json!("proxy-a"));
    assert!(value.get("proxy_id").is_none());
    assert_eq!(value["amount"], json!(event.charge_total));
    assert!(value.get("node_id").is_none());
    assert!(value.get("pricing_version").is_none());
    assert_eq!(value["ledger"], json!("prod"));
    assert_eq!(value["shard"], json!(3));
    assert_eq!(value["status_group"], json!("2xx"));
    assert_eq!(value["record_kind"], json!("charge_event"));
    assert_eq!(value["call_outcome"], json!("ok"));
    // Billing identity fields keep their values — only key naming moved.
    assert_eq!(value["consumer_id"], json!("alice"));
    assert_eq!(value["charge_call"], json!(event.charge_call));
}

#[test]
fn charge_event_projection_preserves_optional_member_presence_and_orders_output() {
    let mut event = sample_event("evt-optional");
    event.trace_id = Some("trace-9".to_string());
    let projection = compile_charge_event_projection(&sink_config_with(json!({
        "schema": { "order": ["event_id", "charge_total", "*"] }
    })))
    .expect("schema compiles")
    .expect("schema present");
    let rendered =
        serialize_json_each_row_projected(std::slice::from_ref(&event), Some(&projection))
            .expect("row serializes");
    let event_at = rendered.find("\"event_id\"").expect("event_id present");
    let charge_at = rendered
        .find("\"charge_total\"")
        .expect("charge_total present");
    let node_at = rendered.find("\"node_id\"").expect("node_id present");
    assert!(event_at < charge_at && charge_at < node_at, "{rendered}");
    let value: Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(value["trace_id"], json!("trace-9"));
    // `snapshot_id` is still None and stays out of the row.
    assert!(value.get("snapshot_id").is_none());
}

#[test]
fn charge_event_projection_outcome_marks_grpc_and_server_errors() {
    let mut event = sample_event("evt-grpc");
    event.grpc_status = Some(13);
    let schema = json!({ "derived_fields": [{ "name": "call_outcome", "kind": "outcome" }] });
    assert_eq!(
        projected_row(schema.clone(), &event)["call_outcome"],
        json!("error")
    );
    let mut event = sample_event("evt-5xx");
    event.status_code = 503;
    event.grpc_status = None;
    assert_eq!(
        projected_row(schema, &event)["call_outcome"],
        json!("error")
    );
}

#[test]
fn charge_event_projection_reservation_bound_still_covers_the_body() {
    // The retained-byte reservation is taken before serialization, so it must
    // account for the renamed keys and injected members up front.
    let ceiling: &'static RetainedByteCeiling =
        Box::leak(Box::new(RetainedByteCeiling::new(16 * 1024 * 1024)));
    let events: Vec<ChargeEvent> = (0..8).map(|i| sample_event(&format!("evt-{i}"))).collect();
    let projection = Arc::new(
        compile_charge_event_projection(&sink_config_with(json!({
            "schema": {
                "rename": { "proxy_id": "a_much_longer_destination_column_name" },
                "static_fields": { "ledger": "production-billing-ledger" },
                "derived_fields": [{ "name": "status_group", "kind": "status_class" }]
            }
        })))
        .expect("schema compiles")
        .expect("schema present"),
    );
    let (bound, held, after) = probe_charge_body_materialization_with_projection_for_tests(
        ceiling,
        &events,
        Some(Arc::clone(&projection)),
    )
    .expect("projected body materializes under the ceiling");
    let rendered = serialize_json_each_row_projected(&events, Some(projection.as_ref())).unwrap();
    assert!(
        bound >= rendered.len(),
        "reservation {bound} must cover the projected body {}",
        rendered.len()
    );
    assert!(held >= rendered.len(), "body stays charged while held");
    assert_eq!(after, 0, "reservation released on drop");
    assert!(projection.row_overhead_bytes() > 0);
}

#[test]
fn charge_event_schema_rejects_unrepresentable_shapes() {
    for (schema, needle) in [
        (
            json!({ "summary_type": "http" }),
            "`summary_type` is not supported",
        ),
        (
            json!({ "timestamp_format": "epoch_ms" }),
            "`timestamp_format` is not supported",
        ),
        (
            json!({ "metadata": { "mode": "flatten" } }),
            "`metadata` policy is not supported",
        ),
        (
            json!({ "derived_fields": [{ "name": "host", "kind": "backend_host" }] }),
            "not representable from a chargeback charge event",
        ),
        (
            json!({ "omit": ["latency_total_ms"] }),
            "schema `omit` references unknown field \"latency_total_ms\"",
        ),
        (
            json!({ "rename": { "consumer_id": "api_secret" } }),
            "matches a sensitive-data substring",
        ),
        (
            json!({ "rename": { "proxy_id": "namespace" } }),
            "duplicate output key \"namespace\"",
        ),
    ] {
        let err = compile_charge_event_projection(&sink_config_with(json!({ "schema": schema })))
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {schema}"));
        assert!(err.contains(needle), "needle={needle}, got: {err}");
        if schema.get("derived_fields").is_some() {
            let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(err), &[]);
            assert!(rendered.contains("`derived_fields.kind`"), "{rendered}");
            assert!(rendered.contains("not representable"), "{rendered}");
            assert!(!rendered.contains("backend_host"), "{rendered}");
        }
    }
}

#[test]
fn charge_event_schema_and_schema_ref_are_mutually_exclusive() {
    let err = compile_charge_event_projection(&sink_config_with(json!({
        "schema": {},
        "schema_ref": "shared"
    })))
    .err()
    .unwrap();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn charge_event_dangling_schema_ref_fails_closed() {
    let err = compile_charge_event_projection(&sink_config_with(json!({
        "schema_ref": "definitely-not-defined"
    })))
    .err()
    .unwrap();
    assert!(
        err.contains("references unknown schema \"definitely-not-defined\""),
        "got: {err}"
    );
}

#[test]
fn sink_constructor_accepts_and_rejects_schemas_at_construction() {
    ApiChargebackSink::new(
        &sink_config_with(json!({ "schema": { "rename": { "proxy_id": "route_key" } } })),
        PluginHttpClient::default(),
        "ferrum",
    )
    .expect("valid schema is admitted at construction");
    let err = ApiChargebackSink::new(
        &sink_config_with(json!({ "schema": { "summary_type": "http" } })),
        PluginHttpClient::default(),
        "ferrum",
    )
    .err()
    .expect("unrepresentable schema is rejected at construction");
    assert!(
        err.contains("`summary_type` is not supported"),
        "got: {err}"
    );
}

#[test]
fn spool_usage_counters_track_write_evict_and_reconcile_lifecycle() {
    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("usage-lifecycle-1");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    assert_eq!(
        encoded_len,
        encoded_event_len(&sample_event("usage-lifecycle-2"), SpoolCompression::None),
        "fixture event ids must encode to equal sizes"
    );
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: encoded_len,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    assert!(
        spool.inventory_walks_for_tests() >= 1,
        "startup prepare must seed gauges from one bounded inventory"
    );
    let walks_before_cached_read = spool.inventory_walks_for_tests();
    let _ = spool.cached_stats_for_tests();
    assert_eq!(
        spool.inventory_walks_for_tests(),
        walks_before_cached_read,
        "cached gauge reads must not inventory the spool"
    );

    spool
        .write_events(std::slice::from_ref(&event))
        .expect("first write");
    let after_write = spool.cached_stats_for_tests();
    assert_eq!(after_write.files, 1);
    assert_eq!(after_write.bytes, encoded_len);

    spool
        .write_events(&[sample_event("usage-lifecycle-2")])
        .expect("evicting second write");
    let after_evict = spool.cached_stats_for_tests();
    assert_eq!(after_evict.files, 1);
    assert_eq!(after_evict.bytes, encoded_len);
    assert_eq!(
        after_evict.bytes,
        disk_owned_bytes(&default_test_namespace_root(temp.path())),
        "maintained bytes must match on-disk owned usage after eviction"
    );

    // Plant an owned corrupt artifact outside the writer path; gauges stay at
    // last-good until a bounded reconcile publishes absolute truth.
    let day = spool.namespace_root_for_tests().join("20260524");
    fs::create_dir_all(&day).unwrap();
    let planted_len = 128u64;
    fs::write(
        day.join("00000000000000000000000000.ndjson.corrupt"),
        vec![0u8; planted_len as usize],
    )
    .unwrap();
    assert_eq!(
        spool.cached_stats_for_tests().files,
        1,
        "status gauges must not synchronously discover planted files"
    );
    let reconciled = spool.reconcile_cached_usage_for_tests().expect("reconcile");
    assert_eq!(reconciled.files, 2);
    assert_eq!(
        reconciled.bytes,
        encoded_len.saturating_add(planted_len),
        "reconcile must publish planted owned bytes"
    );
    assert_eq!(spool.cached_stats_for_tests(), reconciled);

    let again = spool
        .reconcile_cached_usage_for_tests()
        .expect("second reconcile");
    assert_eq!(again, reconciled);
}

#[tokio::test]
async fn spool_usage_counters_track_successful_replay_deletion() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let event = sample_event("usage-replay-delete-1");
    let encoded_len = encoded_event_len(&event, SpoolCompression::None);
    let settings = SpoolSettings {
        enabled: true,
        dir: temp.path().to_path_buf(),
        max_bytes: 1024 * 1024,
        replay_interval_secs: 60,
        delivery_queue_capacity: 4096,
        compression: SpoolCompression::None,
    };
    let spool = SpoolManager::for_tests(settings, "node-a").unwrap();
    spool
        .write_events(std::slice::from_ref(&event))
        .expect("write spool event");
    let after_write = spool.cached_stats_for_tests();
    assert_eq!(after_write.files, 1);
    assert_eq!(after_write.bytes, encoded_len);

    replay_spool_once_for_tests(&spool, &server.uri())
        .await
        .expect("successful replay");

    let after_replay = spool.cached_stats_for_tests();
    assert_eq!(
        after_replay.files, 0,
        "successful delivery must subtract the removed claim from maintained gauges"
    );
    assert_eq!(after_replay.bytes, 0);
    let reconciled = spool
        .reconcile_cached_usage_for_tests()
        .expect("reconcile after replay");
    assert_eq!(
        reconciled, after_replay,
        "reconcile must confirm replay deletion left an empty owned spool"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn large_spool_status_and_prometheus_use_cached_gauges_without_inventory() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    // Keep the background replayer from racing reconciles during the scrape
    // window under test; the explicit test seam owns refresh.
    config["spool"]["replay_interval_secs"] = json!(3600);

    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    let mut namespace_root = None;
    for _ in 0..200 {
        namespace_root = find_spool_namespace_root(temp.path());
        if namespace_root.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let namespace_root = namespace_root.expect("committed spool namespace");
    // Let the startup prepare/reconcile tick finish so later walk-count
    // assertions are not racing the first replay interval fire.
    for _ in 0..50 {
        let before = active_spool_inventory_walks_for_tests();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let after = active_spool_inventory_walks_for_tests();
        // The first committed tick performs one prepare inventory and then one
        // absolute reconcile inventory. Waiting for both avoids mistaking the
        // short gap between them for quiescence and makes the later zero-growth
        // assertion independent of scheduler timing.
        if after == before && before >= 2 {
            break;
        }
    }
    assert!(
        active_spool_inventory_walks_for_tests() >= 2,
        "startup prepare and reconcile inventories must complete before the scrape proof"
    );

    let day = namespace_root.join("20260524");
    fs::create_dir_all(&day).unwrap();

    // Large owned spool: enough files that a synchronous scrape walk would be
    // expensive, without relying on wall-clock flake thresholds.
    const PLANTED: u64 = 2_500;
    const FILE_BYTES: u64 = 64;
    for idx in 0..PLANTED {
        let name = format!("{idx:026}.ndjson.corrupt");
        fs::write(day.join(name), vec![0u8; FILE_BYTES as usize]).unwrap();
    }
    reconcile_active_spool_usage_for_tests();

    let expected_bytes = PLANTED.saturating_mul(FILE_BYTES);
    let status_before = serde_json::from_str::<Value>(&render_status_json()).expect("status");
    assert_eq!(
        status_before["totals"]["spool"]["files"].as_u64(),
        Some(PLANTED)
    );
    assert_eq!(
        status_before["totals"]["spool"]["bytes"].as_u64(),
        Some(expected_bytes)
    );

    let walks_baseline = active_spool_inventory_walks_for_tests();
    // Structural proxy-progress proof: scrapes over a large spool must not
    // inventory/stat the tree. Zero walk growth means the prior blocking FS
    // work is absent from the admin/metrics path (no flaky wall-clock bound).
    let status = render_status_json();
    let prom = render_prometheus();
    let status2 = render_status_json();
    let prom2 = render_prometheus();
    assert_eq!(
        active_spool_inventory_walks_for_tests(),
        walks_baseline,
        "status/Prometheus rendering must not inventory the spool; this deterministic walk count proves scrapes do not block proxy progress with large-spool filesystem walks"
    );
    assert!(
        status.contains(&format!("\"files\":{PLANTED}")),
        "status must report planted files from cached gauges; got {status}"
    );
    assert!(
        prom.contains(&format!("chargeback_sink_spool_files {PLANTED}\n")),
        "prometheus must report planted files from cached gauges; got {prom}"
    );
    assert_eq!(status, status2);
    assert_eq!(prom, prom2);

    // Plant one more file without reconciling: scrapes must keep last-good
    // values, proving they are not walking the tree for freshness.
    fs::write(
        day.join(format!("{:026}.ndjson.corrupt", PLANTED)),
        vec![0u8; FILE_BYTES as usize],
    )
    .unwrap();
    let stale = serde_json::from_str::<Value>(&render_status_json()).expect("stale status");
    assert_eq!(
        stale["totals"]["spool"]["files"].as_u64(),
        Some(PLANTED),
        "without reconcile, scrapes must retain last-good file count"
    );
    assert_eq!(
        active_spool_inventory_walks_for_tests(),
        walks_baseline,
        "observing stale last-good must not walk"
    );
    drop(plugin);
}

/// Owned `.ndjson` spool artifacts under a test spool root, in ULID order.
fn owned_spool_artifacts(spool_dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![spool_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) == Some("ndjson") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Total decoded JSONEachRow rows across every owned artifact.
fn spool_row_count(spool_dir: &Path) -> usize {
    owned_spool_artifacts(spool_dir)
        .iter()
        .map(|path| {
            decode_spool_file_for_tests(path)
                .expect("owned spool artifact decodes")
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count()
        })
        .sum()
}

/// Cumulative process-wide ClickHouse export failures.
fn export_failures_total() -> u64 {
    let status: Value = serde_json::from_str(&render_status_json()).expect("status json");
    status["totals"]["export"]["failures_total"]
        .as_u64()
        .unwrap_or(0)
}

/// `(received_total, persisted_total, dropped_total, pending)` process ledger.
fn per_event_ledger() -> (u64, u64, u64, u64) {
    let status: Value = serde_json::from_str(&render_status_json()).expect("status json");
    let ledger = &status["totals"]["per_event"];
    (
        ledger["received_total"].as_u64().unwrap_or(0),
        ledger["persisted_total"].as_u64().unwrap_or(0),
        ledger["dropped_total"].as_u64().unwrap_or(0),
        ledger["pending"].as_u64().unwrap_or(0),
    )
}

/// Issue #5264: `snapshot.max_entries` admits up to 1,000,000 identities while
/// one spool artifact holds at most 10,000 rows, so a single-artifact handoff
/// refused every emission from a large accumulator forever. Recovery must split
/// the batch into bounded artifacts instead.
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn compact_snapshot_recovery_chunks_more_rows_than_one_artifact_admits() {
    const ROWS: usize = 10_001;
    let ceiling = leaked_chargeback_test_ceiling(64 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 64 * 1024 * 1024);
    let spool = SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap();
    let events: Vec<ChargeEvent> = (0..ROWS)
        .map(|index| sample_event(&format!("chunked-{index:06}")))
        .collect();
    let recovery = compact_recovery_probe_for_tests(ceiling, events, spool)
        .expect("compact recovery must fit below the test ceiling");

    assert!(
        recovery.try_spool_for_tests(),
        "a snapshot above the per-artifact row bound must still reach the spool"
    );
    assert_eq!(recovery.pending_len_for_tests(), 0);
    let artifacts = owned_spool_artifacts(temp.path());
    assert_eq!(
        artifacts.len(),
        2,
        "{ROWS} rows must split into two bounded artifacts: {artifacts:?}"
    );
    assert_eq!(spool_row_count(temp.path()), ROWS);
    drop(recovery);
    assert_eq!(ceiling.used(), 0);
}

/// Issue #5264: when one artifact of a chunked handoff is refused, the durable
/// prefix must be released and only the undelivered remainder retried, so a
/// partial failure neither loses nor re-charges a billing row.
#[test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
fn compact_snapshot_recovery_retains_only_rows_no_artifact_accepted() {
    const DURABLE_ROWS: usize = 10_000;
    let ceiling = leaked_chargeback_test_ceiling(64 * 1024 * 1024);
    let temp = tempfile::tempdir().unwrap();
    let settings = spool_settings(temp.path(), 64 * 1024 * 1024);
    let spool = SpoolManager::for_tests_with_ceiling(settings, "node-a", ceiling).unwrap();
    let mut events: Vec<ChargeEvent> = (0..DURABLE_ROWS)
        .map(|index| sample_event(&format!("prefix-{index:06}")))
        .collect();
    // The second artifact holds exactly one row whose conservative JSON bound
    // exceeds the hard per-row limit, so that chunk is refused after the first
    // one has already landed.
    let mut refused = sample_event("refused-row");
    refused.consumer_id = "c".repeat(400_000);
    events.push(refused);
    let recovery = compact_recovery_probe_for_tests(ceiling, events, spool)
        .expect("compact recovery must fit below the test ceiling");

    assert!(
        !recovery.try_spool_for_tests(),
        "a refused chunk must report the handoff as incomplete"
    );
    assert_eq!(
        recovery.pending_len_for_tests(),
        1,
        "only the row no artifact accepted may stay pending"
    );
    assert_eq!(owned_spool_artifacts(temp.path()).len(), 1);
    assert_eq!(spool_row_count(temp.path()), DURABLE_ROWS);
    drop(recovery);
    assert_eq!(ceiling.used(), 0);
}

/// Issue #5264: the periodic snapshot tick itself must chunk. With a healthy
/// filesystem and 10,001 dirty identities the previous single-artifact write
/// failed permanently, stranding billing data in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_tick_above_the_artifact_row_bound_reaches_the_spool() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_emit_snapshot_tick_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    const IDENTITIES: usize = 10_001;
    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("chunked-tick-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let mut config = valid_config(&spool_dir);
    config["mode"] = json!("snapshot");
    config["spool"]["max_bytes"] = json!(64u64 * 1024 * 1024);
    config["snapshot"] = json!({
        "interval_secs": 3600,
        "cleanup_interval_secs": 3600,
        "stale_entry_ttl_secs": 7200,
        "max_entries": 20_000,
        "max_retained_bytes": 33_554_432
    });

    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();
    let accumulator =
        api_chargeback_sink_snapshot_accumulator_for_test(&plugin).expect("snapshot accumulator");
    for index in 0..IDENTITIES {
        accumulator.record_for_test(
            "ferrum",
            &format!("consumer-{index:06}"),
            "proxy-a",
            "Payments",
            200,
            "http",
            unit_call_charge(0.01),
        );
    }

    assert_eq!(
        api_chargeback_sink_emit_snapshot_tick_for_test(&plugin),
        Some(Ok(IDENTITIES)),
        "every dirty identity must reach the durable spool"
    );
    assert_eq!(owned_spool_artifacts(&spool_dir).len(), 2);
    assert_eq!(spool_row_count(&spool_dir), IDENTITIES);
    // The baseline advanced with the durable write, so the next tick has
    // nothing left to emit and cannot double-charge the same identities.
    assert_eq!(
        api_chargeback_sink_emit_snapshot_tick_for_test(&plugin),
        Some(Ok(0))
    );
    drop(plugin);
}

/// Issue #5266: a snapshot row is durable before its optional low-latency
/// delivery is attempted, so a failed delivery must never report billing loss
/// for a row the spool still owns and can replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn durably_spooled_snapshot_rows_are_never_counted_as_dropped() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_emit_snapshot_tick_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("false-loss-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let mut config = valid_config(&spool_dir);
    config["mode"] = json!("snapshot");
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    config["batch"]["flush_interval_ms"] = json!(50);

    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    let before = per_event_ledger();
    let failures_before = export_failures_total();
    let accumulator =
        api_chargeback_sink_snapshot_accumulator_for_test(&plugin).expect("snapshot accumulator");
    accumulator.record_for_test(
        "ferrum",
        "alice",
        "proxy-a",
        "Payments",
        200,
        "http",
        unit_call_charge(0.01),
    );
    assert_eq!(
        api_chargeback_sink_emit_snapshot_tick_for_test(&plugin),
        Some(Ok(1))
    );

    let settled = per_event_ledger();
    assert_eq!(settled.0 - before.0, 1, "one row entered the ledger");
    assert_eq!(
        settled.1 - before.1,
        1,
        "the durable spool write settles the row"
    );
    assert_eq!(settled.2, before.2, "a spooled row is not a loss");

    // Drive the delivery attempt to its terminal failure, which drops the
    // accounting owner the snapshot handed to the queue.
    wait_for_requests(&server, 1).await;
    let mut failures = export_failures_total();
    for _ in 0..200 {
        if failures > failures_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        failures = export_failures_total();
    }
    assert!(
        failures > failures_before,
        "the ClickHouse delivery attempt must reach a terminal failure"
    );
    // Keep sampling past the failure: the owner is released only after the
    // snapshot hook declines to re-own an already durable batch.
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let observed = per_event_ledger();
        assert_eq!(
            observed.2, before.2,
            "failed delivery of an already durable row must not report loss: {observed:?}"
        );
    }
    assert!(
        spool_row_count(&spool_dir) >= 1,
        "the charge must remain durable and replayable"
    );
    drop(plugin);
}

/// GHSA-wq9r-g773-7c4q: the JWT-authenticated status surface must not hand any
/// role the ClickHouse URL path — the admin plugin-config projection already
/// withholds it from non-admin readers. The durable spool owner keeps binding
/// that path, so the redaction cannot orphan existing artifacts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn status_redacts_the_clickhouse_endpoint_path_without_moving_spool_ownership() {
    use ferrum_edge::_test_support::{
        api_chargeback_sink_emit_snapshot_tick_for_test,
        api_chargeback_sink_snapshot_accumulator_for_test,
    };

    fn spool_one_snapshot_row(plugin: &ApiChargebackSink) {
        let accumulator = api_chargeback_sink_snapshot_accumulator_for_test(plugin)
            .expect("snapshot accumulator");
        accumulator.record_for_test(
            "ferrum",
            "alice",
            "proxy-a",
            "Payments",
            200,
            "http",
            unit_call_charge(0.01),
        );
        assert_eq!(
            api_chargeback_sink_emit_snapshot_tick_for_test(plugin),
            Some(Ok(1))
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("marked-endpoint-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let mut config = valid_config(&spool_dir);
    config["mode"] = json!("snapshot");
    config["clickhouse"]["url"] = json!("http://127.0.0.1:8123/path-credential-marker");
    let plugin = ApiChargebackSink::new_with_config_id(
        &config,
        PluginHttpClient::default(),
        "ferrum",
        Some("endpoint-redaction"),
    )
    .expect("construct sink");
    plugin.start_background_tasks().expect("start sink");
    plugin.commit_background_tasks();
    spool_one_snapshot_row(&plugin);

    let status = render_status_json();
    assert!(
        !status.contains("path-credential-marker"),
        "status must not disclose the ClickHouse URL path: {status}"
    );
    let parsed: Value = serde_json::from_str(&status).expect("status json");
    let instance = parsed["instances"]
        .as_array()
        .expect("instances array")
        .iter()
        .find(|entry| entry["plugin_config_id"] == json!("endpoint-redaction"))
        .expect("published sink instance");
    assert_eq!(
        instance["clickhouse"]["endpoint"],
        json!("http://127.0.0.1:8123/redacted"),
        "status must render the structural endpoint form: {instance}"
    );
    let owner_root = find_spool_namespace_root(&spool_dir).expect("owner namespace root");
    let owner_name = owner_root
        .file_name()
        .expect("owner directory")
        .to_string_lossy()
        .into_owned();
    drop(plugin);

    // A different ClickHouse path must still be a different durable owner.
    let other_dir = temp.path().join("other-endpoint-spool");
    fs::create_dir_all(&other_dir).unwrap();
    let mut other_config = valid_config(&other_dir);
    other_config["mode"] = json!("snapshot");
    other_config["clickhouse"]["url"] = json!("http://127.0.0.1:8123/other-path");
    let other = ApiChargebackSink::new_with_config_id(
        &other_config,
        PluginHttpClient::default(),
        "ferrum",
        Some("endpoint-redaction"),
    )
    .expect("construct sink");
    other.start_background_tasks().expect("start sink");
    other.commit_background_tasks();
    spool_one_snapshot_row(&other);
    let other_root = find_spool_namespace_root(&other_dir).expect("owner namespace root");
    let other_name = other_root
        .file_name()
        .expect("owner directory")
        .to_string_lossy()
        .into_owned();
    assert_ne!(
        owner_name, other_name,
        "the durable spool owner must keep binding the ClickHouse URL path"
    );
    drop(other);
}

/// Issue #5265: a label longer than the bounded charge-event budget used to
/// pass admission and then make every per-event export fail after the request
/// had already succeeded, silently disabling billing export.
#[tokio::test]
async fn oversized_billing_labels_are_refused_at_admission() {
    let temp = tempfile::tempdir().unwrap();
    for field in ["currency", "pricing_version"] {
        let mut rejected = valid_config(temp.path());
        rejected[field] = json!("a".repeat(513));
        let error = ApiChargebackSink::new(&rejected, PluginHttpClient::default(), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("an unexportable label must be refused"));
        assert!(
            error.contains(&format!("`{field}` must be at most 512 UTF-8 bytes")),
            "unexpected error for {field}: {error}"
        );

        let mut accepted = valid_config(temp.path());
        accepted[field] = json!("a".repeat(512));
        ApiChargebackSink::new(&accepted, PluginHttpClient::default(), "ferrum")
            .expect("a label at the bound stays admissible");
    }
}

/// Issue #5265: every admitted label combination must still export an ordinary
/// billable event, including both labels at their combined maximum.
#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn maximum_length_billing_labels_still_export_per_event_charges() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    config["currency"] = json!("c".repeat(512));
    config["pricing_version"] = json!("v".repeat(512));

    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("maximum-length labels stay admissible");
    plugin.start_background_tasks().expect("start sink");
    plugin.commit_background_tasks();
    plugin.log(&grpc_summary("proxy-a", "0")).await;

    let requests = wait_for_requests(&server, 1).await;
    let event: Value = requests[0].body_json().expect("charge event JSON");
    assert_eq!(event["currency"], json!("c".repeat(512)));
    assert_eq!(event["pricing_version"], json!("v".repeat(512)));
    drop(plugin);
}

/// Issue #5268: an incomplete ClickHouse client certificate pair is a pure
/// configuration shape, so cold admission must reject it instead of letting a
/// deterministic pairing error abort serving startup later.
#[tokio::test]
async fn cold_admission_rejects_an_incomplete_clickhouse_client_certificate_pair() {
    let temp = tempfile::tempdir().unwrap();
    for field in ["client_cert_file", "client_key_file"] {
        let mut config = valid_config(temp.path());
        config["clickhouse"]["tls"] = json!({});
        config["clickhouse"]["tls"][field] = json!("/nonexistent/ferrum-audit-identity");
        let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("an unpaired client identity must be refused"));
        assert!(
            error.contains(
                "`clickhouse.tls.client_cert_file` and `clickhouse.tls.client_key_file` must be set together"
            ),
            "unexpected error for {field}: {error}"
        );
        assert!(
            !error.contains("failed to read"),
            "cold admission must stay free of filesystem side effects: {error}"
        );
    }

    let mut paired = valid_config(temp.path());
    paired["clickhouse"]["tls"] = json!({
        "client_cert_file": "/nonexistent/ferrum-audit.pem",
        "client_key_file": "/nonexistent/ferrum-audit.key"
    });
    ApiChargebackSink::new(&paired, PluginHttpClient::default(), "ferrum")
        .expect("a complete pair defers file reads to activation");

    let mut neither = valid_config(temp.path());
    neither["clickhouse"]["tls"] = json!({ "verify_hostname": true });
    ApiChargebackSink::new(&neither, PluginHttpClient::default(), "ferrum")
        .expect("no client identity at all stays valid");
}

/// Issue #5269: the component must represent constructor acceptance for runtime
/// defaults, nullable optionals, spool settings that are unused while spooling
/// is disabled, and every field bound JSON Schema can express.
#[tokio::test]
async fn openapi_component_matches_constructor_defaults_and_field_bounds() {
    use ferrum_edge::plugins::validate_plugin_config;

    let spec: Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let sink_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/ApiChargebackSinkConfig",
        "components": spec["components"].clone()
    });
    let validator = jsonschema::draft202012::options()
        .build(&sink_schema)
        .expect("ApiChargebackSinkConfig schema compiles");
    let tiers = || json!([{"status_codes": [200], "price_per_call": 0.01}]);
    let url = "https://clickhouse.example:8443";
    let nul_dir = format!("/var/lib/ferrum{}spool", char::from(0u8));
    let long_query_params = {
        let mut params = serde_json::Map::new();
        params.insert("a".repeat(129), json!("1"));
        Value::Object(params)
    };

    let accepted = [
        (
            "snapshot relying on the enabled-spool default",
            json!({"mode": "snapshot", "clickhouse": {"url": url}, "pricing_tiers": tiers()}),
        ),
        (
            "snapshot with an empty spool object",
            json!({
                "mode": "snapshot",
                "spool": {},
                "clickhouse": {"url": url},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "null optional ClickHouse credentials",
            json!({
                "clickhouse": {"url": url, "username": null, "password_ref": null},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "snapshot byte budget at the runtime minimum",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": false},
                "pricing_tiers": tiers(),
                "snapshot": {"max_retained_bytes": 9440}
            }),
        ),
        (
            "settings unused while the spool is disabled",
            json!({
                "clickhouse": {"url": url},
                "spool": {
                    "enabled": false,
                    "dir": "",
                    "max_bytes": 0,
                    "replay_interval_secs": 0,
                    "delivery_queue_capacity": 0
                },
                "pricing_tiers": tiers()
            }),
        ),
        (
            "password_ref with a username",
            json!({
                "clickhouse": {
                    "url": url,
                    "username": "ferrum_ingest",
                    "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD"
                },
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "qualified ClickHouse identifiers",
            json!({
                "clickhouse": {"url": url, "database": "_ferrum2", "table": "ferrum.charges_raw"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "enabled spool at the max_bytes floor",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": true, "max_bytes": 1_048_576},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "complete ClickHouse client identity",
            json!({
                "clickhouse": {
                    "url": url,
                    "tls": {
                        "client_cert_file": "/nonexistent/c.pem",
                        "client_key_file": "/nonexistent/c.key"
                    }
                },
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
    ];
    for (label, config) in &accepted {
        assert!(
            validator.validate(config).is_ok(),
            "{label} must be schema-valid: {config}"
        );
        assert!(
            validate_plugin_config("api_chargeback_sink", config).is_ok(),
            "{label} must pass runtime admission: {config}"
        );
    }

    let rejected = [
        (
            "snapshot byte budget below the runtime minimum",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": false},
                "pricing_tiers": tiers(),
                "snapshot": {"max_retained_bytes": 9439}
            }),
        ),
        (
            "duplicate status codes within one tier",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": false},
                "pricing_tiers": [{"status_codes": [200, 200], "price_per_call": 0.01}]
            }),
        ),
        (
            "client certificate without its key",
            json!({
                "clickhouse": {"url": url, "tls": {"client_cert_file": "/nonexistent/c.pem"}},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "client key without its certificate",
            json!({
                "clickhouse": {"url": url, "tls": {"client_key_file": "/nonexistent/c.key"}},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "currency above the label bound",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": false},
                "pricing_tiers": tiers(),
                "currency": "a".repeat(513)
            }),
        ),
        (
            "pricing_version above the label bound",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": false},
                "pricing_tiers": tiers(),
                "pricing_version": "a".repeat(513)
            }),
        ),
        (
            "credential-bearing insert query parameter",
            json!({
                "clickhouse": {"url": url, "insert_query_params": {"password": "x"}},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "insert query parameter name above the bound",
            json!({
                "clickhouse": {"url": url, "insert_query_params": long_query_params},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "password_ref without a username",
            json!({
                "clickhouse": {"url": url, "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "password_ref with a null username",
            json!({
                "clickhouse": {
                    "url": url,
                    "username": null,
                    "password_ref": "FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD"
                },
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "empty username",
            json!({
                "clickhouse": {"url": url, "username": ""},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "whitespace-only username",
            json!({
                "clickhouse": {"url": url, "username": "   "},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "reserved query insert parameter",
            json!({
                "clickhouse": {"url": url, "insert_query_params": {"Query": "SELECT 1"}},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "reserved database insert parameter",
            json!({
                "clickhouse": {"url": url, "insert_query_params": {"database": "other"}},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "table starting with a digit",
            json!({
                "clickhouse": {"url": url, "table": "123charges"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "table with an empty qualifier part",
            json!({
                "clickhouse": {"url": url, "table": "a..b"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "table that is only a dot",
            json!({
                "clickhouse": {"url": url, "table": "."},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "table with two qualifier dots",
            json!({
                "clickhouse": {"url": url, "table": "a.b.c"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "dotted database",
            json!({
                "clickhouse": {"url": url, "database": "ferrum.charges"},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "database with a trailing dot",
            json!({
                "clickhouse": {"url": url, "database": "ferrum."},
                "spool": {"enabled": false},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "enabled spool below the max_bytes floor",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": true, "max_bytes": 1_048_575},
                "pricing_tiers": tiers()
            }),
        ),
        (
            "NUL byte in an enabled spool directory",
            json!({
                "clickhouse": {"url": url},
                "spool": {"enabled": true, "dir": nul_dir},
                "pricing_tiers": tiers()
            }),
        ),
    ];
    for (label, config) in &rejected {
        assert!(
            validator.validate(config).is_err(),
            "{label} must be schema-invalid: {config}"
        );
        assert!(
            validate_plugin_config("api_chargeback_sink", config).is_err(),
            "{label} must be runtime-rejected: {config}"
        );
    }
}

// --- Production-launch review hardening ---

/// A retiring generation aborts its replay worker. Cancelling replay while a
/// claimed artifact is awaiting its ClickHouse POST must release the claim back
/// to its durable replayable name — keeping the original rows and event IDs —
/// instead of stranding a descriptor-free `.inflight` claim that no generation
/// will ever replay again.
#[tokio::test]
async fn cancelled_replay_releases_its_claim_for_the_next_generation() {
    let slow = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&slow)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool = test_spool(&temp);
    let record = spool
        .write_events(&[sample_event("evt-cancelled-replay")])
        .unwrap();

    // The replay future's only await is the delivery, so the claim is held
    // (and the POST in flight) when the timeout drops it — exactly what a
    // retiring generation's `abort()` does to the replay task.
    let cancelled = tokio::time::timeout(
        Duration::from_millis(500),
        replay_spool_once_for_tests(&spool, &slow.uri()),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the delayed delivery must still be in flight when replay is cancelled"
    );

    assert!(
        record.exists(),
        "a cancelled replay must release its claim back to the durable replayable name"
    );
    let replayable = spool.list_replayable_spool_files_for_tests().unwrap();
    assert!(
        replayable.len() == 1 && replayable.contains(&record),
        "the released artifact must be replayable by the next tick or generation: {replayable:?}"
    );
    assert!(
        spool
            .list_owned_spool_files_for_tests()
            .unwrap()
            .iter()
            .all(|path| !path.to_string_lossy().ends_with(".inflight")),
        "no stranded in-flight claim may remain after cancellation"
    );

    // Once ClickHouse is healthy the original row is delivered unchanged.
    let healthy = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&healthy)
        .await;
    replay_spool_once_for_tests(&spool, &healthy.uri())
        .await
        .expect("the released artifact must replay once ClickHouse recovers");
    let requests = healthy.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        1,
        "exactly one delivery of the released file"
    );
    assert!(
        String::from_utf8_lossy(&requests[0].body).contains("evt-cancelled-replay"),
        "the replayed row must keep its original event_id"
    );
    assert!(!record.exists(), "a delivered artifact leaves the spool");
}

/// Issue #7111: a replay tick's synchronous spool work (listing, claim,
/// streaming preflight, dead-letter publication) runs on the blocking pool, so
/// another task on a one-worker runtime keeps making progress while the tick
/// is held inside that work.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn replay_tick_synchronous_work_leaves_the_runtime_worker_free() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let temp = tempfile::tempdir().unwrap();
    let spool = Arc::new(test_spool(&temp));
    let record = spool
        .write_events(&[sample_event("evt-off-worker-replay")])
        .unwrap();

    let namespace_root = spool.namespace_root_for_tests().to_path_buf();
    let (progress_tx, progress_rx) = mpsc::channel::<()>();
    let progress_rx = Mutex::new(progress_rx);
    let entered = Arc::new(AtomicBool::new(false));
    let progressed = Arc::new(AtomicBool::new(false));
    let entered_hook = Arc::clone(&entered);
    let progressed_hook = Arc::clone(&progressed);
    let _clear = ClearReplayHookOnDrop;
    set_spool_replay_hook_for_tests(Some(Arc::new(move |point, claimed| {
        if point != SpoolReplayHookPoint::AfterStreamingPreflight
            || !claimed.starts_with(&namespace_root)
        {
            return;
        }
        entered_hook.store(true, Ordering::Release);
        // Hold the tick inside its synchronous section until a task that
        // needs the runtime's only worker reports progress.
        let reported = progress_rx
            .lock()
            .expect("progress receiver")
            .recv_timeout(Duration::from_secs(10))
            .is_ok();
        progressed_hook.store(reported, Ordering::Release);
    })));

    let probe_entered = Arc::clone(&entered);
    let probe = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !probe_entered.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let _ = progress_tx.send(());
    });
    let uri = server.uri();
    let tick_spool = Arc::clone(&spool);
    let tick =
        tokio::spawn(async move { replay_spool_tick_off_worker_for_tests(tick_spool, &uri).await });

    tick.await
        .expect("replay tick task")
        .expect("replay tick delivers the record");
    probe.await.expect("progress probe task");
    assert!(
        entered.load(Ordering::Acquire),
        "the tick must reach its synchronous streaming preflight"
    );
    assert!(
        progressed.load(Ordering::Acquire),
        "another task on the runtime's only worker must run while the tick is inside synchronous spool work"
    );
    assert!(!record.exists(), "a delivered artifact leaves the spool");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// Aborting the production replay task (what a retiring generation does) while
/// the off-worker tick awaits its POST still releases the claim back to the
/// durable replayable name: the cancellation reaches the blocking-pool tick at
/// its next await.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_off_worker_replay_tick_releases_its_claim() {
    let slow = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&slow)
        .await;
    let temp = tempfile::tempdir().unwrap();
    let spool = Arc::new(test_spool(&temp));
    let record = spool
        .write_events(&[sample_event("evt-cancelled-off-worker-replay")])
        .unwrap();

    let uri = slow.uri();
    let tick_spool = Arc::clone(&spool);
    let tick =
        tokio::spawn(async move { replay_spool_tick_off_worker_for_tests(tick_spool, &uri).await });
    let deadline = Instant::now() + Duration::from_secs(10);
    while slow
        .received_requests()
        .await
        .unwrap_or_default()
        .is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "the replay tick must reach its delivery POST"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    tick.abort();
    let _ = tick.await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !record.exists() {
        assert!(
            Instant::now() < deadline,
            "a cancelled off-worker tick must release its claim back to the durable replayable name"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        spool
            .list_owned_spool_files_for_tests()
            .unwrap()
            .iter()
            .all(|path| !path.to_string_lossy().ends_with(".inflight")),
        "no stranded in-flight claim may remain after cancellation"
    );

    let healthy = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&healthy)
        .await;
    replay_spool_once_for_tests(&spool, &healthy.uri())
        .await
        .expect("the released artifact must replay once ClickHouse recovers");
    assert_eq!(healthy.received_requests().await.unwrap().len(), 1);
    assert!(!record.exists(), "a delivered artifact leaves the spool");
}

/// ClickHouse can report an exception after it has already committed HTTP
/// 200. Known transient server conditions must stay retryable; row and schema
/// defects stay permanent, and an unreadable code stays permanent.
#[test]
fn clickhouse_success_status_exceptions_are_classified_by_code() {
    use ferrum_edge::plugins::api_chargeback_sink::classify_clickhouse_acknowledgement_with_header_for_tests as classify;

    for transient in [
        "3", "32", "107", "159", "164", "202", "203", "209", "210", "241", "242", "252", "285",
        "319", "394", "425", "439", "999",
    ] {
        let body = format!("Code: {transient}. DB::Exception: transient server condition");
        assert_eq!(
            classify(200, Some(body.as_bytes()), None),
            "retryable",
            "body code {transient} must be retryable"
        );
        assert_eq!(
            classify(200, Some(b""), Some(transient)),
            "retryable",
            "header code {transient} must be retryable"
        );
        let padded = format!(" {transient} ");
        assert_eq!(
            classify(204, Some(b""), Some(padded.as_str())),
            "retryable",
            "a whitespace-padded header code {transient} must be retryable"
        );
    }
    for permanent in ["60", "62", "27", "117", "1000"] {
        let body = format!("Code: {permanent}. DB::Exception: row or schema defect");
        assert_eq!(
            classify(200, Some(body.as_bytes()), None),
            "permanent",
            "body code {permanent} must stay permanent"
        );
        assert_eq!(
            classify(200, Some(b""), Some(permanent)),
            "permanent",
            "header code {permanent} must stay permanent"
        );
    }
    // Unreadable or absent codes keep the conservative permanent disposition.
    assert_eq!(
        classify(200, Some(b"DB::Exception: no code"), None),
        "permanent"
    );
    assert_eq!(classify(200, Some(b""), Some("")), "permanent");
    assert_eq!(classify(200, Some(b""), Some("241x")), "permanent");
    assert_eq!(classify(200, Some(b""), Some("2410000000")), "permanent");
    assert_eq!(
        classify(200, Some(b"Code: 99999999999. DB::Exception"), None),
        "permanent"
    );
    // An unreadable header code falls back to a readable body code.
    assert_eq!(
        classify(
            200,
            Some(b"Code: 241. DB::Exception: Memory limit exceeded"),
            Some("n/a")
        ),
        "retryable"
    );
    // The header remains authoritative when it names a permanent code.
    assert_eq!(
        classify(
            200,
            Some(b"Code: 241. DB::Exception: Memory limit exceeded"),
            Some("60")
        ),
        "permanent"
    );
    // No exception at all keeps the existing durable-ACK contract.
    assert_eq!(classify(200, Some(b""), None), "delivered");
}

async fn mount_transient_exception_then_success(
    server: &MockServer,
    via_header: bool,
    code: &'static str,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_mock = Arc::clone(&calls);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if calls_for_mock.fetch_add(1, Ordering::SeqCst) > 0 {
                return ResponseTemplate::new(200);
            }
            if via_header {
                ResponseTemplate::new(200).insert_header("X-ClickHouse-Exception-Code", code)
            } else {
                ResponseTemplate::new(200).set_body_string(format!(
                    "Code: {code}. DB::Exception: Memory limit (total) exceeded. password=super-secret"
                ))
            }
        })
        .mount(server)
        .await;
}

/// A transient ClickHouse exception under HTTP 200 must keep the spool file
/// replayable — never dead-letter it — and the next tick must deliver the same
/// event once the server recovers.
#[tokio::test]
async fn replay_retries_transient_http_200_exceptions_instead_of_dead_lettering() {
    // 241/159 are resource/time limits; 203 (NO_FREE_CONNECTION) and 285
    // (TOO_FEW_LIVE_REPLICAS) are availability failures that recover with the
    // cluster. Each is exercised through both the body and header carriers.
    for (via_header, code) in [
        (false, "241"),
        (true, "159"),
        (false, "203"),
        (true, "203"),
        (false, "285"),
        (true, "285"),
    ] {
        let server = MockServer::start().await;
        mount_transient_exception_then_success(&server, via_header, code).await;

        let temp = tempfile::tempdir().unwrap();
        let spool = test_spool(&temp);
        let event_id = format!("evt-transient-{via_header}-{code}");
        let path = spool.write_events(&[sample_event(&event_id)]).unwrap();

        let err = replay_spool_once_for_tests(&spool, &server.uri())
            .await
            .err()
            .unwrap_or_else(|| panic!("a transient exception must be retryable"));
        assert!(
            err.contains("transient ClickHouse exception code"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains("super-secret") && !err.contains("Memory limit"),
            "the retryable diagnostic must carry only the numeric code: {err}"
        );
        assert!(
            path.exists(),
            "a transient exception must leave the record replayable"
        );
        assert!(
            !dead_letter_meta_path(&path).exists() && !dead_letter_payload_path(&path).exists(),
            "a transient exception must never produce a dead-letter artifact"
        );

        replay_spool_once_for_tests(&spool, &server.uri())
            .await
            .expect("the recovered server must accept the replayed row");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            String::from_utf8_lossy(&requests[1].body).contains(&event_id),
            "the retry must carry the unchanged event_id"
        );
        assert!(!path.exists(), "a delivered artifact leaves the spool");
        assert!(!dead_letter_meta_path(&path).exists());
    }
}

/// `password_ref` is only ever sent as the HTTP Basic password of
/// `clickhouse.username`; without a username it was resolved and then silently
/// dropped. A blank username never names the intended account either.
#[tokio::test]
async fn password_ref_requires_a_non_blank_clickhouse_username() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!("https://localhost:8443");
    config["clickhouse"]["password_ref"] = json!("FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD");
    for username in [None, Some(Value::Null)] {
        let mut candidate = config.clone();
        if let Some(username) = username {
            candidate["clickhouse"]["username"] = username;
        }
        let error = validate_plugin_config("api_chargeback_sink", &candidate)
            .err()
            .unwrap_or_else(|| panic!("password_ref without a username must be rejected"));
        assert!(
            error.contains("`clickhouse.password_ref` requires `clickhouse.username`"),
            "unexpected error: {error}"
        );
    }
    for blank in ["", "   "] {
        let mut candidate = config.clone();
        candidate["clickhouse"]["username"] = json!(blank);
        let error = validate_plugin_config("api_chargeback_sink", &candidate)
            .err()
            .unwrap_or_else(|| panic!("a blank username {blank:?} must be rejected"));
        assert!(
            error.contains("`clickhouse.username` must not be empty"),
            "unexpected error for {blank:?}: {error}"
        );
    }
    // A blank username is rejected even without a password.
    let mut no_password = valid_config(temp.path());
    no_password["clickhouse"]["username"] = json!(" ");
    assert!(validate_plugin_config("api_chargeback_sink", &no_password).is_err());

    let mut paired = config.clone();
    paired["clickhouse"]["username"] = json!("ferrum_ingest");
    validate_plugin_config("api_chargeback_sink", &paired)
        .expect("a username plus a namespaced password_ref is admitted");
    // A blank password_ref stays "unset" and needs no username.
    let mut blank_ref = valid_config(temp.path());
    blank_ref["clickhouse"]["password_ref"] = json!("   ");
    validate_plugin_config("api_chargeback_sink", &blank_ref)
        .expect("a blank password_ref is treated as unset");
}

/// `database` and `query` are set by the sink itself; a second occurrence from
/// `insert_query_params` would leave the executed statement to ClickHouse's
/// duplicate-parameter handling.
#[tokio::test]
async fn insert_query_params_reject_reserved_database_and_query_names() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    for name in ["query", "Query", "QUERY", "database", "DataBase"] {
        let mut config = valid_config(temp.path());
        config["clickhouse"]["insert_query_params"] =
            json!({ name: "INSERT INTO other.table FORMAT JSONEachRow" });
        let error = validate_plugin_config("api_chargeback_sink", &config)
            .err()
            .unwrap_or_else(|| panic!("reserved parameter {name:?} must be rejected"));
        assert!(
            error.contains("is reserved"),
            "unexpected error for {name}: {error}"
        );
        assert!(
            !error.contains("other.table"),
            "the rejection must not echo the value for {name}: {error}"
        );
    }

    // A normal config carries exactly one `database` and one `query` pair.
    let config: ApiChargebackSinkConfig =
        serde_json::from_value(valid_config(temp.path())).unwrap();
    let url = clickhouse_insert_url_for_tests(&config).unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    for reserved in ["database", "query"] {
        assert_eq!(
            parsed
                .query_pairs()
                .filter(|(key, _)| key.eq_ignore_ascii_case(reserved))
                .count(),
            1,
            "the INSERT URL must carry exactly one `{reserved}` parameter: {url}"
        );
    }
}

/// The identifier charset admitted names ClickHouse cannot parse unquoted, so
/// every INSERT was a syntax error and every row was dead-lettered. `table` is
/// `table` or `database.table`; `database` is a single identifier.
#[tokio::test]
async fn clickhouse_identifiers_must_be_parseable_insert_targets() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    let rejected = |field: &str, value: &str| {
        let mut config = valid_config(temp.path());
        config["clickhouse"][field] = json!(value);
        validate_plugin_config("api_chargeback_sink", &config)
            .err()
            .unwrap_or_else(|| panic!("`clickhouse.{field}` = {value:?} must be rejected"))
    };
    let admitted = |field: &str, value: &str| {
        let mut config = valid_config(temp.path());
        config["clickhouse"][field] = json!(value);
        validate_plugin_config("api_chargeback_sink", &config).unwrap_or_else(|error| {
            panic!("`clickhouse.{field}` = {value:?} must be admitted: {error}")
        });
    };

    for field in ["table", "database"] {
        for bad in [
            "123charges",
            ".",
            "ferrum.",
            ".charges",
            "a..b",
            "ferrum.9raw",
        ] {
            let error = rejected(field, bad);
            assert!(
                error.contains(&format!(
                    "`clickhouse.{field}` must be a ClickHouse identifier"
                )),
                "unexpected error for {field} = {bad:?}: {error}"
            );
        }
        for good in ["charges_raw", "_t1", "T_2"] {
            admitted(field, good);
        }
    }
    for over_qualified in ["a.b.c", "ferrum.billing.charges_raw"] {
        let error = rejected("table", over_qualified);
        assert!(
            error.contains("must be `table` or `database.table` (at most one dot)"),
            "unexpected error for table = {over_qualified:?}: {error}"
        );
    }
    for good in ["ferrum.charges_raw", "_db.T_2"] {
        admitted("table", good);
    }
    for dotted in ["ferrum.charges", "a.b"] {
        let error = rejected("database", dotted);
        assert!(
            error.contains("`clickhouse.database` must be a single ClickHouse identifier"),
            "unexpected error for database = {dotted:?}: {error}"
        );
    }
}

/// `spool.max_bytes` has a 1 MiB policy floor while spooling is enabled: a
/// much smaller quota refuses ordinary failed batches and snapshot chunks too
/// often for the durable spool to be relied on.
#[tokio::test]
async fn enabled_spool_max_bytes_has_a_viable_artifact_floor() {
    use ferrum_edge::plugins::validate_plugin_config;

    let temp = tempfile::tempdir().unwrap();
    for (mode, below) in [
        ("per_event", 1u64),
        ("per_event", 4096),
        ("per_event", 1_048_575),
        ("snapshot", 4096),
    ] {
        let mut config = valid_config(temp.path());
        config["mode"] = json!(mode);
        config["spool"]["max_bytes"] = json!(below);
        let error = validate_plugin_config("api_chargeback_sink", &config)
            .err()
            .unwrap_or_else(|| panic!("{mode} spool.max_bytes={below} must be rejected"));
        assert!(
            error.contains("`spool.max_bytes` must be at least 1048576"),
            "unexpected error for {mode} {below}: {error}"
        );
    }
    let mut floor = valid_config(temp.path());
    floor["spool"]["max_bytes"] = json!(1_048_576u64);
    validate_plugin_config("api_chargeback_sink", &floor)
        .expect("the documented floor itself is admitted");
}

/// Per-event status-cache invalidation must not pay an `ArcSwap` store and an
/// `Arc` allocation while the cache is already empty.
#[test]
fn status_cache_invalidation_skips_the_store_when_already_empty() {
    use ferrum_edge::plugins::api_chargeback_sink::probe_status_cache_invalidation_for_tests;

    let (empty_cell_store_skipped, populated_cell_cleared) =
        probe_status_cache_invalidation_for_tests();
    assert!(
        empty_cell_store_skipped,
        "invalidating an already-empty status cache must not store a new value"
    );
    assert!(
        populated_cell_cleared,
        "invalidating a populated status cache must still clear it"
    );
}

/// The snapshot identity charge must cover every copy the accumulator retains
/// (map key, entry metadata, last-emitted baseline key), so the hard
/// `max_retained_bytes` budget admits only identities it can actually hold.
#[test]
fn snapshot_identity_charge_covers_every_retained_copy() {
    use ferrum_edge::plugins::api_chargeback_sink::snapshot_identity_retained_bytes_for_tests;

    let consumer = "c".repeat(400);
    let (charged, field_bytes) =
        snapshot_identity_retained_bytes_for_tests("ferrum", &consumer, "proxy", "Proxy", "http");
    assert!(
        charged >= field_bytes.saturating_mul(3),
        "every identity string is retained three times; charged {charged} for {field_bytes} field bytes"
    );

    // Recording the identity charges exactly that amount ...
    let accumulator = SnapshotAccumulator::with_limits(100, 16 * 1024 * 1024);
    assert!(accumulator.record_accumulated_for_test(
        "ferrum",
        &consumer,
        "proxy",
        "Proxy",
        200,
        "http",
        unit_call_charge(0.01),
    ));
    assert_eq!(accumulator.retained_bytes_for_tests(), charged);

    // ... and a budget of two identities admits exactly two same-sized ones.
    let budgeted = SnapshotAccumulator::with_limits(100, charged * 2);
    let mut admitted = 0;
    for index in 0..10 {
        let consumer = format!("{}{index}", "c".repeat(399));
        if budgeted.record_accumulated_for_test(
            "ferrum",
            &consumer,
            "proxy",
            "Proxy",
            200,
            "http",
            unit_call_charge(0.01),
        ) {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, 2,
        "the byte budget must bind on the honestly charged identity size"
    );
    assert!(budgeted.retained_bytes_for_tests() <= charged * 2);
}

/// A same-identity refresh is the hot snapshot path: it must accumulate in
/// place without charging or publishing a second identity.
#[test]
fn snapshot_same_identity_refresh_accumulates_without_new_admission() {
    let accumulator = SnapshotAccumulator::with_limits(4, 16 * 1024 * 1024);
    let record = || {
        accumulator.record_accumulated_for_test(
            "ferrum",
            "consumer-hot",
            "proxy",
            "Proxy",
            200,
            "http",
            unit_call_charge(0.01),
        )
    };
    assert!(record());
    let charged = accumulator.retained_bytes_for_tests();
    for _ in 0..16 {
        assert!(record());
    }
    assert_eq!(accumulator.entry_count(), 1);
    assert_eq!(accumulator.retained_bytes_for_tests(), charged);
    assert_eq!(accumulator.total_call_count_for_tests(), 17);
}

/// Issue #7110: an unavailable plugin HTTP client (a failed CRL-generation
/// rebuild, retried on the next call) is a local, transient condition. It must
/// classify as `Retryable` — never `Permanent`, which spool replay treats as a
/// destination rejection and dead-letters every row ClickHouse never saw — and
/// it must be counted as a failed attempt. Inducing a failed CRL rebuild needs
/// a live CRL rotation, so the classification is pinned over the source.
#[test]
fn unavailable_http_client_is_a_counted_retryable_delivery_outcome() {
    let source = include_str!("../../../src/plugins/api_chargeback_sink.rs");
    let start = source
        .find("async fn post_json_each_row_bytes(")
        .expect("post_json_each_row_bytes exists");
    let end = start
        + source[start..]
            .find("cfg.http.execute(")
            .expect("post_json_each_row_bytes sends through cfg.http.execute");
    let preamble = &source[start..end];
    assert!(
        preamble.contains("client.get()") && preamble.contains("client.current()"),
        "both client families must be resolved before the request is built"
    );
    assert!(
        !preamble.contains("DeliveryOutcome::Permanent"),
        "an unavailable client must not classify as a permanent rejection"
    );
    assert!(
        preamble.contains("record_failure(FailureReason::Tls")
            && preamble.contains("DeliveryOutcome::Retryable { message }"),
        "an unavailable client must be counted and returned as retryable"
    );
}

/// Issue #7112: in snapshot mode an HTTP charge refused by the accumulator's
/// cardinality bound is spooled as an immediate overflow row. That row must
/// carry the same normalized `grpc_status` the accumulator keys on (see
/// `grpc_snapshot_bounds_non_standard_terminal_status_cardinality`), or one
/// request class appears under two values exactly when the accumulator is
/// under pressure. Driving a live snapshot lifecycle to its cardinality bound
/// is out of reach of a unit test, so both producers are pinned to the one
/// shared normalization over the source.
#[test]
fn snapshot_overflow_rows_use_the_accumulator_grpc_status_normalization() {
    let source = include_str!("../../../src/plugins/api_chargeback_sink.rs");
    let arm = source
        .find("SnapshotRecordOutcome::OverflowImmediate => {")
        .expect("snapshot overflow arm exists");
    let arm_end = arm
        + source[arm..]
            .find("self.enqueue(event_from_http_summary(")
            .expect("the immediate-export path follows the snapshot arm");
    let arm_body = &source[arm..arm_end];
    assert!(
        arm_body.contains("snapshot_http_outcome(outcome)"),
        "the overflow row must be built from the snapshot-normalized outcome"
    );
    assert!(
        source.contains("grpc_status: snapshot_http_outcome(outcome).grpc_status,"),
        "the accumulator identity must use the same normalization"
    );
}

/// Issue #7122: the billing spool's fault injection and its process-global
/// spool hooks are compiled only with the never-shipped `test-support` cargo
/// feature, which test builds get from the crate's self dev-dependency. This
/// suite compiling and running the faulted constructors above proves the
/// feature is on here; this pins that the production build cannot reach them.
#[test]
fn spool_fault_injection_and_hooks_exist_only_with_test_support() {
    let manifest = include_str!("../../../Cargo.toml");
    assert!(
        manifest.contains("\ntest-support = []\n"),
        "Cargo.toml must declare the empty `test-support` feature"
    );
    assert!(
        manifest.contains("\ndefault = [\"crypto-ring\"]\n"),
        "`test-support` must never be a default feature"
    );
    let dev_dependencies = manifest
        .split("\n[dev-dependencies]\n")
        .nth(1)
        .expect("Cargo.toml has [dev-dependencies]");
    let dev_dependencies = &dev_dependencies[..dev_dependencies
        .find("\n[")
        .unwrap_or(dev_dependencies.len())];
    assert!(
        dev_dependencies.contains(
            "\nferrum-edge = { path = \".\", default-features = false, features = [\"test-support\"] }\n"
        ),
        "test builds must enable `test-support` through a self dev-dependency that leaves the \
         crypto backend to the command line (a FIPS test build must not pull `crypto-ring` back in)"
    );
    let normal_dependencies = manifest
        .split("\n[dependencies]\n")
        .nth(1)
        .expect("Cargo.toml has [dependencies]");
    let normal_dependencies = &normal_dependencies[..normal_dependencies
        .find("\n[")
        .unwrap_or(normal_dependencies.len())];
    assert!(
        !normal_dependencies.contains("test-support"),
        "no normal dependency edge may enable `test-support`"
    );

    let source = include_str!("../../../src/plugins/api_chargeback_sink.rs");
    let gated = "#[cfg(feature = \"test-support\")]";
    for item in [
        "pub enum SpoolFsFault {",
        "fn with_fault(fault: SpoolFsFault) -> Self {",
        "fn fail_sync_spool_file(",
        "fn fail_rename_spool_file(",
        "fn fail_open_spool_dir(",
        "fn fail_sync_spool_dir(",
        "fn republish_final_path_as_peer(",
        "pub const PEER_REPUBLISH_MARKER",
        "pub fn for_tests_with_owner_and_faults(",
        "pub fn for_tests_with_owner_faults_and_ages(",
        "pub fn for_tests_with_owner_faults_ages_and_ceiling(",
        "pub fn write_private_file_atomically_with_fault_for_tests(",
        "pub async fn probe_shared_spool_batch_clone_for_tests(",
        "fn spool_write_hook_slot()",
        "pub fn set_spool_write_hook_for_tests(",
        "fn spool_walk_hook_slot()",
        "pub fn set_spool_walk_hook_for_tests(",
        "fn spool_replay_hook_slot()",
        "pub fn set_spool_replay_hook_for_tests(",
    ] {
        let at = source
            .find(item)
            .unwrap_or_else(|| panic!("`{item}` must exist in api_chargeback_sink.rs"));
        // The item's own attribute/doc block: the contiguous `#[...]` and `//`
        // lines directly above it.
        let line_start = source[..at].rfind('\n').map_or(0, |newline| newline + 1);
        let attributes: Vec<&str> = source[..line_start]
            .lines()
            .rev()
            .map(str::trim_start)
            .take_while(|line| line.starts_with("#[") || line.starts_with("//"))
            .collect();
        assert!(
            attributes.contains(&gated),
            "`{item}` must be compiled only with the `test-support` feature (#7122)"
        );
    }
    for kind in ["write", "walk", "replay"] {
        let stub = format!(
            "#[cfg(not(feature = \"test-support\"))]\n#[inline(always)]\nfn snapshot_spool_{kind}_hook_for_tests()"
        );
        let at = source
            .find(&stub)
            .unwrap_or_else(|| panic!("the production `{kind}` hook snapshot stub must exist"));
        let body = &source[at..];
        let body = &body[..body.find("\n}\n").expect("stub body ends")];
        assert!(
            body.contains("    None") && !body.contains("lock()"),
            "without `test-support` the `{kind}` hook snapshot must be a constant None that \
             takes no lock"
        );
    }
}

// --- GHSA-q9vj-rf66-3j58: `consumer_id` is the principal, not its display string ---

const PROVIDER_A_AUTHORITY: [u8; 32] = [0xa1; 32];
const PROVIDER_B_AUTHORITY: [u8; 32] = [0xb2; 32];

fn external_alice_consumer_id(authority: [u8; 32]) -> String {
    format!("external:jwks_auth:{}:alice", hex::encode(authority))
}

/// The billable summaries of a mapped Consumer `alice` and of unmapped
/// `jwks_auth` principals `alice` from two providers, each stamped from a
/// context committed through the authentication boundary exactly as the
/// production summary builders stamp it.
fn alice_principal_summaries() -> [TransactionSummary; 3] {
    let consumer = super::plugin_utils::consumer_context("alice");
    let mut provider_a = super::plugin_utils::create_test_context();
    super::plugin_utils::commit_external_identity_with_authority(
        &mut provider_a,
        "alice",
        "jwks_auth",
        Some(PROVIDER_A_AUTHORITY),
    );
    let mut provider_b = super::plugin_utils::create_test_context();
    super::plugin_utils::commit_external_identity_with_authority(
        &mut provider_b,
        "alice",
        "jwks_auth",
        Some(PROVIDER_B_AUTHORITY),
    );
    [&consumer, &provider_a, &provider_b].map(|ctx| {
        let mut summary = billable_summary("principal-row");
        summary.consumer_username = ctx.effective_identity().map(str::to_owned);
        summary.principal_origin = ctx.principal_origin();
        assert_eq!(summary.consumer_username.as_deref(), Some("alice"));
        summary
    })
}

fn expected_alice_consumer_ids() -> std::collections::BTreeSet<String> {
    std::collections::BTreeSet::from([
        "alice".to_string(),
        external_alice_consumer_id(PROVIDER_A_AUTHORITY),
        external_alice_consumer_id(PROVIDER_B_AUTHORITY),
    ])
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn per_event_exports_bill_consumer_and_two_jwks_providers_to_three_consumer_ids() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let mut config = valid_config(temp.path());
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    plugin.start_background_tasks().expect("chargeback start");
    plugin.commit_background_tasks();

    for summary in alice_principal_summaries() {
        plugin.log(&summary).await;
    }

    let requests = wait_for_requests(&server, 3).await;
    let consumer_ids: std::collections::BTreeSet<String> = requests
        .iter()
        .flat_map(|request| {
            String::from_utf8(request.body.clone())
                .expect("JSONEachRow body is UTF-8")
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| {
                    let row: Value = serde_json::from_str(line).expect("charge event row");
                    row["consumer_id"]
                        .as_str()
                        .expect("consumer_id string")
                        .to_string()
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        consumer_ids,
        expected_alice_consumer_ids(),
        "a mapped Consumer and each provider's principal must export disjoint consumer_ids"
    );
}

/// Rows exported to a test-owned ClickHouse mock, deduplicated by `event_id`
/// (the snapshot hand-off and a later spool replay deliver the same event).
fn exported_rows_by_event_id(requests: &[Request]) -> std::collections::BTreeMap<String, Value> {
    let mut rows = std::collections::BTreeMap::new();
    for request in requests {
        let body = String::from_utf8(request.body.clone()).expect("JSONEachRow body is UTF-8");
        for line in body.lines().filter(|line| !line.trim().is_empty()) {
            let row: Value = serde_json::from_str(line).expect("charge event row");
            let event_id = row["event_id"].as_str().expect("event_id").to_string();
            rows.insert(event_id, row);
        }
    }
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn snapshot_rows_bill_consumer_and_two_jwks_providers_to_three_consumer_ids() {
    use ferrum_edge::_test_support::api_chargeback_sink_emit_snapshot_tick_for_test;

    // Verified through a test-owned ClickHouse mock rather than the spool
    // directory, which the replay worker may claim (rename) at any time.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let spool_dir = temp.path().join("principal-snapshot-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let mut config = valid_config(&spool_dir);
    config["mode"] = json!("snapshot");
    config["clickhouse"]["url"] = json!(server.uri());
    config["batch"]["size"] = json!(1);
    config["batch"]["flush_interval_ms"] = json!(50);
    config["snapshot"] = json!({
        "interval_secs": 3600,
        "cleanup_interval_secs": 3600,
        "stale_entry_ttl_secs": 7200
    });
    let plugin = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
        .expect("construct snapshot sink");
    plugin
        .start_background_tasks()
        .expect("start snapshot sink");
    plugin.commit_background_tasks();

    let [consumer, provider_a, provider_b] = alice_principal_summaries();
    plugin.log(&consumer).await;
    for _ in 0..2 {
        plugin.log(&provider_a).await;
    }
    for _ in 0..3 {
        plugin.log(&provider_b).await;
    }

    assert_eq!(
        api_chargeback_sink_emit_snapshot_tick_for_test(&plugin),
        Some(Ok(3)),
        "three principals must accumulate into three snapshot identities"
    );

    let mut rows = std::collections::BTreeMap::new();
    for _ in 0..400 {
        rows = exported_rows_by_event_id(&server.received_requests().await.unwrap_or_default());
        if rows.len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(rows.len(), 3, "exactly three snapshot rows: {rows:?}");
    let mut calls_by_consumer = std::collections::BTreeMap::new();
    for row in rows.values() {
        assert!(
            row["snapshot_id"].as_str().is_some_and(|id| !id.is_empty()),
            "a snapshot delta carries its snapshot_id: {row}"
        );
        calls_by_consumer.insert(
            row["consumer_id"]
                .as_str()
                .expect("consumer_id")
                .to_string(),
            row["call_count"].as_u64().expect("call_count"),
        );
    }
    assert_eq!(
        calls_by_consumer,
        std::collections::BTreeMap::from([
            ("alice".to_string(), 1),
            (external_alice_consumer_id(PROVIDER_A_AUTHORITY), 2),
            (external_alice_consumer_id(PROVIDER_B_AUTHORITY), 3),
        ])
    );
    drop(plugin);
}

/// Issue #7660: a `spool.dir` with a leading `.` or any `..` component can
/// never pass the run-time managed-path containment check, so cold validation
/// refuses it with a message that names the problem. Absolute and plain
/// relative paths stay accepted.
#[test]
fn spool_dir_with_dot_components_is_refused_at_validation() {
    for dir in [
        "./spool",
        "../spool",
        "spool/../other",
        "/var/spool/../tmp/spool",
    ] {
        let mut config = valid_config(Path::new("unused"));
        config["spool"]["dir"] = json!(dir);
        let error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("{dir:?} must be refused at validation"));
        assert!(
            error.contains(
                "`spool.dir` must not start with a `.` component or contain a `..` component"
            ),
            "{dir:?}: {error}"
        );
    }
    for dir in ["spool", "nested/spool", "/var/lib/ferrum/spool"] {
        let mut config = valid_config(Path::new("unused"));
        config["spool"]["dir"] = json!(dir);
        assert!(
            ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").is_ok(),
            "{dir:?} must stay accepted"
        );
    }
}

/// Issue #7660: a query string in `clickhouse.url` is replaced by the sink's
/// own INSERT parameters. It stays accepted for compatibility but warns,
/// without logging the query (it can carry credentials).
#[test]
fn clickhouse_url_query_string_is_ignored_with_a_warning() {
    let mut config = valid_config(Path::new("unused"));
    config["clickhouse"]["url"] =
        json!("http://localhost:8123/?async_insert=1&custom_setting=SECRETVALUE");
    let (logs, guard) = super::plugin_utils::capture_logs();
    let built = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum");
    drop(guard);
    assert!(built.is_ok(), "{:?}", built.err());
    let logs = logs.contents();
    assert!(
        logs.contains("`clickhouse.url` are ignored")
            && logs.contains("clickhouse.insert_query_params"),
        "{logs}"
    );
    assert!(!logs.contains("SECRETVALUE"), "{logs}");

    let parsed: ApiChargebackSinkConfig = serde_json::from_value(config.clone()).unwrap();
    let insert_url = clickhouse_insert_url_for_tests(&parsed).unwrap();
    assert!(!insert_url.contains("custom_setting"), "{insert_url}");

    // A URL without a query does not warn.
    let config = valid_config(Path::new("unused"));
    let (logs, guard) = super::plugin_utils::capture_logs();
    ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum").unwrap();
    drop(guard);
    assert!(!logs.contents().contains("are ignored"));
}
