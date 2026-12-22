//! Tests for api_chargeback plugin

use ferrum_edge::PluginCache;
use ferrum_edge::config::types::{GatewayConfig, PluginConfig, Proxy};
use ferrum_edge::plugins::api_chargeback::{
    ApiChargeback, ChargebackRegistry, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_RETAINED_BYTES,
    InstanceScope, OVERFLOW_CONSUMER_SENTINEL, ProtocolFamily, empty_charges_json,
    empty_charges_prometheus, global_registry, try_global_registry,
};
use ferrum_edge::plugins::chargeback::pricing::{
    MAX_UNIT_PRICE, checked_add_charge, checked_mul_quantity,
};
use ferrum_edge::plugins::{
    ALL_PROTOCOLS, Direction, DisconnectCause, Plugin, StreamTransactionSummary,
    TransactionSummary, WsDisconnectContext,
};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Registry budgets used by tests that only care about the other tunables.
const TEST_MAX_ENTRIES: usize = DEFAULT_MAX_ENTRIES;
const TEST_MAX_BYTES: usize = DEFAULT_MAX_RETAINED_BYTES;

/// Default per-instance scope used by registry tests (USD / "ferrum").
fn scope() -> InstanceScope {
    InstanceScope::new("USD", "ferrum")
}

/// Build an instance scope with an explicit currency + namespace.
fn scope_for(currency: &str, namespace: &str) -> InstanceScope {
    InstanceScope::new(currency, namespace)
}

fn active_proxy_names(
    namespace: &str,
    proxy_id: &str,
    proxy_name: &str,
) -> HashMap<String, HashMap<String, String>> {
    HashMap::from([(
        namespace.to_string(),
        HashMap::from([(proxy_id.to_string(), proxy_name.to_string())]),
    )])
}

fn make_summary(
    proxy_id: &str,
    proxy_name: &str,
    consumer: Option<&str>,
    status: u16,
) -> TransactionSummary {
    TransactionSummary {
        // Terminal-log trigger carrier: stamped centrally by
        // `log_with_mirror` from the authoritative RequestContext.
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        timestamp_received: "2025-01-01T00:00:00Z".to_string(),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: consumer.map(|c| c.to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        auth_method: None,
        http_method: "GET".to_string(),
        request_path: "/test".to_string(),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some(proxy_name.to_string()),
        backend_target: Some("http://localhost:3000".to_string()),
        backend_resolved_ip: None,
        response_status_code: status,
        latency_total_ms: 50.0,
        latency_gateway_processing_ms: 5.0,
        latency_backend_ttfb_ms: 45.0,
        latency_backend_total_ms: 40.0,
        latency_plugin_execution_ms: 2.0,
        latency_plugin_external_io_ms: 0.0,
        latency_gateway_overhead_ms: 3.0,
        request_user_agent: Some("test-agent".to_string()),
        response_streamed: false,
        client_disconnected: false,
        error_class: None,
        body_error_class: None,
        body_completed: false,
        response_delivery: Default::default(),
        bytes_sent: 0,
        bytes_received: 0,
        grpc_request_messages: 0,
        grpc_response_messages: 0,
        mirror: false,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
        ai_usage_export: None,
        proxy_lifecycle_generation: None,
    }
}

fn make_summary_with_bytes(
    proxy_id: &str,
    proxy_name: &str,
    consumer: Option<&str>,
    status: u16,
    bytes_sent: u64,
    bytes_received: u64,
) -> TransactionSummary {
    let mut summary = make_summary(proxy_id, proxy_name, consumer, status);
    summary.bytes_sent = bytes_sent;
    summary.bytes_received = bytes_received;
    summary
}

fn make_grpc_summary(
    proxy_id: &str,
    consumer: &str,
    grpc_status: Option<&str>,
) -> TransactionSummary {
    let mut summary = make_summary(proxy_id, "gRPC API", Some(consumer), 200);
    summary
        .metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    if let Some(status) = grpc_status {
        summary
            .metadata
            .insert("grpc_status".to_string(), status.to_string());
    }
    summary
}

fn make_stream_summary(
    proxy_id: &str,
    proxy_name: &str,
    consumer: Option<&str>,
    protocol: &str,
    bytes_sent: u64,
    bytes_received: u64,
) -> StreamTransactionSummary {
    StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        proxy_id: proxy_id.to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some(proxy_name.to_string()),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: consumer.map(|c| c.to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        auth_method: None,
        backend_target: "127.0.0.1:9000".to_string(),
        backend_resolved_ip: None,
        protocol: protocol.to_string(),
        listen_port: 5000,
        duration_ms: 1234.0,
        bytes_sent,
        bytes_received,
        connection_error: None,
        error_class: None,
        disconnect_direction: Some(Direction::ClientToBackend),
        disconnect_cause: Some(DisconnectCause::GracefulShutdown),
        timestamp_connected: "2025-01-01T00:00:00Z".to_string(),
        timestamp_disconnected: "2025-01-01T00:00:01Z".to_string(),
        sni_hostname: None,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
    }
}

/// Build the same key format used by the registry internally.
fn make_key(
    consumer: &str,
    proxy_id: &str,
    status_code: u16,
    protocol_family: ProtocolFamily,
) -> String {
    make_key_with_prices(
        consumer,
        proxy_id,
        status_code,
        protocol_family,
        0.0,
        0.0,
        0.0,
    )
}

fn make_key_with_prices(
    consumer: &str,
    proxy_id: &str,
    status_code: u16,
    protocol_family: ProtocolFamily,
    call_price: f64,
    bw_price_sent: f64,
    bw_price_received: f64,
) -> String {
    let scope = scope();
    let protocol_family = match protocol_family {
        ProtocolFamily::Http => "http",
        ProtocolFamily::Stream => "stream",
    };
    format!(
        "{}.{}.{}.{}|{}|{}|{}|{}|{}|{}|{:016x}|{:016x}|{:016x}",
        consumer.len(),
        scope.namespace.len(),
        proxy_id.len(),
        scope.currency.len(),
        consumer,
        scope.namespace,
        proxy_id,
        status_code,
        protocol_family,
        scope.currency,
        call_price.to_bits(),
        bw_price_sent.to_bits(),
        bw_price_received.to_bits()
    )
}

// --- Plugin config validation tests ---

#[test]
fn test_valid_config() {
    let config = json!({
        "currency": "EUR",
        "pricing_tiers": [
            {
                "status_codes": [200, 201],
                "price_per_call": 0.00001
            }
        ]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    assert_eq!(plugin.name(), "api_chargeback");
    assert_eq!(plugin.priority(), 9350);
    // Now supports all protocols so it sees stream summaries via on_stream_disconnect.
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
}

#[test]
fn test_invalid_config_shapes_rejected() {
    let cases = [
        json!(null),
        json!({"currency": 100, "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"currency": "  ", "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"render_cache_ttl_seconds": "5", "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"stale_entry_ttl_seconds": false, "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"cache_invalidation_min_age_ms": [], "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"cleanup_interval_seconds": "300", "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]}),
        json!({"pricing_tiers": [42]}),
    ];

    for config in cases {
        assert!(
            ApiChargeback::new(&config, "ferrum").is_err(),
            "expected invalid config to be rejected: {config}"
        );
    }
}

#[test]
fn test_pricing_constructor_diagnostics_render_without_document_content() {
    use ferrum_edge::plugins::PluginHttpClient;
    use ferrum_edge::plugins::api_chargeback_sink::ApiChargebackSink;
    use ferrum_edge::startup::render_startup_error;

    let hostile = "'UNREGISTERED\"\\\n`billing-key`";
    let cases = [
        (
            json!({"bandwidth_pricing": {(hostile): true}}),
            "`bandwidth_pricing`",
            "unknown configuration key(s)",
        ),
        (
            json!({"stream_connection_pricing": {(hostile): 918273641}}),
            "`stream_connection_pricing`",
            "unknown configuration key(s)",
        ),
        (
            json!({"pricing_tiers": [hostile]}),
            "`pricing_tiers[0]`",
            "must be an object",
        ),
        (
            json!({"pricing_tiers": [{"status_codes": [hostile], "price_per_call": 0.01}]}),
            "`pricing_tiers[0].status_codes`",
            "non-integer value",
        ),
        (
            json!({"pricing_tiers": [{"status_codes": [918273641], "price_per_call": 0.01}]}),
            "`pricing_tiers[0].status_codes`",
            "invalid HTTP status code",
        ),
        (
            json!({"pricing_tiers": [{"status_codes": [299, 299], "price_per_call": 0.01}]}),
            "`pricing_tiers[0].status_codes`",
            "appears in multiple pricing tiers",
        ),
        (
            json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": true}]}),
            "`pricing_tiers[0].price_per_call`",
            "must be a number",
        ),
        (
            json!({"bandwidth_pricing": {"price_per_byte_sent": -918273641}}),
            "`bandwidth_pricing.price_per_byte_sent`",
            "finite non-negative number",
        ),
        (
            json!({"bandwidth_pricing": {"price_per_byte_received": hostile}}),
            "`bandwidth_pricing.price_per_byte_received`",
            "must be a number",
        ),
        (
            json!({"stream_connection_pricing": {"price_per_connection": false}}),
            "`stream_connection_pricing.price_per_connection`",
            "must be a number",
        ),
        (
            json!({"pricing_tiers": [{"unknown_billing_key": true}]}),
            "`pricing_tiers[0]`",
            "unknown configuration key",
        ),
    ];

    for (mut config, field, reason) in cases {
        let report_error = ApiChargeback::new(&config, "ferrum")
            .err()
            .expect("report constructor must reject invalid pricing");
        config["clickhouse"] = json!({"url": "http://localhost:8123"});
        config["spool"] = json!({"enabled": false});
        let sink_error = ApiChargebackSink::new(&config, PluginHttpClient::default(), "ferrum")
            .err()
            .expect("sink constructor must reject the same invalid pricing");
        for error in [report_error, sink_error] {
            let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
            assert!(rendered.contains(field), "{rendered}");
            assert!(rendered.contains(reason), "{rendered}");
            for withheld in [
                "UNREGISTERED",
                "billing-key",
                "unknown_billing_key",
                "918273641",
                "299",
                "true",
                "false",
            ] {
                assert!(!rendered.contains(withheld), "{rendered}");
            }
        }
    }
}

#[test]
fn test_report_constructor_diagnostics_keep_schema_fields() {
    use ferrum_edge::startup::render_startup_error;

    for (config, field, reason) in [
        (json!(918273641), "`config`", "must be an object"),
        (
            json!({"currency": 918273641}),
            "`currency`",
            "must be a string",
        ),
        (
            json!({"max_entries": "'UNREGISTERED\"\\"}),
            "`max_entries`",
            "must be an unsigned integer",
        ),
        (
            json!({"max_retained_bytes": false}),
            "`max_retained_bytes`",
            "must be an unsigned integer",
        ),
        (
            json!({"unknown_billing_key": true}),
            "`config`",
            "unknown configuration key",
        ),
    ] {
        let error = ApiChargeback::new(&config, "ferrum").err().unwrap();
        let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in [
            "UNREGISTERED",
            "unknown_billing_key",
            "918273641",
            "false",
            "true",
        ] {
            assert!(!rendered.contains(withheld), "{rendered}");
        }
    }
}

#[test]
fn test_missing_all_pricing_blocks_rejected() {
    // No pricing_tiers, no bandwidth_pricing, no stream_connection_pricing.
    let config = json!({ "currency": "USD" });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("at least one"));
}

#[test]
fn test_empty_pricing_tiers() {
    let config = json!({ "pricing_tiers": [] });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("at least one"));
}

#[test]
fn test_missing_status_codes_in_tier() {
    let config = json!({
        "pricing_tiers": [{ "price_per_call": 0.001 }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("status_codes"));
}

#[test]
fn test_missing_price_in_tier() {
    let config = json!({
        "pricing_tiers": [{ "status_codes": [200] }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("price_per_call"));
}

#[test]
fn test_negative_price_rejected() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": -0.001
        }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("non-negative"));
}

#[test]
fn test_extreme_tunables_do_not_overflow() {
    let config = json!({
        "render_cache_ttl_seconds": u64::MAX,
        "stale_entry_ttl_seconds": u64::MAX,
        "cache_invalidation_min_age_ms": u64::MAX,
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": 0.001
        }]
    });

    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    assert_eq!(plugin.name(), "api_chargeback");
}

#[test]
fn test_duplicate_status_code_across_tiers() {
    let config = json!({
        "pricing_tiers": [
            { "status_codes": [200], "price_per_call": 0.001 },
            { "status_codes": [200, 201], "price_per_call": 0.002 }
        ]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("200"));
    assert!(err.contains("multiple pricing tiers"));
}

#[test]
fn test_empty_status_codes_in_tier() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [],
            "price_per_call": 0.001
        }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("must not be empty"));
}

#[test]
fn test_status_code_out_of_range() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [70000],
            "price_per_call": 0.001
        }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("invalid HTTP status code"));
}

#[test]
fn test_status_code_below_100_rejected() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [99],
            "price_per_call": 0.001
        }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("invalid HTTP status code"));
}

#[test]
fn test_default_currency_is_usd() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": 0.00001
        }]
    });
    // Plugin creation succeeds with default currency
    ApiChargeback::new(&config, "ferrum").unwrap();
}

// --- Bandwidth / stream config validation ---

#[tokio::test]
async fn test_bandwidth_only_config_records_bytes() {
    let config = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.0000001,
            "price_per_byte_received": 0.0000002
        }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let summary = make_summary_with_bytes(
        "bw-only-proxy",
        "API",
        Some("bw-only-user"),
        404,
        1_000_000,
        2_000_000,
    );
    plugin.log(&summary).await;
    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "bw-only-user",
            "bw-only-proxy",
            404,
            ProtocolFamily::Http,
            0.0,
            0.0000001,
            0.0000002,
        ))
        .expect("bandwidth-only entry recorded");
    assert!((entry.bandwidth_charge_sent().unwrap() - 0.1).abs() < 1e-10);
    assert!((entry.bandwidth_charge_received().unwrap() - 0.4).abs() < 1e-10);
}

#[tokio::test]
async fn test_stream_only_config_charges_connection() {
    let config = json!({
        "stream_connection_pricing": { "price_per_connection": 0.0005 }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let summary = make_stream_summary(
        "stream-only-proxy",
        "TCP API",
        Some("stream-only-user"),
        "tcp",
        0,
        0,
    );
    plugin.on_stream_disconnect(&summary).await;
    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "stream-only-user",
            "stream-only-proxy",
            0,
            ProtocolFamily::Stream,
            0.0005,
            0.0,
            0.0,
        ))
        .expect("stream-only entry recorded");
    assert_eq!(entry.protocol_family, ProtocolFamily::Stream);
    assert!((entry.call_charge().unwrap() - 0.0005).abs() < 1e-12);
}

#[test]
fn test_bandwidth_pricing_rejects_unknown_key() {
    let config = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.001,
            "unexpected": true
        }
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("unknown configuration key"));
}

/// GHSA-8478: misspelled top-level pricing dimensions and unknown
/// `pricing_tiers[]` keys must fail both OpenAPI draft 2020-12 validation and
/// runtime construction — never silently bill at zero.
#[test]
fn test_unknown_keys_rejected_by_schema_and_runtime() {
    use ferrum_edge::plugins::api_chargeback::API_CHARGEBACK_CONFIG_KEYS;
    use ferrum_edge::plugins::create_plugin;
    use serde_json::Value as JsonValue;

    let spec: JsonValue =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/ApiChargebackConfig",
        "components": spec["components"].clone()
    });
    let validator = jsonschema::draft202012::options()
        .build(&schema)
        .expect("ApiChargebackConfig schema compiles");

    let accepted = [
        json!({
            "currency": "USD",
            "pricing_tiers": [
                { "status_codes": [200, 201], "price_per_call": 0.00001 }
            ]
        }),
        json!({
            "bandwidth_pricing": {
                "price_per_byte_sent": 0.0000001,
                "price_per_byte_received": 0.0000002
            }
        }),
        json!({
            "stream_connection_pricing": { "price_per_connection": 0.0005 }
        }),
        json!({
            "currency": "USD",
            "pricing_tiers": [
                { "status_codes": [200], "price_per_call": 0.001 }
            ],
            "bandwidth_pricing": {
                "price_per_byte_sent": 0.0000001
            },
            "stream_connection_pricing": {
                "price_per_connection": 0.0005
            },
            "render_cache_ttl_seconds": 5,
            "stale_entry_ttl_seconds": 3600,
            "cache_invalidation_min_age_ms": 500,
            "cleanup_interval_seconds": 300
        }),
    ];
    for config in &accepted {
        assert!(
            validator.validate(config).is_ok(),
            "config should be schema-valid: {config}"
        );
        assert!(
            ApiChargeback::new(config, "ferrum").is_ok(),
            "config should be runtime-valid via ApiChargeback::new: {config}"
        );
        assert!(
            create_plugin("api_chargeback", config).is_ok(),
            "config should be runtime-valid via create_plugin: {config}"
        );
    }

    // Advisory reproduction: valid HTTP tier + misspelled bandwidth key.
    let misspelled_top_level = json!({
        "pricing_tiers": [
            { "status_codes": [200], "price_per_call": 0.00001 }
        ],
        "bandwith_pricing": {
            "price_per_byte_sent": 0.0000001
        }
    });
    assert!(
        validator.validate(&misspelled_top_level).is_err(),
        "misspelled bandwith_pricing must be schema-invalid"
    );
    let runtime_err = ApiChargeback::new(&misspelled_top_level, "ferrum")
        .err()
        .expect("misspelled bandwith_pricing must be runtime-rejected");
    assert!(
        runtime_err.contains("bandwith_pricing")
            || runtime_err.contains("unknown configuration key"),
        "runtime error should name the unknown key: {runtime_err}"
    );
    assert!(
        create_plugin("api_chargeback", &misspelled_top_level).is_err(),
        "create_plugin must reject misspelled bandwith_pricing"
    );

    let unknown_tier_key = json!({
        "pricing_tiers": [
            {
                "status_codes": [200],
                "price_per_call": 0.00001,
                "price_per_requst": 0.001
            }
        ]
    });
    assert!(
        validator.validate(&unknown_tier_key).is_err(),
        "unknown pricing_tiers[] key must be schema-invalid"
    );
    let tier_err = ApiChargeback::new(&unknown_tier_key, "ferrum")
        .err()
        .expect("unknown pricing_tiers[] key must be runtime-rejected");
    assert!(
        tier_err.contains("pricing_tiers[0]")
            && (tier_err.contains("price_per_requst")
                || tier_err.contains("unknown configuration key")),
        "runtime error should name the tier path and unknown key: {tier_err}"
    );
    assert!(
        create_plugin("api_chargeback", &unknown_tier_key).is_err(),
        "create_plugin must reject unknown pricing_tiers[] keys"
    );

    assert_eq!(
        API_CHARGEBACK_CONFIG_KEYS,
        &[
            "currency",
            "schema",
            "schema_ref",
            "pricing_tiers",
            "bandwidth_pricing",
            "stream_connection_pricing",
            "render_cache_ttl_seconds",
            "stale_entry_ttl_seconds",
            "cache_invalidation_min_age_ms",
            "cleanup_interval_seconds",
            "max_entries",
            "max_retained_bytes",
        ]
    );
}

#[test]
fn test_bandwidth_pricing_rejects_negative() {
    let config = json!({
        "bandwidth_pricing": { "price_per_byte_sent": -0.001 }
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("non-negative"));
}

#[test]
fn test_stream_connection_pricing_requires_price() {
    let config = json!({ "stream_connection_pricing": {} });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(err.contains("price_per_connection"));
}

#[tokio::test]
async fn test_combined_pricing_applies_both_call_and_bandwidth_charges() {
    let config = json!({
        "currency": "USD",
        "pricing_tiers": [
            { "status_codes": [200], "price_per_call": 0.001 }
        ],
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.000001,
            "price_per_byte_received": 0.000002
        },
        "stream_connection_pricing": { "price_per_connection": 0.0005 }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let summary = make_summary_with_bytes(
        "combined-proxy",
        "API",
        Some("combined-user"),
        200,
        1_000,
        2_000,
    );
    plugin.log(&summary).await;
    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "combined-user",
            "combined-proxy",
            200,
            ProtocolFamily::Http,
            0.001,
            0.000001,
            0.000002,
        ))
        .expect("combined entry recorded");
    let call_charge = entry.call_charge().unwrap();
    let bw_sent = entry.bandwidth_charge_sent().unwrap();
    let bw_recv = entry.bandwidth_charge_received().unwrap();
    assert!((call_charge - 0.001).abs() < 1e-12);
    assert!((bw_sent - 0.001).abs() < 1e-12); // 1_000 * 0.000001
    assert!((bw_recv - 0.004).abs() < 1e-12); // 2_000 * 0.000002
}

#[tokio::test]
async fn test_global_plugin_qualifies_same_proxy_id_by_matched_namespace() {
    const CONSUMER: &str = "namespace-qualified-global-consumer-3094";
    const PROXY_ID: &str = "shared-global-proxy-3094";
    let plugin = ApiChargeback::new(
        &json!({
            "currency": "USD",
            "pricing_tiers": [
                { "status_codes": [200], "price_per_call": 1.0 }
            ]
        }),
        "plugin-owner",
    )
    .unwrap();
    let mut tenant_a = make_summary(PROXY_ID, "Tenant A API", Some(CONSUMER), 200);
    tenant_a.namespace = "tenant-a".to_string();
    let mut tenant_b = make_summary(PROXY_ID, "Tenant B API", Some(CONSUMER), 200);
    tenant_b.namespace = "tenant-b".to_string();

    plugin.log(&tenant_a).await;
    plugin.log(&tenant_b).await;

    let registry = global_registry();
    let namespace_labels: std::collections::HashSet<String> = registry
        .entries
        .iter()
        .filter(|entry| entry.consumer.as_ref() == CONSUMER && entry.proxy_id.as_ref() == PROXY_ID)
        .map(|entry| entry.namespace_label.to_string())
        .collect();
    assert_eq!(
        namespace_labels,
        std::collections::HashSet::from([
            InstanceScope::namespace_label_for("tenant-a"),
            InstanceScope::namespace_label_for("tenant-b"),
        ])
    );

    let rendered: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let proxy_rows = rendered["consumers"][CONSUMER]["proxies"]
        .as_object()
        .expect("consumer proxy rows");
    assert_eq!(proxy_rows.len(), 2);
    assert_eq!(
        proxy_rows
            .values()
            .filter_map(|row| row["namespace"].as_str())
            .collect::<std::collections::HashSet<_>>(),
        std::collections::HashSet::from(["tenant-a", "tenant-b"])
    );
}

// --- Registry tests ---

/// Text dimensions that contain `|` must not merge into one registry entry.
/// Consumer identities and currency labels may contain `|`, so without length
/// prefixes these two admitted inputs concatenate to the same key bytes.
#[test]
fn test_registry_keys_do_not_collide_across_pipe_bearing_names() {
    let registry = ChargebackRegistry::new();
    let cases = [
        ("a|ferrum|proxy-a|200|http|b", "c"),
        ("a", "b|ferrum|proxy-a|200|http|c"),
    ];
    for (consumer, currency) in cases {
        registry.record_http(
            &scope_for(currency, "ferrum"),
            consumer,
            "proxy-a",
            "My API",
            200,
            0.00001,
            0,
            0,
            0.0,
            0.0,
        );
    }
    assert_eq!(registry.entries.len(), 2);
    for (consumer, currency) in cases {
        let entry = registry
            .entries
            .iter()
            .find(|entry| &*entry.consumer == consumer)
            .expect("each consumer keeps its own entry");
        assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(&*entry.currency, currency);
    }
}

#[test]
fn test_registry_records_charge() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "My API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );

    let key = make_key_with_prices(
        "user-1",
        "proxy-a",
        200,
        ProtocolFamily::Http,
        0.00001,
        0.0,
        0.0,
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
    assert!((entry.call_charge().unwrap() - 0.00001).abs() < 1e-15);
    // Verify render metadata is stored correctly
    assert_eq!(&*entry.consumer, "user-1");
    assert_eq!(&*entry.proxy_id, "proxy-a");
    assert_eq!(&*entry.proxy_name, "My API");
    assert_eq!(entry.status_code, 200);
    assert_eq!(entry.protocol_family, ProtocolFamily::Http);
}

#[test]
fn test_registry_accumulates_charges() {
    let registry = ChargebackRegistry::new();
    for _ in 0..1000 {
        registry.record_http(
            &scope(),
            "user-1",
            "proxy-a",
            "My API",
            200,
            0.00001,
            0,
            0,
            0.0,
            0.0,
        );
    }

    let key = make_key_with_prices(
        "user-1",
        "proxy-a",
        200,
        ProtocolFamily::Http,
        0.00001,
        0.0,
        0.0,
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 1000);
    assert!((entry.call_charge().unwrap() - 0.01).abs() < 1e-10);
}

#[test]
fn test_registry_zero_alloc_hot_path() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );

    assert_eq!(registry.entries.len(), 1);
    let key = make_key_with_prices(
        "user-1",
        "proxy-a",
        200,
        ProtocolFamily::Http,
        0.001,
        0.0,
        0.0,
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 3);
}

#[test]
fn test_registry_separates_by_consumer() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope(),
        "user-2",
        "proxy-a",
        "API",
        200,
        0.002,
        0,
        0,
        0.0,
        0.0,
    );

    assert_eq!(registry.entries.len(), 2);
}

#[test]
fn test_registry_separates_by_status_code() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        201,
        0.002,
        0,
        0,
        0.0,
        0.0,
    );

    assert_eq!(registry.entries.len(), 2);
}

#[test]
fn test_registry_stale_eviction() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "user-1",
        "proxy-a",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );

    // Two delivered exports confirm the entry's counters were collected
    // (issue #5276); only then does idle age make it evictable.
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();

    // Evict with zero TTL should remove everything
    let evicted = registry.evict_stale(0);
    assert_eq!(evicted, 1);
    assert!(registry.entries.is_empty());
}

#[test]
fn test_registry_records_bandwidth_for_http() {
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "alice",
        "proxy-1",
        "API",
        200,
        0.0,
        1_000_000,
        2_000_000,
        0.0000001,
        0.0000002,
    );

    let key = make_key_with_prices(
        "alice",
        "proxy-1",
        200,
        ProtocolFamily::Http,
        0.0,
        0.0000001,
        0.0000002,
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 1_000_000);
    assert_eq!(
        entry.bytes_received_total.load(Ordering::Relaxed),
        2_000_000
    );
    assert!((entry.bandwidth_charge_sent().unwrap() - 0.1).abs() < 1e-10);
    assert!((entry.bandwidth_charge_received().unwrap() - 0.4).abs() < 1e-10);
}

#[test]
fn test_registry_records_stream_session() {
    let registry = ChargebackRegistry::new();
    registry.record_stream(
        &scope(),
        "alice",
        "stream-proxy",
        "TCP Edge",
        0.0005,
        500_000,
        750_000,
        0.0000001,
        0.0000002,
    );

    let key = make_key_with_prices(
        "alice",
        "stream-proxy",
        0,
        ProtocolFamily::Stream,
        0.0005,
        0.0000001,
        0.0000002,
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(entry.protocol_family, ProtocolFamily::Stream);
    assert_eq!(entry.status_code, 0);
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
    assert!((entry.call_charge().unwrap() - 0.0005).abs() < 1e-12);
    assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 500_000);
    assert_eq!(entry.bytes_received_total.load(Ordering::Relaxed), 750_000);
}

#[test]
fn test_registry_does_not_charge_bandwidth_when_price_zero() {
    // Bytes flow but no bandwidth pricing configured -> bytes accumulate,
    // bandwidth charges stay at zero.
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope(),
        "alice",
        "proxy",
        "API",
        200,
        0.0,
        1_000,
        2_000,
        0.0,
        0.0,
    );
    let entry = registry
        .entries
        .get(&make_key("alice", "proxy", 200, ProtocolFamily::Http))
        .unwrap();
    assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 1_000);
    assert_eq!(entry.bytes_received_total.load(Ordering::Relaxed), 2_000);
    assert_eq!(entry.bandwidth_charge_sent().unwrap(), 0.0);
    assert_eq!(entry.bandwidth_charge_received().unwrap(), 0.0);
}

// --- Prometheus render tests ---

#[test]
fn test_prometheus_render_empty() {
    let registry = ChargebackRegistry::new();
    let output = registry.render_prometheus_uncached().unwrap();
    assert!(output.contains("ferrum_api_chargeable_calls_total"));
    assert!(output.contains("ferrum_api_charges_total"));
    assert!(output.contains("ferrum_api_stream_connections_total"));
    assert!(output.contains("ferrum_api_bytes_sent_total"));
    assert!(output.contains("ferrum_api_bytes_received_total"));
    assert!(output.contains("ferrum_api_bandwidth_charges_total"));
}

#[test]
fn test_prometheus_render_with_data() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    registry.record_http(
        &s,
        "alice",
        "proxy-1",
        "Payments API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &s,
        "alice",
        "proxy-1",
        "Payments API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );

    let output = registry.render_prometheus_uncached().unwrap();
    assert!(output.contains("consumer=\"alice\""));
    assert!(output.contains("proxy_id=\"proxy-1\""));
    assert!(output.contains("proxy_name=\"Payments API\""));
    assert!(output.contains("status_code=\"200\""));
    // Should have 2 calls on the chargeable_calls_total line
    assert!(output.contains("ferrum_api_chargeable_calls_total{") && output.contains("} 2\n"));
    // Currency label on per-call charges
    assert!(output.contains("currency=\"USD\""));
}

#[test]
fn test_prometheus_render_emits_stream_metrics() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_stream(
        &scope(),
        "bob",
        "tcp-edge",
        "TCP Edge",
        0.0,
        1_024,
        2_048,
        0.000001,
        0.000002,
    );

    let output = registry.render_prometheus_uncached().unwrap();
    assert!(output.contains("ferrum_api_stream_connections_total{consumer=\"bob\""));
    assert!(output.contains("protocol_family=\"stream\""));
    // Stream entry must NOT emit ferrum_api_chargeable_calls_total rows (those are HTTP-only).
    assert!(!output.contains("ferrum_api_chargeable_calls_total{consumer=\"bob\""));
}

#[test]
fn test_prometheus_render_bandwidth_aggregates_across_status_codes() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    registry.record_http(
        &s, "charlie", "proxy-x", "API", 200, 0.0, 1_000, 10_000, 0.0000001, 0.0000002,
    );
    registry.record_http(
        &s, "charlie", "proxy-x", "API", 500, 0.0, 500, 5_000, 0.0000001, 0.0000002,
    );

    let output = registry.render_prometheus_uncached().unwrap();
    // One bytes_sent line per (consumer, proxy, family) — aggregated to 1500.
    let sent_count = output
        .lines()
        .filter(|l| {
            l.starts_with("ferrum_api_bytes_sent_total{") && l.contains("consumer=\"charlie\"")
        })
        .count();
    assert_eq!(sent_count, 1, "expected one aggregated bytes_sent row");
    assert!(output.contains("ferrum_api_bytes_sent_total{") && output.contains(" 1500\n"));
    assert!(output.contains("ferrum_api_bytes_received_total{") && output.contains(" 15000\n"));
}

// --- JSON render tests ---

#[test]
fn test_json_render_empty() {
    let registry = ChargebackRegistry::new();
    let output = registry.render_json_uncached().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert!(parsed["consumers"].as_object().unwrap().is_empty());
    assert_eq!(parsed["currency"], "USD");
}

#[tokio::test]
async fn test_cleanup_interval_reconfigures_across_reload_values() {
    let registry = Arc::new(ChargebackRegistry::new());

    registry.start_cleanup_task(60);
    assert_eq!(registry.cleanup_interval_seconds_for_test(), 60);

    registry.start_cleanup_task(0);
    assert_eq!(
        registry.cleanup_interval_seconds_for_test(),
        0,
        "reload must be able to disable an already-started cleanup task"
    );

    registry.start_cleanup_task(1);
    assert_eq!(
        registry.cleanup_interval_seconds_for_test(),
        1,
        "reload must be able to re-enable cleanup with a new interval"
    );
}

#[test]
fn test_json_render_with_data() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope_for("EUR", "ferrum");

    for _ in 0..100 {
        registry.record_http(
            &s,
            "bob",
            "proxy-2",
            "Orders API",
            200,
            0.00001,
            0,
            0,
            0.0,
            0.0,
        );
    }
    registry.record_http(
        &s,
        "bob",
        "proxy-2",
        "Orders API",
        201,
        0.00002,
        0,
        0,
        0.0,
        0.0,
    );

    let output = registry.render_json_uncached().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();

    assert_eq!(parsed["currency"], "EUR");

    let bob = &parsed["consumers"]["bob"];
    assert_eq!(bob["total_calls"], 101);

    let proxy = &bob["proxies"]["proxy-2"];
    assert_eq!(proxy["proxy_name"], "Orders API");
    assert_eq!(proxy["total_calls"], 101);
    assert_eq!(proxy["protocol_family"], "http");
    // Per-proxy currency reflects the recording instance (finding #24).
    assert_eq!(proxy["currency"], "EUR");

    let status_200 = &proxy["by_status"]["200"];
    assert_eq!(status_200["calls"], 100);
}

#[test]
fn test_json_render_includes_bandwidth() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope(),
        "alice",
        "proxy-1",
        "API",
        200,
        0.001,
        1_000,
        4_000,
        0.0000001,
        0.0000002,
    );

    let output = registry.render_json_uncached().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
    let bandwidth = &parsed["consumers"]["alice"]["proxies"]["proxy-1"]["bandwidth"];
    assert_eq!(bandwidth["bytes_sent"], 1_000);
    assert_eq!(bandwidth["bytes_received"], 4_000);
}

#[test]
fn test_json_render_includes_stream_section() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_stream(
        &scope(),
        "alice",
        "tcp-1",
        "TCP API",
        0.0005,
        2_048,
        8_192,
        0.0000001,
        0.0000002,
    );

    let output = registry.render_json_uncached().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
    let proxy = &parsed["consumers"]["alice"]["proxies"]["tcp-1"];
    assert_eq!(proxy["protocol_family"], "stream");
    assert_eq!(proxy["stream"]["connections"], 1);
    let connection_charges = proxy["stream"]["connection_charges"].as_f64().unwrap();
    assert!((connection_charges - 0.0005).abs() < 1e-12);
}

// --- Plugin log hook tests ---

#[tokio::test]
async fn test_log_charges_identified_consumer() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": 0.001
        }]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let summary = make_summary("proxy-1", "Test API", Some("alice"), 200);

    plugin.log(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let key = make_key_with_prices(
        "alice",
        "proxy-1",
        200,
        ProtocolFamily::Http,
        0.001,
        0.0,
        0.0,
    );
    assert!(registry.entries.contains_key(&key));
}

#[tokio::test]
async fn test_log_prices_final_grpc_status_as_effective_http_status() {
    let config = json!({
        "pricing_tiers": [
            {"status_codes": [200], "price_per_call": 0.001},
            {"status_codes": [403], "price_per_call": 0.007},
            {"status_codes": [500], "price_per_call": 0.008},
            {"status_codes": [503], "price_per_call": 0.009}
        ]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let registry = ferrum_edge::plugins::api_chargeback::global_registry();

    let cases = [
        (
            "grpc-billing-ok",
            "grpc-billing-ok-user",
            Some("0"),
            200,
            0.001,
        ),
        (
            "grpc-billing-denied",
            "grpc-billing-denied-user",
            Some("7"),
            403,
            0.007,
        ),
        (
            "grpc-billing-unavailable",
            "grpc-billing-unavailable-user",
            Some("14"),
            503,
            0.009,
        ),
        (
            "grpc-billing-missing",
            "grpc-billing-missing-user",
            None,
            500,
            0.008,
        ),
        (
            "grpc-billing-malformed",
            "grpc-billing-malformed-user",
            Some("invalid"),
            500,
            0.008,
        ),
    ];

    for (proxy_id, consumer, grpc_status, effective_status, price) in cases {
        plugin
            .log(&make_grpc_summary(proxy_id, consumer, grpc_status))
            .await;
        let key = make_key_with_prices(
            consumer,
            proxy_id,
            effective_status,
            ProtocolFamily::Http,
            price,
            0.0,
            0.0,
        );
        let entry = registry
            .entries
            .get(&key)
            .unwrap_or_else(|| panic!("missing effective gRPC billing entry {key}"));
        assert_eq!(entry.status_code, effective_status);
        assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
        assert!((entry.call_charge().unwrap() - price).abs() < 1e-12);
        drop(entry);
        assert!(
            effective_status == 200
                || !registry.entries.contains_key(&make_key_with_prices(
                    consumer,
                    proxy_id,
                    200,
                    ProtocolFamily::Http,
                    0.001,
                    0.0,
                    0.0,
                )),
            "non-OK gRPC status must not be charged in the HTTP 200 bucket"
        );
    }
}

#[tokio::test]
async fn test_log_skips_anonymous_traffic() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": 0.001
        }]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    // No consumer
    let summary = make_summary("proxy-1", "Test API", None, 200);
    plugin.log(&summary).await;

    // Empty consumer
    let summary2 = make_summary("proxy-1", "Test API", Some(""), 200);
    plugin.log(&summary2).await;

    // No crash, no charge recorded for anonymous traffic
}

#[tokio::test]
async fn test_log_skips_uncharged_status_codes() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": 0.001
        }]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    // 404 is not in the pricing tiers
    let summary = make_summary("proxy-uncharged", "Test API", Some("charlie"), 404);
    plugin.log(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let key = make_key("charlie", "proxy-uncharged", 404, ProtocolFamily::Http);
    assert!(!registry.entries.contains_key(&key));
}

#[tokio::test]
async fn test_log_records_bandwidth_even_when_status_is_uncharged() {
    // No status tier configured for this code, but bandwidth pricing applies →
    // we still want bandwidth bytes recorded so operators see usage data.
    let config = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }],
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.0000001,
            "price_per_byte_received": 0.0000002
        }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    let summary = make_summary_with_bytes("proxy-bw", "API", Some("derek"), 404, 1_024, 4_096);
    plugin.log(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let key = make_key_with_prices(
        "derek",
        "proxy-bw",
        404,
        ProtocolFamily::Http,
        0.0,
        0.0000001,
        0.0000002,
    );
    let entry = registry
        .entries
        .get(&key)
        .expect("bandwidth entry recorded");
    // 404 has no per-call price, so the per-call charge stays at zero.
    assert!(entry.call_charge().unwrap().abs() < 1e-15);
    assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 1_024);
    assert_eq!(entry.bytes_received_total.load(Ordering::Relaxed), 4_096);
}

#[tokio::test]
async fn test_on_stream_disconnect_records_bandwidth() {
    let config = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.0000001,
            "price_per_byte_received": 0.0000002
        },
        "stream_connection_pricing": { "price_per_connection": 0.001 }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    let summary = make_stream_summary(
        "tcp-edge-stream-test",
        "TCP Edge",
        Some("emma"),
        "tcp",
        10_000,
        20_000,
    );
    plugin.on_stream_disconnect(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let key = make_key_with_prices(
        "emma",
        "tcp-edge-stream-test",
        0,
        ProtocolFamily::Stream,
        0.001,
        0.0000001,
        0.0000002,
    );
    let entry = registry.entries.get(&key).expect("stream entry recorded");
    assert_eq!(entry.protocol_family, ProtocolFamily::Stream);
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
    assert!((entry.call_charge().unwrap() - 0.001).abs() < 1e-12);
    assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 10_000);
    assert_eq!(entry.bytes_received_total.load(Ordering::Relaxed), 20_000);
}

#[tokio::test]
async fn test_on_stream_disconnect_skips_anonymous() {
    let config = json!({
        "stream_connection_pricing": { "price_per_connection": 0.001 }
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    let summary = make_stream_summary("anon-stream-test", "TCP API", None, "tcp", 10_000, 20_000);
    plugin.on_stream_disconnect(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    assert!(
        !registry
            .entries
            .iter()
            .any(|e| &*e.value().proxy_id == "anon-stream-test")
    );
}

#[tokio::test]
async fn test_on_stream_disconnect_skips_when_only_per_call_pricing_set() {
    // Only HTTP per-call pricing configured. Stream disconnects must not
    // create stub entries — otherwise every TCP/UDP session would show up in
    // /charges output with zero charges, polluting billing pipelines.
    let config = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();

    let summary = make_stream_summary(
        "http-only-stream-test",
        "TCP API",
        Some("frank"),
        "tcp",
        10_000,
        20_000,
    );
    plugin.on_stream_disconnect(&summary).await;

    let registry = ferrum_edge::plugins::api_chargeback::global_registry();
    let key = make_key("frank", "http-only-stream-test", 0, ProtocolFamily::Stream);
    assert!(!registry.entries.contains_key(&key));
}

#[test]
fn test_multiple_pricing_tiers() {
    let config = json!({
        "pricing_tiers": [
            { "status_codes": [200, 201], "price_per_call": 0.00001 },
            { "status_codes": [301, 302], "price_per_call": 0.000005 }
        ]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    assert_eq!(plugin.name(), "api_chargeback");
}

#[test]
fn test_prometheus_render_namespace_present_for_default() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope_for("USD", "ferrum"),
        "alice",
        "proxy-1",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );

    let output = registry.render_prometheus_uncached().unwrap();
    assert!(output.contains(r#"namespace="ferrum""#));
    assert!(output.contains("consumer=\"alice\""));
}

#[test]
fn test_prometheus_render_namespace_present_for_non_default() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope_for("USD", "staging"),
        "bob",
        "proxy-2",
        "API",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );

    let output = registry.render_prometheus_uncached().unwrap();
    assert!(output.contains(r#"namespace="staging""#));
    assert!(output.contains("consumer=\"bob\""));
}

// --- Finding #24: per-instance currency/namespace scoping ---

/// Two plugin instances with different currencies AND namespaces record onto
/// the SAME shared registry. Each proxy's exported rows must carry the currency
/// and namespace of the instance that recorded them — NOT a single
/// last-writer-wins value (the pre-fix behavior, where `configure()` overwrote
/// one global currency/namespace_label for the whole process).
#[test]
fn test_per_instance_currency_and_namespace_not_last_writer_wins() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);

    // Instance A: USD / namespace "team-a", recording for proxy-a.
    let scope_a = scope_for("USD", "team-a");
    // Instance B: EUR / namespace "team-b", recording for proxy-b.
    let scope_b = scope_for("EUR", "team-b");

    registry.record_http(
        &scope_a, "alice", "proxy-a", "API A", 200, 1.0, 0, 0, 0.0, 0.0,
    );
    // B is constructed/records LAST — under the old last-writer-wins design its
    // currency/namespace would have clobbered A's on the shared registry.
    registry.record_http(
        &scope_b, "alice", "proxy-b", "API B", 200, 2.0, 0, 0, 0.0, 0.0,
    );

    // Prometheus: each proxy keeps its own currency + namespace label.
    let prom = registry.render_prometheus_uncached().unwrap();
    assert!(
        prom.lines().any(|l| l.contains("proxy_id=\"proxy-a\"")
            && l.contains("currency=\"USD\"")
            && l.contains(r#"namespace="team-a""#)),
        "proxy-a must render under USD/team-a\n{prom}"
    );
    assert!(
        prom.lines().any(|l| l.contains("proxy_id=\"proxy-b\"")
            && l.contains("currency=\"EUR\"")
            && l.contains(r#"namespace="team-b""#)),
        "proxy-b must render under EUR/team-b\n{prom}"
    );
    // The pre-fix bug: both proxies sharing one (last) currency. proxy-a must
    // NOT be mislabeled with EUR.
    assert!(
        !prom
            .lines()
            .any(|l| l.contains("proxy_id=\"proxy-a\"") && l.contains("currency=\"EUR\"")),
        "proxy-a must not be misattributed to EUR (last-writer-wins regression)\n{prom}"
    );

    // JSON: per-proxy currency, top-level currency signals "mixed", and
    // consumer monetary totals are partitioned (never USD+EUR=2).
    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    assert_eq!(json["currency"], "mixed");
    assert_eq!(
        json["consumers"]["alice"]["proxies"]["proxy-a"]["currency"],
        "USD"
    );
    assert_eq!(
        json["consumers"]["alice"]["proxies"]["proxy-b"]["currency"],
        "EUR"
    );
    assert!(json["consumers"]["alice"]["total_charges"].is_null());
    assert_eq!(
        json["consumers"]["alice"]["charges_by_currency"]["USD"]["total_charges"],
        1.0
    );
    assert_eq!(
        json["consumers"]["alice"]["charges_by_currency"]["EUR"]["total_charges"],
        2.0
    );
}

#[test]
fn test_live_proxy_names_are_namespace_qualified() {
    let registry = ChargebackRegistry::new();
    let mut names = active_proxy_names("team-a", "shared", "Team A API");
    names.extend(active_proxy_names("team-b", "shared", "Team B API"));
    registry.set_active_proxy_names(names);

    registry.record_http(
        &scope_for("USD", "team-a"),
        "alice",
        "shared",
        "stale-a",
        200,
        1.0,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope_for("USD", "team-b"),
        "alice",
        "shared",
        "stale-b",
        200,
        1.0,
        0,
        0,
        0.0,
        0.0,
    );

    let prometheus = registry.render_prometheus_uncached().unwrap();
    let team_a = prometheus
        .lines()
        .find(|line| {
            line.starts_with("ferrum_api_chargeable_calls_total{")
                && line.contains("proxy_id=\"shared\"")
                && line.contains("namespace=\"team-a\"")
        })
        .expect("team-a chargeback row");
    let team_b = prometheus
        .lines()
        .find(|line| {
            line.starts_with("ferrum_api_chargeable_calls_total{")
                && line.contains("proxy_id=\"shared\"")
                && line.contains("namespace=\"team-b\"")
        })
        .expect("team-b chargeback row");
    assert!(team_a.contains("proxy_name=\"Team A API\""), "{team_a}");
    assert!(team_b.contains("proxy_name=\"Team B API\""), "{team_b}");
}

#[test]
fn test_same_proxy_records_stay_partitioned_by_instance_scope() {
    let registry = ChargebackRegistry::new();
    let scope_usd = scope_for("USD", "team-a");
    let scope_eur = scope_for("EUR", "team-b");

    registry.record_http(
        &scope_usd,
        "alice",
        "shared-proxy",
        "Shared API",
        200,
        1.0,
        100,
        0,
        0.01,
        0.0,
    );
    registry.record_http(
        &scope_eur,
        "alice",
        "shared-proxy",
        "Shared API",
        200,
        2.0,
        200,
        0,
        0.02,
        0.0,
    );

    assert_eq!(registry.entries.len(), 2);

    let prom = registry.render_prometheus_uncached().unwrap();
    assert!(
        prom.lines()
            .any(|line| line.contains("proxy_id=\"shared-proxy\"")
                && line.contains("currency=\"USD\"")
                && line.contains(r#"namespace="team-a""#)
                && line.ends_with("1.0000000000")),
        "USD/team-a call row missing\n{prom}"
    );
    assert!(
        prom.lines()
            .any(|line| line.contains("proxy_id=\"shared-proxy\"")
                && line.contains("currency=\"EUR\"")
                && line.contains(r#"namespace="team-b""#)
                && line.ends_with("2.0000000000")),
        "EUR/team-b call row missing\n{prom}"
    );

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let proxies = json["consumers"]["alice"]["proxies"].as_object().unwrap();
    assert_eq!(proxies.len(), 2);
    assert!(proxies.values().any(|proxy| {
        proxy["proxy_id"] == "shared-proxy"
            && proxy["namespace"] == "team-a"
            && proxy["currency"] == "USD"
            && proxy["by_status"]["200"]["calls"] == 1
            && proxy["by_status"]["200"]["charges"] == 1.0
    }));
    assert!(proxies.values().any(|proxy| {
        proxy["proxy_id"] == "shared-proxy"
            && proxy["namespace"] == "team-b"
            && proxy["currency"] == "EUR"
            && proxy["by_status"]["200"]["calls"] == 1
            && proxy["by_status"]["200"]["charges"] == 2.0
    }));
}

/// When every entry shares one currency, the top-level JSON `currency` reports
/// that single currency (not "mixed").
#[test]
fn test_json_top_level_currency_single_when_uniform() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope_for("GBP", "ferrum");
    registry.record_http(&s, "alice", "proxy-a", "API", 200, 1.0, 0, 0, 0.0, 0.0);
    registry.record_http(&s, "bob", "proxy-b", "API", 200, 1.0, 0, 0, 0.0, 0.0);

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    assert_eq!(json["currency"], "GBP");
}

// --- Finding #75: deterministic protocol_family + stream detail not dropped ---

/// HTTP and stream activity sharing the same (consumer, proxy_id). The
/// Prometheus bandwidth rows must split into separate, deterministically
/// labeled `protocol_family="http"` and `protocol_family="stream"` rows, and
/// the JSON proxy object must always include the `stream` sub-object (it was
/// previously dropped when the HTTP entry was iterated first), label the proxy
/// `"mixed"`, and reconcile its totals.
#[test]
fn test_http_and_stream_share_proxy_id_render_is_deterministic() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();

    // HTTP entry: 100 bytes sent / 200 received under (alice, proxy-1, 200).
    registry.record_http(
        &s, "alice", "proxy-1", "Edge", 200, 0.0, 100, 200, 0.001, 0.001,
    );
    // Stream entry: 60 bytes sent / 95 received under (alice, proxy-1, sentinel).
    registry.record_stream(&s, "alice", "proxy-1", "Edge", 0.0005, 60, 95, 0.001, 0.001);

    // --- Prometheus: separate, deterministic per-family bandwidth rows. ---
    // Render several times; the label set must be identical every time.
    let mut http_sent_seen = false;
    let mut stream_sent_seen = false;
    for _ in 0..8 {
        let prom = registry.render_prometheus_uncached().unwrap();
        let http_sent = prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_sent_total{")
                && l.contains("proxy_id=\"proxy-1\"")
                && l.contains("protocol_family=\"http\"")
                && l.ends_with(" 100")
        });
        let stream_sent = prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_sent_total{")
                && l.contains("proxy_id=\"proxy-1\"")
                && l.contains("protocol_family=\"stream\"")
                && l.ends_with(" 60")
        });
        assert!(
            http_sent,
            "missing deterministic http bytes_sent row\n{prom}"
        );
        assert!(
            stream_sent,
            "missing deterministic stream bytes_sent row\n{prom}"
        );
        // Exactly two bytes_sent rows for this proxy (one per family), so the
        // families never collapse onto a single ambiguous row.
        let sent_rows = prom
            .lines()
            .filter(|l| {
                l.starts_with("ferrum_api_bytes_sent_total{") && l.contains("proxy_id=\"proxy-1\"")
            })
            .count();
        assert_eq!(
            sent_rows, 2,
            "expected one bytes_sent row per family\n{prom}"
        );
        http_sent_seen |= http_sent;
        stream_sent_seen |= stream_sent;
    }
    assert!(http_sent_seen && stream_sent_seen);

    // --- JSON: stream sub-object always present, label "mixed", totals reconcile. ---
    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let proxy = &json["consumers"]["alice"]["proxies"]["proxy-1"];
    assert_eq!(proxy["protocol_family"], "mixed");
    // The stream sub-object must be present regardless of iteration order.
    assert_eq!(proxy["stream"]["connections"], 1);
    let conn_charges = proxy["stream"]["connection_charges"].as_f64().unwrap();
    assert!((conn_charges - 0.0005).abs() < 1e-12);
    // HTTP breakdown still present.
    assert_eq!(proxy["by_status"]["200"]["calls"], 1);
    // Bandwidth bytes fold BOTH families: 100+60 sent, 200+95 received.
    assert_eq!(proxy["bandwidth"]["bytes_sent"], 160);
    assert_eq!(proxy["bandwidth"]["bytes_received"], 295);

    // total_charges must reconcile with the visible breakdown:
    //   bandwidth (160+295)*0.001 = 0.455  + stream connection 0.0005 = 0.4555
    let total = proxy["total_charges"].as_f64().unwrap();
    assert!(
        (total - 0.4555).abs() < 1e-9,
        "totals must reconcile, got {total}"
    );
    assert_eq!(proxy["total_calls"], 2); // 1 HTTP call + 1 stream session
}

// --- Issue #2571: status-0 WebSocket bandwidth vs bandwidth-only stream ---

/// Bandwidth-only stream (zero connection price) and WebSocket-disconnect
/// bandwidth share status `0` and identical price bits. Registry identity must
/// include protocol family so insertion order cannot corrupt family attribution,
/// call/session counts, or Prometheus/JSON reconciliation.
fn assert_bandwidth_only_stream_and_websocket_reconcile(
    registry: &ChargebackRegistry,
    order_label: &str,
) {
    assert_eq!(
        registry.entries.len(),
        2,
        "{order_label}: expected distinct HTTP and stream entries"
    );

    let http_key =
        make_key_with_prices("alice", "edge", 0, ProtocolFamily::Http, 0.0, 0.001, 0.001);
    let stream_key = make_key_with_prices(
        "alice",
        "edge",
        0,
        ProtocolFamily::Stream,
        0.0,
        0.001,
        0.001,
    );

    let http_entry = registry
        .entries
        .get(&http_key)
        .unwrap_or_else(|| panic!("{order_label}: missing WebSocket/HTTP entry"));
    assert_eq!(http_entry.protocol_family, ProtocolFamily::Http);
    assert_eq!(http_entry.status_code, 0);
    assert_eq!(
        http_entry.call_count.load(Ordering::Relaxed),
        0,
        "{order_label}: WebSocket bandwidth must not count as a call"
    );
    assert_eq!(http_entry.bytes_sent_total.load(Ordering::Relaxed), 50);
    assert_eq!(http_entry.bytes_received_total.load(Ordering::Relaxed), 75);
    drop(http_entry);

    let stream_entry = registry
        .entries
        .get(&stream_key)
        .unwrap_or_else(|| panic!("{order_label}: missing stream entry"));
    assert_eq!(stream_entry.protocol_family, ProtocolFamily::Stream);
    assert_eq!(stream_entry.status_code, 0);
    assert_eq!(
        stream_entry.call_count.load(Ordering::Relaxed),
        1,
        "{order_label}: stream session must count as one connection"
    );
    assert_eq!(stream_entry.bytes_sent_total.load(Ordering::Relaxed), 100);
    assert_eq!(
        stream_entry.bytes_received_total.load(Ordering::Relaxed),
        200
    );
    // Zero connection price keeps the stream call charge at zero.
    assert_eq!(stream_entry.call_charge().unwrap(), 0.0);
    drop(stream_entry);

    let prom = registry.render_prometheus_uncached().unwrap();
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_sent_total{")
                && l.contains("proxy_id=\"edge\"")
                && l.contains("protocol_family=\"http\"")
                && l.ends_with(" 50")
        }),
        "{order_label}: missing http bytes_sent row\n{prom}"
    );
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_sent_total{")
                && l.contains("proxy_id=\"edge\"")
                && l.contains("protocol_family=\"stream\"")
                && l.ends_with(" 100")
        }),
        "{order_label}: missing stream bytes_sent row\n{prom}"
    );
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_received_total{")
                && l.contains("proxy_id=\"edge\"")
                && l.contains("protocol_family=\"http\"")
                && l.ends_with(" 75")
        }),
        "{order_label}: missing http bytes_received row\n{prom}"
    );
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_bytes_received_total{")
                && l.contains("proxy_id=\"edge\"")
                && l.contains("protocol_family=\"stream\"")
                && l.ends_with(" 200")
        }),
        "{order_label}: missing stream bytes_received row\n{prom}"
    );
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_stream_connections_total{")
                && l.contains("proxy_id=\"edge\"")
                && l.ends_with(" 1")
        }),
        "{order_label}: missing stream connection counter\n{prom}"
    );
    // WebSocket bandwidth uses status 0 with call_count=0. A colliding stream
    // session must never promote that row into a chargeable HTTP call (count 1).
    for line in prom.lines() {
        if line.starts_with("ferrum_api_chargeable_calls_total{")
            && line.contains("proxy_id=\"edge\"")
        {
            assert!(
                line.contains("status_code=\"0\"") && line.ends_with(" 0"),
                "{order_label}: status-0 must stay non-chargeable (count 0)\n{line}\n{prom}"
            );
        }
    }

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let proxy = &json["consumers"]["alice"]["proxies"]["edge"];
    assert_eq!(
        proxy["protocol_family"], "mixed",
        "{order_label}: proxy must remain mixed across families"
    );
    assert_eq!(proxy["stream"]["connections"], 1);
    assert_eq!(proxy["stream"]["connection_charges"].as_f64().unwrap(), 0.0);
    // WebSocket may leave a zero-call status-0 HTTP bucket; it must never absorb
    // the stream session as a chargeable HTTP call.
    if let Some(status0) = proxy["by_status"].get("0") {
        assert_eq!(
            status0["calls"], 0,
            "{order_label}: status-0 must not become a chargeable HTTP call row: {proxy}"
        );
    }
    // Bandwidth folds both families: 50+100 sent, 75+200 received.
    assert_eq!(proxy["bandwidth"]["bytes_sent"], 150);
    assert_eq!(proxy["bandwidth"]["bytes_received"], 275);
    // (150+275)*0.001 = 0.425; zero connection price.
    let total = proxy["total_charges"].as_f64().unwrap();
    assert!(
        (total - 0.425).abs() < 1e-9,
        "{order_label}: totals must reconcile, got {total}"
    );
    assert_eq!(
        proxy["total_calls"], 1,
        "{order_label}: only the stream session is a counted call/session"
    );
}

#[test]
fn test_bandwidth_only_stream_then_websocket_keeps_families_distinct() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    // Stream first: zero connection price + identical directional bandwidth rates.
    registry.record_stream(&s, "alice", "edge", "Edge", 0.0, 100, 200, 0.001, 0.001);
    registry.record_websocket_bandwidth(&s, "alice", "edge", "Edge", 50, 75, 0.001, 0.001);
    assert_bandwidth_only_stream_and_websocket_reconcile(&registry, "stream-then-websocket");
}

#[test]
fn test_websocket_then_bandwidth_only_stream_keeps_families_distinct() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    // WebSocket first: reverse insertion order of the colliding status-0 key.
    registry.record_websocket_bandwidth(&s, "alice", "edge", "Edge", 50, 75, 0.001, 0.001);
    registry.record_stream(&s, "alice", "edge", "Edge", 0.0, 100, 200, 0.001, 0.001);
    assert_bandwidth_only_stream_and_websocket_reconcile(&registry, "websocket-then-stream");
}

// --- Issue #2572: proxy_name is live metadata; aggregation is deterministic ---

/// Extract the `proxy_name="..."` label from a Prometheus sample line.
fn prometheus_proxy_name(line: &str) -> Option<&str> {
    let key = "proxy_name=\"";
    let start = line.find(key)? + key.len();
    let end = line[start..].find('"')? + start;
    Some(&line[start..end])
}

fn record_payment(
    registry: &ChargebackRegistry,
    scope: &InstanceScope,
    proxy_name: &str,
    price: f64,
) {
    registry.record_http(
        scope, "alice", "payments", proxy_name, 200, price, 0, 0, 0.0, 0.0,
    );
}

/// Assert JSON and Prometheus expose the same authoritative `proxy_name` for a
/// consumer/proxy HTTP status row, and that repeated renders stay stable.
fn assert_json_and_prometheus_proxy_name_agree(
    registry: &ChargebackRegistry,
    consumer: &str,
    proxy_id: &str,
    status_code: u16,
    expected_name: &str,
    order_label: &str,
) {
    for pass in 0..8 {
        let prom = registry.render_prometheus_uncached().unwrap();
        let call_line = prom
            .lines()
            .find(|l| {
                l.starts_with("ferrum_api_chargeable_calls_total{")
                    && l.contains(&format!("consumer=\"{consumer}\""))
                    && l.contains(&format!("proxy_id=\"{proxy_id}\""))
                    && l.contains(&format!("status_code=\"{status_code}\""))
            })
            .unwrap_or_else(|| {
                panic!("{order_label} pass {pass}: missing chargeable_calls row\n{prom}")
            });
        let prom_name = prometheus_proxy_name(call_line).unwrap_or_else(|| {
            panic!("{order_label} pass {pass}: missing proxy_name label\n{call_line}")
        });
        assert_eq!(
            prom_name, expected_name,
            "{order_label} pass {pass}: prometheus name mismatch\n{call_line}"
        );

        let charge_line = prom
            .lines()
            .find(|l| {
                l.starts_with("ferrum_api_charges_total{")
                    && l.contains(&format!("consumer=\"{consumer}\""))
                    && l.contains(&format!("proxy_id=\"{proxy_id}\""))
                    && l.contains(&format!("status_code=\"{status_code}\""))
            })
            .unwrap_or_else(|| panic!("{order_label} pass {pass}: missing charges row\n{prom}"));
        assert_eq!(
            prometheus_proxy_name(charge_line),
            Some(expected_name),
            "{order_label} pass {pass}: charges label must match calls\n{charge_line}"
        );

        let json: serde_json::Value =
            serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
        let json_name = json["consumers"][consumer]["proxies"][proxy_id]["proxy_name"]
            .as_str()
            .unwrap_or_else(|| {
                panic!("{order_label} pass {pass}: missing json proxy_name: {json}")
            });
        assert_eq!(
            json_name, expected_name,
            "{order_label} pass {pass}: json/prometheus name disagreement"
        );
        assert_eq!(
            json_name, prom_name,
            "{order_label} pass {pass}: json and prometheus must agree"
        );
    }
}

/// Name-only reload under continuous traffic must refresh the live display name
/// on the existing key without splitting counter continuity.
#[test]
fn test_name_only_rename_under_continuous_traffic_refreshes_live_proxy_name() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v1"));
    let s = scope();
    let price = 0.001;

    for _ in 0..10 {
        record_payment(&registry, &s, "Payments v1", price);
    }

    let key = make_key_with_prices(
        "alice",
        "payments",
        200,
        ProtocolFamily::Http,
        price,
        0.0,
        0.0,
    );
    assert_eq!(registry.entries.len(), 1);
    {
        let entry = registry.entries.get(&key).unwrap();
        assert_eq!(entry.call_count.load(Ordering::Relaxed), 10);
        assert_eq!(&*entry.proxy_name, "Payments v1");
    }
    let cached_v1: serde_json::Value =
        serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    assert_eq!(
        cached_v1["consumers"]["alice"]["proxies"]["payments"]["proxy_name"],
        "Payments v1"
    );

    // The accepted reload publishes the new name before new-generation
    // traffic. Continuous traffic after the reload still hits the same key.
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v2"));
    let cached_v2: serde_json::Value =
        serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    assert_eq!(
        cached_v2["consumers"]["alice"]["proxies"]["payments"]["proxy_name"], "Payments v2",
        "metadata publication must invalidate the cached old label immediately"
    );
    for _ in 0..5 {
        record_payment(&registry, &s, "Payments v2", price);
    }

    assert_eq!(
        registry.entries.len(),
        1,
        "name-only reload must not create a second pricing-generation entry"
    );
    let entry = registry.entries.get(&key).unwrap();
    assert_eq!(
        entry.call_count.load(Ordering::Relaxed),
        15,
        "counters must remain continuous across the rename"
    );
    assert_eq!(
        &*entry.proxy_name, "Payments v1",
        "entry fallback metadata remains immutable; exports use the published snapshot"
    );
    drop(entry);

    let prom = registry.render_prometheus_uncached().unwrap();
    let call_rows = prom
        .lines()
        .filter(|l| {
            l.starts_with("ferrum_api_chargeable_calls_total{")
                && l.contains("proxy_id=\"payments\"")
        })
        .count();
    assert_eq!(
        call_rows, 1,
        "one render must emit one row under the authoritative current name\n{prom}"
    );
    assert!(
        prom.lines().any(|l| {
            l.starts_with("ferrum_api_chargeable_calls_total{")
                && l.contains("proxy_name=\"Payments v2\"")
                && l.ends_with(" 15")
        }),
        "expected continuous counter under the live name\n{prom}"
    );

    assert_json_and_prometheus_proxy_name_agree(
        &registry,
        "alice",
        "payments",
        200,
        "Payments v2",
        "name-only-rename",
    );
}

/// Shared assertions for rename + price-change overlap under a fixed insertion
/// order. The authoritative export name comes from the published configuration,
/// never request completion order.
fn assert_rename_plus_price_overlap(
    registry: &ChargebackRegistry,
    expected_name: &str,
    expected_calls: u64,
    order_label: &str,
) {
    assert_eq!(
        registry.entries.len(),
        2,
        "{order_label}: expected two pricing-generation entries"
    );

    let prom = registry.render_prometheus_uncached().unwrap();
    let call_rows: Vec<_> = prom
        .lines()
        .filter(|l| {
            l.starts_with("ferrum_api_chargeable_calls_total{")
                && l.contains("proxy_id=\"payments\"")
        })
        .collect();
    assert_eq!(
        call_rows.len(),
        1,
        "{order_label}: overlapping generations must collapse to one series\n{prom}"
    );
    assert!(
        call_rows[0].ends_with(&format!(" {expected_calls}")),
        "{order_label}: aggregated call count mismatch\n{}",
        call_rows[0]
    );
    assert_eq!(
        prometheus_proxy_name(call_rows[0]),
        Some(expected_name),
        "{order_label}: unexpected prometheus name\n{}",
        call_rows[0]
    );

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let proxy = &json["consumers"]["alice"]["proxies"]["payments"];
    assert_eq!(proxy["proxy_name"], expected_name);
    assert_eq!(proxy["by_status"]["200"]["calls"], expected_calls);

    assert_json_and_prometheus_proxy_name_agree(
        registry,
        "alice",
        "payments",
        200,
        expected_name,
        order_label,
    );
}

#[test]
fn test_rename_plus_price_change_old_then_new_selects_authoritative_name() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v1"));

    // Old generation under the retired display name.
    record_payment(&registry, &s, "Payments v1", 0.001);
    record_payment(&registry, &s, "Payments v1", 0.001);
    // Publish the accepted rename, then record the new price generation.
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v2"));
    record_payment(&registry, &s, "Payments v2", 0.002);
    record_payment(&registry, &s, "Payments v2", 0.002);
    record_payment(&registry, &s, "Payments v2", 0.002);

    assert_rename_plus_price_overlap(&registry, "Payments v2", 5, "old-then-new");
}

#[test]
fn test_rename_plus_price_change_new_then_old_selects_authoritative_name() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v2"));

    // Reverse insertion order: new pricing generation first, then overlapping
    // old-generation traffic (in-flight after reload) recorded last.
    record_payment(&registry, &s, "Payments v2", 0.002);
    record_payment(&registry, &s, "Payments v2", 0.002);
    record_payment(&registry, &s, "Payments v2", 0.002);
    record_payment(&registry, &s, "Payments v1", 0.001);
    record_payment(&registry, &s, "Payments v1", 0.001);

    // The retired request completes last, but cannot restore its old name.
    assert_rename_plus_price_overlap(&registry, "Payments v2", 5, "new-then-old");
}

#[tokio::test]
async fn test_plugin_cache_reload_publishes_name_before_late_old_completion() {
    const CONSUMER: &str = "issue-2572-cache-reload-consumer";
    const PROXY_ID: &str = "issue-2572-cache-reload-proxy";
    const PLUGIN_ID: &str = "issue-2572-cache-reload-chargeback";

    let mut old_proxy = chargeback_chain_proxy(PROXY_ID, "/issue-2572-v1", PLUGIN_ID);
    old_proxy.name = Some("Payments v1".to_string());
    let plugin_config = chargeback_chain_plugin(
        PLUGIN_ID,
        PROXY_ID,
        "USD",
        json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }]
        }),
    );
    let old_config = GatewayConfig {
        proxies: vec![old_proxy],
        plugin_configs: vec![plugin_config.clone()],
        ..GatewayConfig::default()
    };
    let cache = PluginCache::new(&old_config).expect("old chargeback cache");
    let old_plugin = cache
        .get_plugins("ferrum", PROXY_ID)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("old chargeback plugin");
    old_plugin
        .log(&make_summary(PROXY_ID, "Payments v1", Some(CONSUMER), 200))
        .await;

    let mut new_proxy = chargeback_chain_proxy(PROXY_ID, "/issue-2572-v1", PLUGIN_ID);
    new_proxy.name = Some("Payments v2".to_string());
    let new_config = GatewayConfig {
        proxies: vec![new_proxy],
        plugin_configs: vec![plugin_config],
        ..GatewayConfig::default()
    };
    cache
        .rebuild(&new_config)
        .expect("publish renamed chargeback cache");
    let new_plugin = cache
        .get_plugins("ferrum", PROXY_ID)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("new chargeback plugin");
    new_plugin
        .log(&make_summary(PROXY_ID, "Payments v2", Some(CONSUMER), 200))
        .await;

    // A request admitted through the retained old chain completes after the
    // rename. Its summary must not restore the retired display name.
    old_plugin
        .log(&make_summary(PROXY_ID, "Payments v1", Some(CONSUMER), 200))
        .await;

    let rendered: serde_json::Value =
        serde_json::from_str(&global_registry().render_json_uncached().unwrap()).unwrap();
    let proxy = &rendered["consumers"][CONSUMER]["proxies"][PROXY_ID];
    assert_eq!(proxy["proxy_name"], "Payments v2");
    assert_eq!(proxy["by_status"]["200"]["calls"], 3);
}

/// When a proxy is removed from published metadata, overlapping retained pricing
/// generations fall back to admission-time names and keep the lexicographic
/// maximum so JSON and Prometheus stay deterministic.
#[test]
fn test_deleted_proxy_uses_lexicographic_admission_name_fallback() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();

    // Leave active_proxy_names empty so exporters must use admission fallbacks.
    // Multiple proxy IDs make the lex-upgrade path order-independent across
    // DashMap iteration.
    for i in 0..16 {
        let proxy_id = format!("deleted-proxy-{i}");
        registry.record_http(
            &s, "alice", &proxy_id, "Alpha", 200, 0.001, 10, 5, 0.01, 0.01,
        );
        registry.record_http(
            &s, "alice", &proxy_id, "Zulu", 200, 0.002, 20, 10, 0.02, 0.02,
        );
        registry.record_stream(&s, "alice", &proxy_id, "Alpha", 0.001, 30, 15, 0.01, 0.01);
        registry.record_stream(&s, "alice", &proxy_id, "Zulu", 0.002, 40, 20, 0.02, 0.02);
    }

    let prom = registry.render_prometheus_uncached().unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    for i in 0..16 {
        let proxy_id = format!("deleted-proxy-{i}");
        let call_line = prom
            .lines()
            .find(|l| {
                l.starts_with("ferrum_api_chargeable_calls_total{")
                    && l.contains(&format!("proxy_id=\"{proxy_id}\""))
            })
            .unwrap_or_else(|| panic!("missing http calls for {proxy_id}\n{prom}"));
        assert_eq!(
            prometheus_proxy_name(call_line),
            Some("Zulu"),
            "deleted proxy http export must pick lex-max admission name\n{call_line}"
        );
        let stream_line = prom
            .lines()
            .find(|l| {
                l.starts_with("ferrum_api_stream_connections_total{")
                    && l.contains(&format!("proxy_id=\"{proxy_id}\""))
            })
            .unwrap_or_else(|| panic!("missing stream connections for {proxy_id}\n{prom}"));
        assert_eq!(
            prometheus_proxy_name(stream_line),
            Some("Zulu"),
            "deleted proxy stream export must pick lex-max admission name\n{stream_line}"
        );
        assert_eq!(
            json["consumers"]["alice"]["proxies"][&proxy_id]["proxy_name"], "Zulu",
            "deleted proxy json export must match prometheus lex-max fallback"
        );
    }
}

/// Generation-tagged render caches must hit on unchanged metadata and refresh
/// immediately after a live name publication.
#[test]
fn test_render_cache_hits_until_proxy_metadata_generation_advances() {
    let registry = ChargebackRegistry::new();
    registry.configure(60, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v1"));
    record_payment(&registry, &s, "Payments v1", 0.001);

    let prom1 = registry.render_prometheus().unwrap();
    let prom2 = registry.render_prometheus().unwrap();
    assert_eq!(
        prom1, prom2,
        "unchanged metadata generation must reuse the prometheus render cache"
    );
    assert!(
        prom1.contains("proxy_name=\"Payments v1\""),
        "cached prometheus must carry the published name\n{prom1}"
    );

    let json1 = registry.render_json().unwrap();
    let json2 = registry.render_json().unwrap();
    assert_eq!(
        json1, json2,
        "unchanged metadata generation must reuse the json render cache"
    );
    let cached: serde_json::Value = serde_json::from_str(&json1).unwrap();
    assert_eq!(
        cached["consumers"]["alice"]["proxies"]["payments"]["proxy_name"],
        "Payments v1"
    );

    registry.set_active_proxy_names(active_proxy_names("ferrum", "payments", "Payments v2"));
    let prom3 = registry.render_prometheus().unwrap();
    assert!(
        prom3.contains("proxy_name=\"Payments v2\""),
        "metadata publication must invalidate prometheus cache\n{prom3}"
    );
    let json3 = registry.render_json().unwrap();
    let json3_value: serde_json::Value = serde_json::from_str(&json3).unwrap();
    assert_eq!(
        json3_value["consumers"]["alice"]["proxies"]["payments"]["proxy_name"],
        "Payments v2"
    );

    // A second pair of renders after the rename must hit the new generation's
    // cache rather than rebuilding again.
    assert_eq!(prom3, registry.render_prometheus().unwrap());
    assert_eq!(json3, registry.render_json().unwrap());
}

// --- Finding #76: monetary totals do not drift over high volume ---

/// Recording a small per-call price across a large number of calls must yield
/// exactly `count * price` (computed once from the exact integer call count) —
/// no order-dependent f64 accumulation drift.
#[test]
fn test_high_volume_charge_has_no_accumulation_drift() {
    let registry = ChargebackRegistry::new();
    // 0.1 is not exactly representable in binary floating point, so repeatedly
    // ADDING it (the pre-fix design) accumulates rounding error; multiplying the
    // exact integer count by it once does not.
    let price = 0.1f64;
    let n: u64 = 1_000_000;
    let s = scope();
    for _ in 0..n {
        registry.record_http(&s, "alice", "proxy-1", "API", 200, price, 0, 0, 0.0, 0.0);
    }
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "alice",
            "proxy-1",
            200,
            ProtocolFamily::Http,
            price,
            0.0,
            0.0,
        ))
        .unwrap();
    assert_eq!(entry.call_count.load(Ordering::Relaxed), n);
    // Exact: equals n * price computed once, bit-for-bit.
    assert_eq!(entry.call_charge().unwrap(), n as f64 * price);
}

/// Bandwidth charge is computed from the exact accumulated byte count, so many
/// small transfers reconcile exactly with one bulk transfer of the same bytes.
#[test]
fn test_bandwidth_charge_is_exact_from_byte_totals() {
    let price = 0.000_001f64;
    let s = scope();

    // Many small 7-byte transfers.
    let many = ChargebackRegistry::new();
    let chunks: u64 = 100_000;
    for _ in 0..chunks {
        many.record_http(&s, "alice", "proxy-1", "API", 200, 0.0, 7, 0, price, 0.0);
    }
    let many_entry = many
        .entries
        .get(&make_key_with_prices(
            "alice",
            "proxy-1",
            200,
            ProtocolFamily::Http,
            0.0,
            price,
            0.0,
        ))
        .unwrap();
    assert_eq!(
        many_entry.bytes_sent_total.load(Ordering::Relaxed),
        7 * chunks
    );
    // Charge derives from the (exact) total byte count, so it equals the bulk
    // computation exactly — no per-add drift.
    assert_eq!(
        many_entry.bandwidth_charge_sent().unwrap(),
        (7 * chunks) as f64 * price
    );
}

// --- Issue #2574: finite arithmetic bounds for pricing and exports ---

#[test]
fn test_price_at_max_unit_price_is_accepted() {
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": MAX_UNIT_PRICE
        }]
    });
    ApiChargeback::new(&config, "ferrum").expect("MAX_UNIT_PRICE must be accepted");
}

#[test]
fn test_price_above_max_unit_price_is_rejected() {
    let just_above = f64::from_bits(MAX_UNIT_PRICE.to_bits() + 1);
    let config = json!({
        "pricing_tiers": [{
            "status_codes": [200],
            "price_per_call": just_above
        }]
    });
    let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
    assert!(
        err.contains("1e288")
            || err.contains(&MAX_UNIT_PRICE.to_string())
            || err.contains("no greater than"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_bandwidth_and_stream_prices_above_max_are_rejected() {
    let bw = json!({
        "bandwidth_pricing": { "price_per_byte_sent": 1e308 }
    });
    let bw_err = ApiChargeback::new(&bw, "ferrum").err().unwrap();
    assert!(bw_err.contains("no greater than"), "{bw_err}");

    let stream = json!({
        "stream_connection_pricing": { "price_per_connection": 1e308 }
    });
    let stream_err = ApiChargeback::new(&stream, "ferrum").err().unwrap();
    assert!(stream_err.contains("no greater than"), "{stream_err}");
}

#[test]
fn test_non_finite_configured_prices_are_rejected() {
    for price in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let config = serde_json::json!({
            "pricing_tiers": [{
                "status_codes": [200],
                "price_per_call": price
            }]
        });
        // serde_json encodes non-finite f64 as null, which fails "must be a number".
        let err = ApiChargeback::new(&config, "ferrum").err().unwrap();
        assert!(
            err.contains("must be a number") || err.contains("finite"),
            "price={price:?} err={err}"
        );
    }
}

#[test]
fn test_checked_mul_quantity_rejects_overflow() {
    let ok = checked_mul_quantity(2, MAX_UNIT_PRICE).unwrap();
    assert!(ok.is_finite());

    let overflow = checked_mul_quantity(u64::MAX, 1e308).unwrap_err();
    assert!(overflow.contains("overflowed") || overflow.contains("non-finite"));
}

#[test]
fn test_checked_add_charge_rejects_aggregate_overflow() {
    let near_max = f64::MAX / 2.0;
    assert!(checked_add_charge(near_max, near_max).is_ok());
    let err = checked_add_charge(f64::MAX, f64::MAX).unwrap_err();
    assert!(
        err.contains("overflowed") || err.contains("non-finite"),
        "{err}"
    );
}

#[test]
fn test_max_price_times_max_counter_stays_finite_for_exports() {
    let registry = ChargebackRegistry::new();
    let s = scope();
    registry.record_http(
        &s,
        "alice",
        "proxy-max",
        "API",
        200,
        MAX_UNIT_PRICE,
        0,
        0,
        0.0,
        0.0,
    );
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "alice",
            "proxy-max",
            200,
            ProtocolFamily::Http,
            MAX_UNIT_PRICE,
            0.0,
            0.0,
        ))
        .unwrap();
    entry.call_count.store(u64::MAX, Ordering::Relaxed);

    let charge = entry
        .call_charge()
        .expect("max price × u64::MAX must be finite");
    assert!(charge.is_finite());

    let prom = registry
        .render_prometheus_uncached()
        .expect("prometheus export must succeed for bounded prices");
    assert!(prom.contains("ferrum_api_charges_total"));
    assert!(!prom.to_lowercase().contains("inf"));

    let json_text = registry
        .render_json_uncached()
        .expect("json export must succeed for bounded prices");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    let charges =
        &parsed["consumers"]["alice"]["proxies"]["proxy-max"]["by_status"]["200"]["charges"];
    assert!(
        charges.is_number(),
        "charges must remain a JSON number, got {charges}"
    );
    assert!(!charges.is_null());
}

#[test]
fn test_bandwidth_max_price_times_max_bytes_stays_finite() {
    let registry = ChargebackRegistry::new();
    let s = scope();
    registry.record_http(
        &s,
        "alice",
        "proxy-bw-max",
        "API",
        404,
        0.0,
        0,
        0,
        MAX_UNIT_PRICE,
        MAX_UNIT_PRICE,
    );
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "alice",
            "proxy-bw-max",
            404,
            ProtocolFamily::Http,
            0.0,
            MAX_UNIT_PRICE,
            MAX_UNIT_PRICE,
        ))
        .unwrap();
    entry.bytes_sent_total.store(u64::MAX, Ordering::Relaxed);
    entry
        .bytes_received_total
        .store(u64::MAX, Ordering::Relaxed);

    assert!(entry.bandwidth_charge_sent().unwrap().is_finite());
    assert!(entry.bandwidth_charge_received().unwrap().is_finite());
    registry
        .render_json_uncached()
        .expect("bandwidth export at bound must succeed");
}

#[test]
fn test_render_fails_closed_on_quantity_price_overflow() {
    // Bypass admission (record_* accepts raw f64) to simulate historical /
    // poisoned registry state that config bounds alone cannot remove.
    let registry = ChargebackRegistry::new();
    let s = scope();
    let poison = 1e308;
    registry.record_http(
        &s,
        "alice",
        "proxy-poison",
        "API",
        200,
        poison,
        0,
        0,
        0.0,
        0.0,
    );
    let entry = registry
        .entries
        .get(&make_key_with_prices(
            "alice",
            "proxy-poison",
            200,
            ProtocolFamily::Http,
            poison,
            0.0,
            0.0,
        ))
        .unwrap();
    entry.call_count.store(2, Ordering::Relaxed);

    assert!(entry.call_charge().is_err());

    let prom_err = registry.render_prometheus_uncached().unwrap_err();
    assert!(
        prom_err.contains("overflow") || prom_err.contains("non-finite"),
        "{prom_err}"
    );

    let json_err = registry.render_json_uncached().unwrap_err();
    assert!(
        json_err.contains("overflow") || json_err.contains("non-finite"),
        "{json_err}"
    );
}

#[test]
fn test_render_fails_closed_on_aggregate_addition_overflow() {
    let registry = ChargebackRegistry::new();
    let s = scope();
    // Two series that each contribute a near-max finite charge; summing them
    // overflows aggregation even though each product is finite.
    let price = f64::MAX * 0.75;
    for (proxy, status) in [("p-a", 200u16), ("p-b", 200u16)] {
        registry.record_http(&s, "alice", proxy, "API", status, price, 0, 0, 0.0, 0.0);
        let entry = registry
            .entries
            .get(&make_key_with_prices(
                "alice",
                proxy,
                status,
                ProtocolFamily::Http,
                price,
                0.0,
                0.0,
            ))
            .unwrap();
        entry.call_count.store(1, Ordering::Relaxed);
        assert!(entry.call_charge().unwrap().is_finite());
    }

    // JSON sums consumer totals across proxies — that addition overflows.
    let err = registry.render_json_uncached().unwrap_err();
    assert!(
        err.contains("overflow") || err.contains("non-finite"),
        "{err}"
    );
}

#[test]
fn test_mixed_currency_export_still_succeeds_with_finite_prices() {
    // Preserve finding #24 mixed-currency labeling while exercising the new
    // fail-closed export path on healthy finite arithmetic.
    let registry = ChargebackRegistry::new();
    registry.record_http(
        &scope_for("USD", "ns-a"),
        "alice",
        "proxy-a",
        "A",
        200,
        0.001,
        0,
        0,
        0.0,
        0.0,
    );
    registry.record_http(
        &scope_for("EUR", "ns-b"),
        "alice",
        "proxy-b",
        "B",
        200,
        0.002,
        0,
        0,
        0.0,
        0.0,
    );

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    assert_eq!(json["currency"], "mixed");
    assert!(json["consumers"]["alice"]["total_charges"].is_null());
    assert_eq!(
        json["consumers"]["alice"]["charges_by_currency"]["USD"]["total_charges"],
        0.001
    );
    assert_eq!(
        json["consumers"]["alice"]["charges_by_currency"]["EUR"]["total_charges"],
        0.002
    );

    let prom = registry.render_prometheus_uncached().unwrap();
    assert!(prom.contains("currency=\"USD\""));
    assert!(prom.contains("currency=\"EUR\""));
    assert!(!prom.to_lowercase().contains("inf"));
}

// --- Issue #2569: never sum monetary totals across currencies ---

/// One consumer spanning USD (HTTP per-call + bandwidth) and EUR (stream
/// connection + bandwidth + HTTP per-call) must null currency-blind monetary
/// fields and expose reconcilable `charges_by_currency` partitions.
#[test]
fn test_json_mixed_currency_consumer_totals_partitioned_not_summed() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let usd = scope_for("USD", "team-usd");
    let eur = scope_for("EUR", "team-eur");

    // USD HTTP: per-call 1.0 + bandwidth 100*0.01 + 50*0.02 = 1.0 + 1.0 + 1.0 = 3.0
    registry.record_http(
        &usd,
        "alice",
        "proxy-usd",
        "USD API",
        200,
        1.0,
        100,
        50,
        0.01,
        0.02,
    );
    // EUR stream: connection 0.5 + bandwidth 10*0.1 + 20*0.05 = 0.5 + 1.0 + 1.0 = 2.5
    registry.record_stream(
        &eur,
        "alice",
        "proxy-eur-stream",
        "EUR Stream",
        0.5,
        10,
        20,
        0.1,
        0.05,
    );
    // EUR HTTP per-call only: 1.0
    registry.record_http(
        &eur,
        "alice",
        "proxy-eur-http",
        "EUR HTTP",
        200,
        1.0,
        0,
        0,
        0.0,
        0.0,
    );
    // A second consumer billed only in USD keeps numeric flat totals even when
    // the response-level currency is "mixed".
    registry.record_http(
        &usd,
        "bob",
        "proxy-usd",
        "USD API",
        200,
        2.0,
        0,
        0,
        0.0,
        0.0,
    );

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    assert_eq!(json["currency"], "mixed");

    let alice = &json["consumers"]["alice"];
    assert_eq!(alice["total_calls"], 3); // 2 HTTP + 1 stream
    assert!(
        alice["total_charges"].is_null(),
        "mixed consumer must not emit a unitless total_charges"
    );
    assert!(alice["per_call_charges"].is_null());
    assert!(alice["stream_connection_charges"].is_null());
    assert!(alice["bandwidth_charges"].is_null());

    let by = alice["charges_by_currency"]
        .as_object()
        .expect("charges_by_currency required for mixed consumer");
    assert_eq!(by.len(), 2);

    let usd_totals = &by["USD"];
    assert_eq!(usd_totals["total_calls"], 1);
    assert!((usd_totals["per_call_charges"].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert!((usd_totals["bandwidth_charges"].as_f64().unwrap() - 2.0).abs() < 1e-12);
    assert!((usd_totals["stream_connection_charges"].as_f64().unwrap()).abs() < 1e-12);
    assert!((usd_totals["total_charges"].as_f64().unwrap() - 3.0).abs() < 1e-12);

    let eur_totals = &by["EUR"];
    assert_eq!(eur_totals["total_calls"], 2);
    assert!((eur_totals["per_call_charges"].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert!((eur_totals["stream_connection_charges"].as_f64().unwrap() - 0.5).abs() < 1e-12);
    assert!((eur_totals["bandwidth_charges"].as_f64().unwrap() - 2.0).abs() < 1e-12);
    assert!((eur_totals["total_charges"].as_f64().unwrap() - 3.5).abs() < 1e-12);

    // Per-proxy rows stay authoritative and reconcile within each currency.
    let proxies = alice["proxies"].as_object().unwrap();
    let mut usd_proxy_sum = 0.0;
    let mut eur_proxy_sum = 0.0;
    for proxy in proxies.values() {
        let charge = proxy["total_charges"].as_f64().unwrap();
        match proxy["currency"].as_str().unwrap() {
            "USD" => usd_proxy_sum += charge,
            "EUR" => eur_proxy_sum += charge,
            other => panic!("unexpected currency {other}"),
        }
    }
    assert!((usd_proxy_sum - 3.0).abs() < 1e-12);
    assert!((eur_proxy_sum - 3.5).abs() < 1e-12);

    let bob = &json["consumers"]["bob"];
    assert!(bob["charges_by_currency"].is_null());
    assert!((bob["total_charges"].as_f64().unwrap() - 2.0).abs() < 1e-12);
    assert!((bob["per_call_charges"].as_f64().unwrap() - 2.0).abs() < 1e-12);
    assert!(bob["total_charges"].is_number());
}

/// Same-currency consumer still emits the historical flat monetary fields.
#[test]
fn test_json_single_currency_consumer_keeps_flat_totals() {
    let registry = ChargebackRegistry::new();
    let usd = scope_for("USD", "ferrum");
    registry.record_http(&usd, "alice", "proxy-a", "A", 200, 1.0, 10, 0, 0.1, 0.0);
    registry.record_stream(&usd, "alice", "proxy-b", "B", 0.25, 0, 0, 0.0, 0.0);

    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let alice = &json["consumers"]["alice"];
    assert_eq!(json["currency"], "USD");
    assert!(alice["charges_by_currency"].is_null());
    assert!((alice["total_charges"].as_f64().unwrap() - 2.25).abs() < 1e-12);
    assert!((alice["per_call_charges"].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert!((alice["stream_connection_charges"].as_f64().unwrap() - 0.25).abs() < 1e-12);
    assert!((alice["bandwidth_charges"].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert_eq!(alice["total_calls"], 2);
}

fn chargeback_chain_proxy(id: &str, path: &str, plugin_config_id: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "name": id,
        "namespace": "ferrum",
        "listen_path": path,
        "backend_scheme": "http",
        "backend_host": "backend.invalid",
        "backend_port": 80,
        "plugins": [{ "plugin_config_id": plugin_config_id }]
    }))
    .expect("test proxy config")
}

fn chargeback_chain_stream_proxy(id: &str, plugin_config_id: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "name": id,
        "namespace": "ferrum",
        "backend_scheme": "tcp",
        "backend_host": "backend.invalid",
        "backend_port": 9000,
        "listen_port": 65001,
        "plugins": [{ "plugin_config_id": plugin_config_id }]
    }))
    .expect("test stream proxy config")
}

fn chargeback_chain_plugin(
    id: &str,
    proxy_id: &str,
    currency: &str,
    pricing: serde_json::Value,
) -> PluginConfig {
    let mut config = pricing.as_object().cloned().expect("pricing config object");
    config.insert("currency".to_string(), json!(currency));
    config.insert("cleanup_interval_seconds".to_string(), json!(0));
    serde_json::from_value(json!({
        "id": id,
        "plugin_name": "api_chargeback",
        "namespace": "ferrum",
        "config": config,
        "scope": "proxy",
        "proxy_id": proxy_id,
        "enabled": true
    }))
    .expect("test plugin config")
}

/// Build the effective per-proxy plugin chains, then record through the trait
/// hooks rather than writing registry rows directly. This proves independent
/// proxy-scoped instances retain their currencies through PluginCache wiring.
#[tokio::test]
async fn test_effective_plugin_chain_partitions_multi_instance_currency_totals() {
    const CONSUMER: &str = "issue-2569-chain-consumer";
    const USD_PROXY: &str = "issue-2569-chain-usd";
    const EUR_HTTP_PROXY: &str = "issue-2569-chain-eur-http";
    const EUR_STREAM_PROXY: &str = "issue-2569-chain-eur-stream";

    let plugin_configs = vec![
        chargeback_chain_plugin(
            "charge-usd",
            USD_PROXY,
            "USD",
            json!({
                "pricing_tiers": [{ "status_codes": [200], "price_per_call": 1.0 }],
                "bandwidth_pricing": {
                    "price_per_byte_sent": 0.01,
                    "price_per_byte_received": 0.02
                }
            }),
        ),
        chargeback_chain_plugin(
            "charge-eur-http",
            EUR_HTTP_PROXY,
            "EUR",
            json!({
                "pricing_tiers": [{ "status_codes": [200], "price_per_call": 1.0 }]
            }),
        ),
        chargeback_chain_plugin(
            "charge-eur-stream",
            EUR_STREAM_PROXY,
            "EUR",
            json!({
                "bandwidth_pricing": {
                    "price_per_byte_sent": 0.1,
                    "price_per_byte_received": 0.05
                },
                "stream_connection_pricing": { "price_per_connection": 0.5 }
            }),
        ),
    ];
    let config = GatewayConfig {
        proxies: vec![
            chargeback_chain_proxy(USD_PROXY, "/issue-2569-usd", "charge-usd"),
            chargeback_chain_proxy(EUR_HTTP_PROXY, "/issue-2569-eur-http", "charge-eur-http"),
            chargeback_chain_stream_proxy(EUR_STREAM_PROXY, "charge-eur-stream"),
        ],
        plugin_configs,
        ..GatewayConfig::default()
    };
    let cache = PluginCache::new(&config).expect("multi-instance plugin cache");

    let mut usd = make_summary_with_bytes(USD_PROXY, "USD API", Some(CONSUMER), 200, 100, 50);
    usd.namespace = "ferrum".to_string();
    let usd_chain = cache.get_plugins("ferrum", USD_PROXY);
    let usd_plugin = usd_chain
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .expect("USD chargeback attached");
    usd_plugin.log(&usd).await;

    let mut eur_http = make_summary(EUR_HTTP_PROXY, "EUR API", Some(CONSUMER), 200);
    eur_http.namespace = "ferrum".to_string();
    let eur_http_chain = cache.get_plugins("ferrum", EUR_HTTP_PROXY);
    let eur_http_plugin = eur_http_chain
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .expect("EUR HTTP chargeback attached");
    eur_http_plugin.log(&eur_http).await;

    let eur_stream = make_stream_summary(
        EUR_STREAM_PROXY,
        "EUR Stream",
        Some(CONSUMER),
        "tcp",
        10,
        20,
    );
    let eur_stream_chain = cache.get_plugins("ferrum", EUR_STREAM_PROXY);
    let eur_stream_plugin = eur_stream_chain
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .expect("EUR stream chargeback attached");
    eur_stream_plugin.on_stream_disconnect(&eur_stream).await;

    let rendered: serde_json::Value =
        serde_json::from_str(&global_registry().render_json_uncached().unwrap()).unwrap();
    let consumer = &rendered["consumers"][CONSUMER];
    assert!(consumer["total_charges"].is_null());
    assert_eq!(consumer["total_calls"], 3);
    assert_eq!(consumer["charges_by_currency"]["USD"]["total_charges"], 3.0);
    assert_eq!(consumer["charges_by_currency"]["EUR"]["total_charges"], 3.5);
}

/// Model an atomic reload that reuses one proxy id for HTTP/WebSocket while an
/// old stream generation remains alive. The retained old plugin instance must
/// not merge its late disconnect into the new generation's status-0 WebSocket
/// bandwidth row.
#[tokio::test]
async fn test_reload_overlap_old_stream_disconnect_after_new_websocket_stays_partitioned() {
    const CONSUMER: &str = "issue-2571-reload-consumer";
    const PROXY_ID: &str = "issue-2571-reused-proxy";
    let pricing = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.001,
            "price_per_byte_received": 0.001
        }
    });

    let old_config = GatewayConfig {
        proxies: vec![chargeback_chain_stream_proxy(PROXY_ID, "charge-old-stream")],
        plugin_configs: vec![chargeback_chain_plugin(
            "charge-old-stream",
            PROXY_ID,
            "USD",
            pricing.clone(),
        )],
        ..GatewayConfig::default()
    };
    let old_cache = PluginCache::new(&old_config).expect("old stream generation cache");
    let old_plugin = old_cache
        .get_plugins("ferrum", PROXY_ID)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("old stream generation chargeback plugin");

    let new_config = GatewayConfig {
        proxies: vec![chargeback_chain_proxy(
            PROXY_ID,
            "/issue-2571-reused",
            "charge-new-http",
        )],
        plugin_configs: vec![chargeback_chain_plugin(
            "charge-new-http",
            PROXY_ID,
            "USD",
            pricing,
        )],
        ..GatewayConfig::default()
    };
    let new_cache = PluginCache::new(&new_config).expect("new HTTP generation cache");
    let new_plugin = new_cache
        .get_plugins("ferrum", PROXY_ID)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("new HTTP generation chargeback plugin");

    new_plugin
        .on_ws_disconnect(&WsDisconnectContext {
            namespace: "ferrum".to_string(),
            proxy_id: PROXY_ID.to_string(),
            proxy_name: Some("New WebSocket".to_string()),
            client_ip: "127.0.0.1".to_string(),
            backend_target: "http://127.0.0.1:9000".to_string(),
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port: 8080,
            connection_id: 1,
            duration_ms: 10.0,
            frames_client_to_backend: 1,
            frames_backend_to_client: 1,
            bytes_client_to_backend: 50,
            bytes_backend_to_client: 75,
            timestamp_connected: "2025-01-01T00:00:00Z".to_string(),
            timestamp_disconnected: "2025-01-01T00:00:01Z".to_string(),
            direction: None,
            io_side: None,
            error_class: None,
            consumer_username: Some(CONSUMER.to_string()),
            principal_origin: Some(
                ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer,
            ),
            auth_method: None,
            metadata: ferrum_edge::plugins::MetadataMap::default(),
            proxy_lifecycle_generation: Some(2),
        })
        .await;

    let mut old_stream =
        make_stream_summary(PROXY_ID, "Old Stream", Some(CONSUMER), "tcp", 100, 200);
    old_stream.proxy_lifecycle_generation = Some(1);
    old_plugin.on_stream_disconnect(&old_stream).await;

    let registry = global_registry();
    let http_key = make_key_with_prices(
        CONSUMER,
        PROXY_ID,
        0,
        ProtocolFamily::Http,
        0.0,
        0.001,
        0.001,
    );
    let stream_key = make_key_with_prices(
        CONSUMER,
        PROXY_ID,
        0,
        ProtocolFamily::Stream,
        0.0,
        0.001,
        0.001,
    );
    let http = registry
        .entries
        .get(&http_key)
        .expect("new WebSocket generation entry");
    assert_eq!(http.protocol_family, ProtocolFamily::Http);
    assert_eq!(http.call_count.load(Ordering::Relaxed), 0);
    drop(http);
    let stream = registry
        .entries
        .get(&stream_key)
        .expect("retained old stream generation entry");
    assert_eq!(stream.protocol_family, ProtocolFamily::Stream);
    assert_eq!(stream.call_count.load(Ordering::Relaxed), 1);
}

/// Issue #2564: one effective `api_chargeback` on a proxy records HTTP,
/// WebSocket-disconnect, TCP, UDP, and DTLS activity exactly once through the
/// PluginCache trait hooks (no silent multiplication).
#[tokio::test]
async fn test_effective_chain_records_each_protocol_path_exactly_once() {
    const CONSUMER: &str = "issue-2564-protocol-consumer";
    const HTTP_PROXY: &str = "issue-2564-http";
    const WS_PROXY: &str = "issue-2564-ws";
    const TCP_PROXY: &str = "issue-2564-tcp";
    const UDP_PROXY: &str = "issue-2564-udp";
    const DTLS_PROXY: &str = "issue-2564-dtls";

    let call_and_stream = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 1.0 }],
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.01,
            "price_per_byte_received": 0.02
        },
        "stream_connection_pricing": { "price_per_connection": 0.5 }
    });
    let stream_only = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.01,
            "price_per_byte_received": 0.02
        },
        "stream_connection_pricing": { "price_per_connection": 0.5 }
    });
    let ws_only = json!({
        "bandwidth_pricing": {
            "price_per_byte_sent": 0.01,
            "price_per_byte_received": 0.02
        }
    });

    fn stream_proxy(id: &str, plugin_config_id: &str, scheme: &str, listen_port: u16) -> Proxy {
        serde_json::from_value(json!({
            "id": id,
            "name": id,
            "namespace": "ferrum",
            "backend_scheme": scheme,
            "backend_host": "backend.invalid",
            "backend_port": 9000,
            "listen_port": listen_port,
            "frontend_tls": scheme == "dtls",
            "plugins": [{ "plugin_config_id": plugin_config_id }]
        }))
        .expect("test stream proxy config")
    }

    let plugin_configs = vec![
        chargeback_chain_plugin("charge-http", HTTP_PROXY, "USD", call_and_stream),
        chargeback_chain_plugin("charge-ws", WS_PROXY, "USD", ws_only),
        chargeback_chain_plugin("charge-tcp", TCP_PROXY, "USD", stream_only.clone()),
        chargeback_chain_plugin("charge-udp", UDP_PROXY, "USD", stream_only.clone()),
        chargeback_chain_plugin("charge-dtls", DTLS_PROXY, "USD", stream_only),
    ];
    let config = GatewayConfig {
        proxies: vec![
            chargeback_chain_proxy(HTTP_PROXY, "/issue-2564-http", "charge-http"),
            chargeback_chain_proxy(WS_PROXY, "/issue-2564-ws", "charge-ws"),
            stream_proxy(TCP_PROXY, "charge-tcp", "tcp", 65011),
            stream_proxy(UDP_PROXY, "charge-udp", "udp", 65012),
            stream_proxy(DTLS_PROXY, "charge-dtls", "dtls", 65013),
        ],
        plugin_configs,
        ..GatewayConfig::default()
    };
    let cache = PluginCache::new(&config).expect("single chargeback per proxy");

    let http_plugin = cache
        .get_plugins("ferrum", HTTP_PROXY)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("HTTP chargeback");
    http_plugin
        .log(&make_summary(HTTP_PROXY, "HTTP API", Some(CONSUMER), 200))
        .await;

    let ws_plugin = cache
        .get_plugins("ferrum", WS_PROXY)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("WS chargeback");
    ws_plugin
        .on_ws_disconnect(&WsDisconnectContext {
            namespace: "ferrum".to_string(),
            proxy_id: WS_PROXY.to_string(),
            proxy_name: Some("WS API".to_string()),
            client_ip: "127.0.0.1".to_string(),
            backend_target: "http://127.0.0.1:9000".to_string(),
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port: 8080,
            connection_id: 1,
            duration_ms: 10.0,
            frames_client_to_backend: 1,
            frames_backend_to_client: 1,
            bytes_client_to_backend: 10,
            bytes_backend_to_client: 20,
            timestamp_connected: "2025-01-01T00:00:00Z".to_string(),
            timestamp_disconnected: "2025-01-01T00:00:01Z".to_string(),
            direction: None,
            io_side: None,
            error_class: None,
            consumer_username: Some(CONSUMER.to_string()),
            principal_origin: Some(
                ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer,
            ),
            auth_method: None,
            metadata: ferrum_edge::plugins::MetadataMap::default(),
            proxy_lifecycle_generation: None,
        })
        .await;

    for (proxy_id, protocol) in [(TCP_PROXY, "tcp"), (UDP_PROXY, "udp"), (DTLS_PROXY, "dtls")] {
        let plugin = cache
            .get_plugins("ferrum", proxy_id)
            .iter()
            .find(|plugin| plugin.name() == "api_chargeback")
            .cloned()
            .unwrap_or_else(|| panic!("{protocol} chargeback"));
        plugin
            .on_stream_disconnect(&make_stream_summary(
                proxy_id,
                &format!("{protocol} API"),
                Some(CONSUMER),
                protocol,
                10,
                20,
            ))
            .await;
    }

    let rendered: serde_json::Value =
        serde_json::from_str(&global_registry().render_json_uncached().unwrap()).unwrap();
    let consumer = &rendered["consumers"][CONSUMER];
    // HTTP call + three stream sessions (WS has no call_count).
    assert_eq!(consumer["total_calls"], 4);
    let proxies = consumer["proxies"].as_object().expect("proxies object");
    assert_eq!(proxies[HTTP_PROXY]["by_status"]["200"]["calls"], 1);
    assert_eq!(proxies[TCP_PROXY]["stream"]["connections"], 1);
    assert_eq!(proxies[UDP_PROXY]["stream"]["connections"], 1);
    assert_eq!(proxies[DTLS_PROXY]["stream"]["connections"], 1);
    assert_eq!(proxies[WS_PROXY]["bandwidth"]["bytes_sent"], 10);
    assert_eq!(proxies[WS_PROXY]["bandwidth"]["bytes_received"], 20);
}

/// Direct trait dispatch through two constructed instances still multiplies —
/// proving why the PluginCache uniqueness rule is required. The production
/// path rejects this composition; this documents the pre-fix failure mode.
#[tokio::test]
async fn test_two_direct_instances_would_double_count_one_http_transaction() {
    const CONSUMER: &str = "issue-2564-double-consumer";
    const PROXY: &str = "issue-2564-double-proxy";

    let a = ApiChargeback::new(
        &json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.01 }],
            "cleanup_interval_seconds": 0
        }),
        "ferrum",
    )
    .expect("instance a");
    let b = ApiChargeback::new(
        &json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.01 }],
            "cleanup_interval_seconds": 0
        }),
        "ferrum",
    )
    .expect("instance b");

    let summary = make_summary(PROXY, "Double", Some(CONSUMER), 200);
    a.log(&summary).await;
    b.log(&summary).await;

    let rendered: serde_json::Value =
        serde_json::from_str(&global_registry().render_json_uncached().unwrap()).unwrap();
    assert_eq!(
        rendered["consumers"][CONSUMER]["proxies"][PROXY]["by_status"]["200"]["calls"], 2,
        "two hooks on one shared registry key inflate calls — uniqueness must reject this"
    );
}

/// Two tenants may reuse the same bare plugin config id. Composition must
/// resolve associations by `(namespace, id)` — otherwise a proxy-group config
/// in another tenant can satisfy a dangling association id and make one proxy
/// look like it has two effective chargeback instances (issue #3094).
#[test]
fn test_validate_composition_resolves_associations_by_namespace_and_id() {
    let mut tenant_a_proxy = chargeback_chain_proxy("shared-proxy", "/a", "cb-local");
    tenant_a_proxy.namespace = "tenant-a".to_string();
    // Second association names an id that exists ONLY in tenant-b. A bare-id
    // index would resolve it and count two effective instances on this proxy.
    tenant_a_proxy
        .plugins
        .push(ferrum_edge::config::types::PluginAssociation {
            plugin_config_id: "cb-other".to_string(),
        });

    let mut tenant_a_plugin = chargeback_chain_plugin(
        "cb-local",
        "shared-proxy",
        "USD",
        json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.01 }],
        }),
    );
    tenant_a_plugin.namespace = "tenant-a".to_string();

    let mut tenant_b_plugin = chargeback_chain_plugin(
        "cb-other",
        "shared-proxy",
        "USD",
        json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.01 }],
        }),
    );
    tenant_b_plugin.namespace = "tenant-b".to_string();
    tenant_b_plugin.scope = ferrum_edge::config::types::PluginScope::ProxyGroup;
    tenant_b_plugin.proxy_id = None;

    let config = GatewayConfig {
        proxies: vec![tenant_a_proxy],
        plugin_configs: vec![tenant_a_plugin, tenant_b_plugin],
        ..GatewayConfig::default()
    };

    ferrum_edge::plugins::api_chargeback::validate_composition(&config).unwrap_or_else(|err| {
        panic!("same-id plugin in another namespace must not attach: {err:?}")
    });
}

#[test]
fn test_composition_diagnostics_withhold_identities_and_keep_tunable_context() {
    use ferrum_edge::config::types::PluginScope;
    use ferrum_edge::plugins::api_chargeback::validate_composition;
    use ferrum_edge::startup::render_startup_error;

    let mut first = chargeback_chain_plugin(
        "'UNREGISTERED_A\"\\\n`id`",
        "unused-proxy",
        "USD",
        json!({"max_entries": 918273641}),
    );
    first.scope = PluginScope::Global;
    first.proxy_id = None;
    let mut second = first.clone();
    second.id = "'UNREGISTERED_B\"\\\n`id`".to_string();
    second.config["max_entries"] = json!(918273642);
    second.config["schema"] = json!({});
    let mut config = GatewayConfig {
        plugin_configs: vec![first, second],
        ..GatewayConfig::default()
    };

    let errors = validate_composition(&config).expect_err("conflicting globals must be rejected");
    let rendered = errors
        .into_iter()
        .map(|error| render_startup_error(anyhow::anyhow!(error), &[]))
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "at most one enabled global instance",
        "`/charges`",
        "shared render/cleanup tunables must match",
        "`max_entries`",
        "render projection must match",
        "`schema` / `schema_ref`",
    ] {
        assert!(rendered.contains(required), "{rendered}");
    }
    for withheld in ["UNREGISTERED", "918273641", "918273642", "`id`"] {
        assert!(!rendered.contains(withheld), "{rendered}");
    }

    // Both the reference and a later sibling can carry a malformed tunable.
    for invalid_index in 0..2 {
        config.plugin_configs[0].config["max_entries"] = json!(918273641);
        config.plugin_configs[1].config["max_entries"] = json!(918273641);
        config.plugin_configs[invalid_index].config["max_entries"] = json!(false);
        let errors = validate_composition(&config).expect_err("invalid tunable must be rejected");
        let error = errors
            .into_iter()
            .find(|error| error.contains("shared tunables in"))
            .expect("invalid tunable diagnostic");
        let rendered = render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(
            rendered.contains("`max_entries` must be an unsigned integer"),
            "{rendered}"
        );
        for withheld in ["UNREGISTERED", "false", "`id`"] {
            assert!(!rendered.contains(withheld), "{rendered}");
        }
    }
}

// --- Billing identity integrity (GHSA-m28c-f3v5-26qg) ---

/// Two identities that share a long prefix must never collapse onto one
/// registry entry. Before the fix, any prefix-truncating bound would have
/// merged both principals' calls and charges into a single billed row.
#[test]
fn test_shared_prefix_identities_stay_distinct_entries() {
    let registry = ChargebackRegistry::new();
    let prefix = "p".repeat(4096);
    let alice = format!("{prefix}alice");
    let bob = format!("{prefix}bob");

    for consumer in [alice.as_str(), bob.as_str()] {
        registry.record_http(
            &scope(),
            consumer,
            "proxy-a",
            "My API",
            200,
            0.00001,
            0,
            0,
            0.0,
            0.0,
        );
    }

    assert_eq!(
        registry.entries.len(),
        2,
        "shared-prefix identities must not merge into one billed principal"
    );
    let mut consumers: Vec<String> = registry
        .entries
        .iter()
        .map(|entry| entry.value().consumer.to_string())
        .collect();
    consumers.sort();
    assert_ne!(consumers[0], consumers[1]);
    for consumer in &consumers {
        assert!(
            consumer.contains("~sha256:"),
            "oversized identity must carry a digest, got: {consumer}"
        );
        assert_eq!(
            registry
                .entries
                .iter()
                .filter(|entry| entry.value().consumer.as_ref() == consumer.as_str())
                .count(),
            1
        );
    }
}

/// An identity within the bound is retained byte-for-byte, so ordinary rows
/// stay directly reconcilable against the identity provider.
#[test]
fn test_bounded_identity_is_verbatim_within_the_limit() {
    let registry = ChargebackRegistry::new();
    let consumer = "u".repeat(512);
    registry.record_http(
        &scope(),
        &consumer,
        "proxy-a",
        "My API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );
    let entry = registry.entries.iter().next().unwrap();
    assert_eq!(entry.value().consumer.as_ref(), consumer.as_str());
}

/// The digest form must stay bounded and must not split a multibyte character.
#[test]
fn test_bounded_identity_is_multibyte_safe_and_bounded() {
    let registry = ChargebackRegistry::new();
    let consumer = "é".repeat(600);
    registry.record_http(
        &scope(),
        &consumer,
        "proxy-a",
        "My API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );
    let entry = registry.entries.iter().next().unwrap();
    let stored = entry.value().consumer.to_string();
    assert!(stored.len() <= 512, "bounded identity exceeded 512 bytes");
    assert!(stored.is_char_boundary(stored.len()));
    assert!(stored.contains("~sha256:"));
}

// --- Registry cardinality budget (GHSA-wxmv-8mwr-92xf) ---

fn record_identity(registry: &ChargebackRegistry, consumer: &str) {
    registry.record_http(
        &scope(),
        consumer,
        "proxy-a",
        "My API",
        200,
        0.00001,
        0,
        0,
        0.0,
        0.0,
    );
}

/// Empty bandwidth-only disconnects must not occupy invisible, unevictable
/// identity rows and force a later real charge into overflow.
#[test]
fn test_zero_byte_websocket_disconnects_do_not_exhaust_identity_budget() {
    for (bytes_sent, bytes_received) in [(100, 0), (0, 200), (100, 200)] {
        let registry = ChargebackRegistry::new();
        registry.configure(5, 3600, 0, 2, TEST_MAX_BYTES);
        let s = scope();

        // Exercise the registry path used by on_ws_disconnect with bandwidth
        // pricing enabled, across more distinct consumers than max_entries.
        for index in 0..8 {
            registry.record_websocket_bandwidth(
                &s,
                &format!("empty-ws-{index}"),
                "proxy-a",
                "My API",
                0,
                0,
                0.001,
                0.001,
            );
        }
        assert!(registry.entries.is_empty());
        assert_eq!(registry.reserved_entries_for_tests(), 0);
        assert_eq!(registry.retained_bytes_for_tests(), 0);

        registry.render_prometheus().unwrap();
        registry.render_prometheus().unwrap();
        assert_eq!(registry.evict_stale(0), 0);
        assert!(registry.entries.is_empty());
        assert_eq!(registry.reserved_entries_for_tests(), 0);
        assert_eq!(registry.retained_bytes_for_tests(), 0);

        // Either direction alone is activity, even though WebSocket bandwidth
        // does not count a call. Preserve the consumer's own row and counters.
        registry.record_websocket_bandwidth(
            &s,
            "active-ws",
            "proxy-a",
            "My API",
            bytes_sent,
            bytes_received,
            0.001,
            0.001,
        );
        let key = make_key_with_prices(
            "active-ws",
            "proxy-a",
            0,
            ProtocolFamily::Http,
            0.0,
            0.001,
            0.001,
        );
        let entry = registry.entries.get(&key).expect("real charge admitted");
        assert_eq!(entry.call_count.load(Ordering::Relaxed), 0);
        assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), bytes_sent);
        assert_eq!(
            entry.bytes_received_total.load(Ordering::Relaxed),
            bytes_received
        );
        drop(entry);

        // The earlier empty exports cannot acknowledge this later charge.
        let retained_bytes = registry.retained_bytes_for_tests();
        assert!(retained_bytes > 0);
        assert_eq!(registry.evict_stale(0), 0);
        assert_eq!(registry.entries.len(), 1);
        assert!(registry.entries.contains_key(&key));
        assert_eq!(registry.reserved_entries_for_tests(), 1);
        assert_eq!(registry.retained_bytes_for_tests(), retained_bytes);
    }
}

/// Zero bytes alone do not make HTTP calls or stream connections empty records,
/// including when their per-call price is zero.
#[test]
fn test_zero_byte_calls_and_stream_connections_still_consume_identity_budget() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 0, 2, TEST_MAX_BYTES);
    let s = scope();
    registry.record_http(
        &s,
        "http-user",
        "proxy-a",
        "My API",
        200,
        0.0,
        0,
        0,
        0.001,
        0.001,
    );
    registry.record_stream(
        &s,
        "stream-user",
        "proxy-a",
        "My API",
        0.0,
        0,
        0,
        0.001,
        0.001,
    );

    assert_eq!(registry.evict_stale(0), 0);
    assert_eq!(registry.entries.len(), 2);
    assert_eq!(registry.reserved_entries_for_tests(), 2);
    for entry in registry.entries.iter() {
        assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(entry.bytes_sent_total.load(Ordering::Relaxed), 0);
        assert_eq!(entry.bytes_received_total.load(Ordering::Relaxed), 0);
    }
}

/// Distinct identities beyond `max_entries` must not grow the registry, and
/// their charges must survive in the fixed-cardinality aggregate row.
#[test]
fn test_identity_budget_caps_entries_without_losing_charges() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, 2, TEST_MAX_BYTES);

    for index in 0..50 {
        record_identity(&registry, &format!("user-{index}"));
    }

    assert_eq!(
        registry.reserved_entries_for_tests(),
        2,
        "retained-row slots must stop at max_entries"
    );
    // Two ordinary billing rows plus one aggregate overflow row.
    assert_eq!(registry.entries.len(), 3);

    let overflow: u64 = registry
        .entries
        .iter()
        .filter(|entry| entry.value().consumer.as_ref() == OVERFLOW_CONSUMER_SENTINEL)
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum();
    let identity_calls: u64 = registry
        .entries
        .iter()
        .filter(|entry| entry.value().consumer.as_ref() != OVERFLOW_CONSUMER_SENTINEL)
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum();
    assert_eq!(
        overflow + identity_calls,
        50,
        "every billable call must survive admission refusal"
    );
    assert_eq!(overflow, 48);
}

/// An ordinary/external identity equal to the old human-looking overflow label
/// (or to the current internal sentinel string) must never share the aggregate
/// overflow row. The sentinel lives in the digest-form class, so
/// `bounded_billing_identity` remaps those values onto distinct principals.
#[test]
fn test_ordinary_identity_equal_to_overflow_label_does_not_collide() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, 2, TEST_MAX_BYTES);

    const OLD_RESERVED_LOOKING: &str = "__cardinality_overflow__";
    record_identity(&registry, OLD_RESERVED_LOOKING);
    record_identity(&registry, OVERFLOW_CONSUMER_SENTINEL);

    assert_eq!(registry.entries.len(), 2);
    let consumers: Vec<String> = registry
        .entries
        .iter()
        .map(|entry| entry.value().consumer.to_string())
        .collect();
    assert!(
        consumers.iter().any(|c| c == OLD_RESERVED_LOOKING),
        "old human-looking label must remain a verbatim ordinary identity"
    );
    assert!(
        consumers
            .iter()
            .any(|c| c != OLD_RESERVED_LOOKING && c != OVERFLOW_CONSUMER_SENTINEL),
        "sentinel-equal identity must be digested away from the internal overflow row"
    );
    assert!(
        consumers
            .iter()
            .all(|c| c.as_str() != OVERFLOW_CONSUMER_SENTINEL),
        "no real principal may land on the internal overflow sentinel"
    );

    // Saturate the remaining identity slots and force overflow aggregation.
    record_identity(&registry, "user-fill");
    // max_entries=2: OLD + digested-sentinel already occupy both slots, so
    // user-fill and further identities fold into overflow.
    for index in 0..5 {
        record_identity(&registry, &format!("overflow-extra-{index}"));
    }

    let overflow_entry = registry
        .entries
        .iter()
        .find(|entry| entry.value().consumer.as_ref() == OVERFLOW_CONSUMER_SENTINEL)
        .expect("overflow aggregate row must exist after budget exhaustion");
    let overflow_calls = overflow_entry.value().call_count.load(Ordering::Relaxed);
    assert!(
        overflow_calls >= 5,
        "overflow row must retain folded charges, got {overflow_calls}"
    );

    let old_label_calls: u64 = registry
        .entries
        .iter()
        .filter(|entry| entry.value().consumer.as_ref() == OLD_RESERVED_LOOKING)
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum();
    assert_eq!(
        old_label_calls, 1,
        "ordinary identity equal to the old label must keep its own unmerged charge"
    );

    // Identity rows stay at the budget; overflow is fixed-cardinality (one row
    // for these matching non-identity dimensions).
    assert_eq!(registry.reserved_entries_for_tests(), 2);
    assert_eq!(
        registry
            .entries
            .iter()
            .filter(|entry| entry.value().consumer.as_ref() == OVERFLOW_CONSUMER_SENTINEL)
            .count(),
        1
    );
}

/// An operator-configured Consumer username equal to the old reserved-looking
/// label or the current internal sentinel must also stay off the overflow row.
/// Both paths enter the registry through the same billing-identity bound.
#[test]
fn test_configured_consumer_username_equal_to_overflow_label_does_not_collide() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, 4, TEST_MAX_BYTES);

    const OLD_RESERVED_LOOKING: &str = "__cardinality_overflow__";
    // Simulate Consumer.username values that look like (or equal) the overflow
    // representation reaching record_http unchanged.
    record_identity(&registry, OLD_RESERVED_LOOKING);
    record_identity(&registry, OVERFLOW_CONSUMER_SENTINEL);
    record_identity(&registry, "legitimate-consumer");

    let by_consumer: HashMap<String, u64> = registry
        .entries
        .iter()
        .map(|entry| {
            (
                entry.value().consumer.to_string(),
                entry.value().call_count.load(Ordering::Relaxed),
            )
        })
        .collect();

    assert_eq!(by_consumer.get(OLD_RESERVED_LOOKING), Some(&1));
    assert_eq!(by_consumer.get("legitimate-consumer"), Some(&1));
    assert!(
        !by_consumer.contains_key(OVERFLOW_CONSUMER_SENTINEL),
        "configured username equal to the sentinel must not create the overflow row"
    );
    assert_eq!(by_consumer.len(), 3);

    // Force overflow and confirm the username rows stay separate while overflow
    // absorbs only the refused identities.
    registry.configure(5, 3600, 500, 3, TEST_MAX_BYTES);
    for index in 0..10 {
        record_identity(&registry, &format!("extra-{index}"));
    }
    assert_eq!(
        by_consumer_calls(&registry, OLD_RESERVED_LOOKING),
        1,
        "configured username must not merge with overflow charges"
    );
    assert_eq!(by_consumer_calls(&registry, "legitimate-consumer"), 1);
    assert!(by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL) >= 10);
    assert_eq!(
        registry
            .entries
            .iter()
            .filter(|entry| entry.value().consumer.as_ref() == OVERFLOW_CONSUMER_SENTINEL)
            .count(),
        1,
        "overflow aggregation must remain fixed-cardinality"
    );
}

fn by_consumer_calls(registry: &ChargebackRegistry, consumer: &str) -> u64 {
    registry
        .entries
        .iter()
        .filter(|entry| entry.value().consumer.as_ref() == consumer)
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum()
}

/// The retained-byte ceiling is hard: it holds even when the identity slot
/// ceiling is generous.
#[test]
fn test_retained_byte_budget_is_a_hard_ceiling() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, 4096);

    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }

    assert!(
        registry.retained_bytes_for_tests() <= 4096,
        "retained bytes {} exceeded the configured ceiling",
        registry.retained_bytes_for_tests()
    );
}

/// TTL eviction must return capacity so a saturated registry recovers.
#[test]
fn test_eviction_releases_budget_capacity() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, 2, TEST_MAX_BYTES);

    record_identity(&registry, "user-a");
    record_identity(&registry, "user-b");
    assert_eq!(registry.reserved_entries_for_tests(), 2);
    let saturated_bytes = registry.retained_bytes_for_tests();
    assert!(saturated_bytes > 0);

    // Confirm collection first (two delivered exports): idle age alone no
    // longer deletes billing rows (issue #5276).
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();

    // Evict everything (ttl of 0 nanos makes every entry stale).
    registry.evict_stale(0);
    assert_eq!(registry.entries.len(), 0);
    assert_eq!(registry.reserved_entries_for_tests(), 0);
    assert_eq!(registry.retained_bytes_for_tests(), 0);

    record_identity(&registry, "user-c");
    assert_eq!(registry.reserved_entries_for_tests(), 1);
}

/// Saturation must be observable without exporting any raw identity.
#[test]
fn test_registry_saturation_is_exported_without_identities() {
    let registry = ChargebackRegistry::new();
    registry.configure(0, 3600, 0, 1, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    record_identity(&registry, "user-b");

    let prometheus = registry.render_prometheus().unwrap();
    assert!(prometheus.contains("ferrum_api_chargeback_registry_entries 1"));
    assert!(prometheus.contains("ferrum_api_chargeback_registry_max_entries 1"));
    assert!(prometheus.contains("ferrum_api_chargeback_registry_retained_bytes "));
    assert!(prometheus.contains("ferrum_api_chargeback_identity_overflow_total 1"));
    assert!(prometheus.contains("ferrum_api_chargeback_dropped_charges_total 0"));

    let rendered: serde_json::Value =
        serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    assert_eq!(rendered["registry"]["entries"], 1);
    assert_eq!(rendered["registry"]["max_entries"], 1);
    assert_eq!(rendered["registry"]["identity_overflow_total"], 1);
    assert_eq!(rendered["registry"]["dropped_charges_total"], 0);
    assert_eq!(
        rendered["registry"]["overflow_consumer_id"],
        OVERFLOW_CONSUMER_SENTINEL
    );
}

/// A zero budget is a configuration error, not an "unlimited" mode.
#[test]
fn test_zero_budget_values_are_rejected() {
    for key in ["max_entries", "max_retained_bytes"] {
        let config = json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }],
            key: 0,
        });
        let error = ApiChargeback::new(&config, "ferrum")
            .err()
            .expect("zero budget must be rejected");
        assert!(error.contains(key), "unexpected error: {error}");
        assert!(
            error.contains("greater than 0"),
            "unexpected error: {error}"
        );
    }
}

/// The bounded representation must be injective. An actor who knows another
/// principal's long identity must not be able to present that identity's
/// *representation* as a short identity and be billed into the same row.
#[test]
fn test_bounded_identity_representation_is_not_forgeable() {
    let registry = ChargebackRegistry::new();
    let victim = "v".repeat(4096);
    record_identity(&registry, &victim);
    let victim_representation = registry
        .entries
        .iter()
        .next()
        .unwrap()
        .value()
        .consumer
        .to_string();
    assert!(victim_representation.contains("~sha256:"));
    assert!(victim_representation.len() <= 512);

    record_identity(&registry, &victim_representation);
    assert_eq!(
        registry.entries.len(),
        2,
        "a replayed representation must not land in the victim's row"
    );
}

/// Construction must leave the process-global registry untouched: admin
/// validation and staged-but-rejected generations both build an instance, and
/// neither may repoint the budgets the live generation is using.
#[tokio::test]
async fn test_construction_does_not_mutate_shared_registry_budgets() {
    let registry = global_registry();
    let before_entries = registry.max_entries_for_test();
    let before_bytes = registry.max_retained_bytes_for_test();

    let config = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }],
        "max_entries": before_entries + 1234,
        "max_retained_bytes": before_bytes + 4096,
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    assert_eq!(registry.max_entries_for_test(), before_entries);
    assert_eq!(registry.max_retained_bytes_for_test(), before_bytes);

    // Only an accepted generation publishes the tunables.
    plugin.commit_background_tasks();
    assert_eq!(registry.max_entries_for_test(), before_entries + 1234);
    assert_eq!(registry.max_retained_bytes_for_test(), before_bytes + 4096);

    // Restore the process-global defaults for sibling tests in this binary.
    registry.configure(5, 3600, 500, before_entries, before_bytes);
}

/// The identity ceiling must hold under concurrent cold-path inserts, and no
/// billable call may be lost or double-counted while renders run alongside.
#[test]
fn test_identity_budget_holds_under_concurrent_recording_and_render() {
    use std::sync::Barrier;
    use std::thread;

    const THREADS: usize = 8;
    const PER_THREAD: usize = 200;

    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 16, TEST_MAX_BYTES);
    let barrier = Arc::new(Barrier::new(THREADS + 1));

    let mut handles = Vec::new();
    for thread_index in 0..THREADS {
        let registry = Arc::clone(&registry);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for index in 0..PER_THREAD {
                record_identity(&registry, &format!("user-{thread_index}-{index}"));
            }
        }));
    }

    let render_registry = Arc::clone(&registry);
    let render_barrier = Arc::clone(&barrier);
    let renderer = thread::spawn(move || {
        render_barrier.wait();
        for _ in 0..25 {
            render_registry.render_prometheus().unwrap();
            render_registry.render_json().unwrap();
        }
    });

    for handle in handles {
        handle.join().unwrap();
    }
    renderer.join().unwrap();

    assert!(
        registry.reserved_entries_for_tests() <= 16,
        "identity ceiling was exceeded: {}",
        registry.reserved_entries_for_tests()
    );
    assert!(registry.retained_bytes_for_tests() <= TEST_MAX_BYTES);
    let total_calls: u64 = registry
        .entries
        .iter()
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum();
    assert_eq!(
        total_calls,
        (THREADS * PER_THREAD) as u64,
        "every recorded call must be attributed exactly once"
    );
}

/// `max_entries` reserves one slot per complete registry entry key, not per
/// distinct principal. The same identity across multiple billable statuses
/// therefore consumes multiple slots, and a further new status overflows.
#[test]
fn test_same_identity_multi_status_consumes_distinct_entry_slots() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, 2, TEST_MAX_BYTES);
    let s = scope();

    registry.record_http(&s, "alice", "proxy-a", "API", 200, 0.001, 0, 0, 0.0, 0.0);
    registry.record_http(&s, "alice", "proxy-a", "API", 404, 0.001, 0, 0, 0.0, 0.0);

    assert_eq!(
        registry.reserved_entries_for_tests(),
        2,
        "same identity at two statuses must occupy two max_entries slots"
    );
    assert_eq!(registry.entries.len(), 2);
    assert_eq!(by_consumer_calls(&registry, "alice"), 2);

    // A third status for the same principal is a new row and must overflow.
    registry.record_http(&s, "alice", "proxy-a", "API", 500, 0.001, 0, 0, 0.0, 0.0);

    assert_eq!(
        registry.reserved_entries_for_tests(),
        2,
        "max_entries must not grow for the third status row"
    );
    assert_eq!(
        registry.entries.len(),
        3,
        "two ordinary rows plus one overflow aggregate"
    );
    assert_eq!(
        by_consumer_calls(&registry, "alice"),
        2,
        "admitted status rows keep per-identity attribution"
    );
    assert_eq!(
        by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL),
        1,
        "refused new status row loses only per-identity attribution"
    );

    let prometheus = registry.render_prometheus_uncached().unwrap();
    assert!(prometheus.contains(
        "Billing rows (complete registry entry keys) currently retained against max_entries"
    ));
    assert!(prometheus.contains("ferrum_api_chargeback_identity_overflow_total 1"));
    let json: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    assert_eq!(json["registry"]["entries"], 2);
    assert_eq!(json["registry"]["max_entries"], 2);
    assert_eq!(json["registry"]["identity_overflow_total"], 1);
}

/// `DashMap::with_shard_amount` panics when the shard count is not a power of
/// two strictly greater than one. Empty `/charges` helpers must use the
/// dedicated minimum valid shard constant, not `1`.
#[test]
fn test_empty_charges_render_uses_valid_dashmap_shard_amount() {
    const MIN_VALID: usize = 2;
    assert!(
        MIN_VALID.is_power_of_two() && MIN_VALID > 1,
        "DashMap requires a power of two strictly greater than one"
    );
    let source = include_str!("../../../src/plugins/api_chargeback.rs");
    assert!(
        source.contains("EMPTY_CHARGES_RENDER_SHARD_AMOUNT"),
        "empty /charges render must use the dedicated valid shard constant"
    );
    assert!(
        !source.contains("with_shard_amount(1)"),
        "with_shard_amount(1) panics in DashMap; empty render must not use it"
    );
}

/// Authenticated empty `/charges` must not claim the process-global OnceLock.
/// Otherwise a scrape before any `api_chargeback` plugin is configured locks
/// auto sharding in and a later accepted generation cannot honor
/// `PluginHttpClient::pool_shard_amount()`.
#[test]
fn test_unconfigured_charges_render_does_not_claim_global_registry() {
    let claimed_before = try_global_registry().is_some();

    let json = empty_charges_json().expect("empty JSON shape");
    let prom = empty_charges_prometheus().expect("empty Prometheus shape");

    assert_eq!(
        try_global_registry().is_some(),
        claimed_before,
        "empty /charges helpers must not initialize CHARGEBACK_REGISTRY"
    );

    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["currency"], "USD");
    assert!(parsed["consumers"].as_object().unwrap().is_empty());
    assert_eq!(parsed["registry"]["entries"], 0);
    assert_eq!(parsed["registry"]["max_entries"], DEFAULT_MAX_ENTRIES);
    assert_eq!(
        parsed["registry"]["max_retained_bytes"],
        DEFAULT_MAX_RETAINED_BYTES
    );
    assert_eq!(
        parsed["registry"]["overflow_consumer_id"],
        OVERFLOW_CONSUMER_SENTINEL
    );
    assert!(prom.contains("ferrum_api_chargeable_calls_total"));
    assert!(prom.contains(&format!(
        "ferrum_api_chargeback_registry_max_entries {DEFAULT_MAX_ENTRIES}"
    )));
}

/// When the process-global registry is still unset, empty scrapes must leave
/// the first-writer window open so an accepted generation can create the hot
/// map with `PluginHttpClient::pool_shard_amount()`. Creation-time shard amount
/// is what `OnceLock` freezes; pin that contract without racing sibling tests
/// on the process singleton.
#[test]
fn test_request_before_plugin_then_reload_honors_configured_shard_amount() {
    let claimed_before = try_global_registry().is_some();
    let _ = empty_charges_json().unwrap();
    let _ = empty_charges_prometheus().unwrap();
    assert_eq!(
        try_global_registry().is_some(),
        claimed_before,
        "pre-plugin /charges must remain non-owning"
    );

    const CONFIGURED_SHARDS: usize = 64;
    let registry = ChargebackRegistry::with_shard_amount(CONFIGURED_SHARDS);
    assert_eq!(
        registry.shard_amount_for_tests(),
        CONFIGURED_SHARDS,
        "owning construction must size the entry map with the configured shard count"
    );

    let plugin_source = include_str!("../../../src/plugins/api_chargeback.rs");
    assert!(
        plugin_source.contains("global_registry_with_shard_amount(shard_amount)"),
        "ApiChargeback::new_with_shard_amount must pass the configured shard count into owning init"
    );
    let factory = include_str!("../../../src/plugins/mod.rs");
    assert!(
        factory.contains("api_chargeback::ApiChargeback::new_with_shard_amount")
            && factory.contains("http_client.pool_shard_amount()"),
        "plugin factory must thread pool_shard_amount into api_chargeback construction"
    );

    // Construction still resolves the (possibly already-created) singleton
    // without panicking; shard count stays whatever the first owning writer set.
    let config = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }],
    });
    let plugin =
        ApiChargeback::new_with_shard_amount(&config, "ferrum", CONFIGURED_SHARDS).unwrap();
    assert_eq!(
        plugin.registry_shard_amount_for_tests(),
        global_registry().shard_amount_for_tests()
    );
}

/// Issue #7109: shared Admin / CP / config-load validation must never claim
/// the process-global registry — neither for a config it rejects nor for one
/// it accepts — so the first accepted generation sizes the hot map with the
/// node's configured shard count. The `OnceLock` is shared by every test in
/// this binary, so the assertions run in a fresh child process.
#[test]
fn validation_never_claims_the_global_registry() {
    const CHILD: &str = "FERRUM_TEST_CHARGEBACK_REGISTRY_CHILD";
    const CONFIGURED_SHARDS: usize = 64;
    if std::env::var_os(CHILD).is_some() {
        assert!(
            try_global_registry().is_none(),
            "a fresh process starts with the registry unclaimed"
        );
        let valid = json!({
            "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.001 }],
        });
        ferrum_edge::plugins::validate_plugin_config("api_chargeback", &valid)
            .expect("valid config passes validation");
        for invalid in [
            json!({ "currency": "" }),
            json!({ "pricing_tiers": [{ "status_codes": [200], "price_per_call": -1.0 }] }),
            json!({}),
            json!({ "unknown_key": true, "pricing_tiers": [] }),
        ] {
            ferrum_edge::plugins::validate_plugin_config("api_chargeback", &invalid)
                .expect_err("invalid config is rejected");
            assert!(
                ApiChargeback::new_with_shard_amount(&invalid, "ferrum", CONFIGURED_SHARDS)
                    .is_err(),
                "invalid config fails construction"
            );
        }
        assert!(
            try_global_registry().is_none(),
            "validation and failed construction must leave the registry unclaimed"
        );

        let plugin = ApiChargeback::new_with_shard_amount(&valid, "ferrum", CONFIGURED_SHARDS)
            .expect("accepted construction");
        assert_eq!(
            plugin.registry_shard_amount_for_tests(),
            CONFIGURED_SHARDS,
            "the first accepted construction sizes the registry"
        );
        assert!(try_global_registry().is_some());
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("unit::plugins::api_chargeback_tests::validation_never_claims_the_global_registry")
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

/// Admin `GET /charges` must use the non-owning try path, not claim the
/// registry with auto sharding.
#[test]
fn test_admin_charges_path_is_non_owning_when_unconfigured() {
    let admin = include_str!("../../../src/admin/mod.rs");
    let charges_idx = admin
        .find("if path == \"/charges\" && method == Method::GET")
        .expect("/charges handler");
    let next_route = admin[charges_idx + 1..]
        .find("if path == \"/charges/sink/status\"")
        .map(|offset| charges_idx + 1 + offset)
        .unwrap_or(admin.len());
    let charges_block = &admin[charges_idx..next_route];
    assert!(
        charges_block.contains("try_global_registry"),
        "GET /charges must use try_global_registry"
    );
    // The route hands the optional registry to `charges_response`, which renders
    // the empty shapes when no plugin has configured the registry.
    let renderer_idx = admin
        .find("async fn charges_response(")
        .expect("charges_response renderer");
    let renderer_end = admin[renderer_idx..]
        .find("\n}\n")
        .map(|offset| renderer_idx + offset)
        .expect("charges_response body end");
    let renderer = &admin[renderer_idx..renderer_end];
    assert!(
        renderer.contains("empty_charges_json") && renderer.contains("empty_charges_prometheus"),
        "GET /charges must render empty shapes without claiming the registry"
    );
    // `try_global_registry()` contains the substring `global_registry()`; strip
    // the non-owning helper so this assertion only catches owning calls.
    for (label, block) in [("route", charges_block), ("renderer", renderer)] {
        let without_try = block.replace("try_global_registry()", "");
        assert!(
            !without_try.contains("global_registry()"),
            "GET /charges {label} must not call owning global_registry()"
        );
    }
}

// ---------------------------------------------------------------------------
// `/charges` billing-row schema projection (issue #3312)
// ---------------------------------------------------------------------------

/// Minimal config that satisfies the "at least one pricing dimension" rule.
fn priced_config(extra: serde_json::Value) -> serde_json::Value {
    let mut config = json!({
        "pricing_tiers": [{ "status_codes": [200], "price_per_call": 0.5 }]
    });
    if let Some(object) = extra.as_object() {
        for (key, value) in object {
            config[key.as_str()] = value.clone();
        }
    }
    config
}

/// Render one HTTP billing row under `schema`, returning the proxy row.
fn projected_charges_row(schema: serde_json::Value) -> serde_json::Value {
    let plugin = ApiChargeback::new(&priced_config(json!({ "schema": schema })), "ferrum")
        .expect("schema compiles");
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.configure_render_schema(plugin.render_schema().cloned());
    registry.record_http(
        &scope(),
        "alice",
        "proxy-a",
        "My API",
        200,
        0.5,
        10,
        20,
        0.0,
        0.0,
    );
    let document: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    document["consumers"]["alice"]["proxies"]["proxy-a"].clone()
}

#[test]
fn test_charges_row_default_render_is_unprojected() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope(),
        "alice",
        "proxy-a",
        "My API",
        200,
        0.5,
        10,
        20,
        0.0,
        0.0,
    );
    let document: serde_json::Value =
        serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
    let row = &document["consumers"]["alice"]["proxies"]["proxy-a"];
    assert_eq!(row["proxy_id"], json!("proxy-a"));
    assert_eq!(row["proxy_name"], json!("My API"));
    assert_eq!(row["currency"], json!("USD"));
    assert_eq!(row["protocol_family"], json!("http"));
    assert_eq!(row["total_calls"], json!(1));
    assert!(row["by_status"].is_object());
    assert!(row["bandwidth"].is_object());
    // No stream activity — the sub-object stays absent, as before.
    assert!(row.get("stream").is_none());
}

#[test]
fn test_charges_row_identity_projection_matches_the_native_row() {
    // `ChargebackProxyRow` has two independent hand-written emitters:
    // `to_native_json` (no schema configured) and the
    // `SchemaSerializable::serialize_native` arms driven by
    // `CHARGEBACK_REPORT_FIELDS`. A member added to one and missed on the other
    // would keep appearing in the default `/charges` document while silently
    // vanishing for every operator running a projection. An identity schema
    // must therefore reproduce the native row exactly.
    fn render_row(schema: Option<serde_json::Value>) -> serde_json::Value {
        let registry = ChargebackRegistry::new();
        registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
        if let Some(schema) = schema {
            let plugin = ApiChargeback::new(&priced_config(json!({ "schema": schema })), "ferrum")
                .expect("schema compiles");
            registry.configure_render_schema(plugin.render_schema().cloned());
        }
        registry.record_http(
            &scope(),
            "alice",
            "proxy-a",
            "My API",
            200,
            0.5,
            10,
            20,
            0.001,
            0.002,
        );
        // Stream activity on the same proxy/currency/namespace merges into one
        // aggregate, so the conditional `stream` member and the "mixed"
        // protocol family are exercised too.
        registry.record_stream(
            &scope(),
            "alice",
            "proxy-a",
            "My API",
            0.25,
            30,
            40,
            0.001,
            0.002,
        );
        let document: serde_json::Value =
            serde_json::from_str(&registry.render_json_uncached().unwrap()).unwrap();
        document["consumers"]["alice"]["proxies"]["proxy-a"].clone()
    }

    let native = render_row(None);
    // Every conditional member must actually be present, or the parity check
    // below would pass vacuously.
    assert!(native.get("stream").is_some(), "native row: {native}");
    assert_eq!(native["protocol_family"], json!("mixed"));

    let projected = render_row(Some(json!({})));
    assert_eq!(
        projected, native,
        "identity projection must reproduce the native billing row"
    );
}

#[test]
fn test_charges_row_projection_renames_omits_and_adds() {
    let row = projected_charges_row(json!({
        "rename": { "proxy_id": "route_id", "total_charges": "amount" },
        "omit": ["by_status"],
        "static_fields": { "ledger": "prod" },
        "derived_fields": [{ "name": "record_kind", "kind": "summary_kind" }]
    }));
    assert_eq!(row["route_id"], json!("proxy-a"));
    assert!(row.get("proxy_id").is_none());
    assert_eq!(row["amount"], json!(0.5));
    assert!(row.get("total_charges").is_none());
    assert!(row.get("by_status").is_none());
    assert_eq!(row["ledger"], json!("prod"));
    assert_eq!(row["record_kind"], json!("chargeback_proxy"));
    // Untouched natives keep their names and values.
    assert_eq!(row["proxy_name"], json!("My API"));
    assert_eq!(row["namespace"], json!("ferrum"));
}

#[test]
fn test_charges_projection_does_not_alter_registry_keys_or_accounting() {
    let plugin = ApiChargeback::new(
        &priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
        "ferrum",
    )
    .expect("schema compiles");
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.configure_render_schema(plugin.render_schema().cloned());
    registry.record_http(
        &scope(),
        "alice",
        "proxy-a",
        "My API",
        200,
        0.5,
        10,
        20,
        0.0,
        0.0,
    );

    // The registry entry key and the accounted charge are untouched — only the
    // rendered representation moved.
    let key = make_key_with_prices("alice", "proxy-a", 200, ProtocolFamily::Http, 0.5, 0.0, 0.0);
    let entry = registry
        .entries
        .get(&key)
        .expect("billing row keyed natively");
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 1);
    assert_eq!(&*entry.proxy_id, "proxy-a");
    // Prometheus label sets are likewise unaffected by the JSON projection.
    let exposition = registry.render_prometheus_uncached().unwrap();
    assert!(exposition.contains("proxy_id=\"proxy-a\""), "{exposition}");
    assert!(!exposition.contains("route_id="), "{exposition}");
}

#[test]
fn test_charges_projection_change_invalidates_render_cache() {
    let registry = ChargebackRegistry::new();
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope(),
        "alice",
        "proxy-a",
        "My API",
        200,
        0.5,
        10,
        20,
        0.0,
        0.0,
    );
    let before = registry.render_json().unwrap();
    assert!(before.contains("\"proxy_id\""));

    let plugin = ApiChargeback::new(
        &priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
        "ferrum",
    )
    .expect("schema compiles");
    registry.configure_render_schema(plugin.render_schema().cloned());
    let after = registry.render_json().unwrap();
    assert!(after.contains("\"route_id\""), "{after}");
    assert!(!after.contains("\"proxy_id\""), "{after}");

    // Removing the projection restores the native document.
    registry.configure_render_schema(None);
    let restored = registry.render_json().unwrap();
    assert!(restored.contains("\"proxy_id\""), "{restored}");
}

#[test]
fn test_charges_schema_rejects_unrepresentable_shapes() {
    for (schema, needle) in [
        (
            json!({ "summary_type": "http" }),
            "`summary_type` is not supported",
        ),
        (
            json!({ "metadata": { "mode": "flatten" } }),
            "`metadata` policy is not supported",
        ),
        (
            json!({ "order": ["proxy_id", "*"] }),
            "`order` is not supported",
        ),
        (
            json!({ "timestamp_format": "epoch_ms" }),
            "`timestamp_format` is not supported",
        ),
        (
            json!({ "derived_fields": [{ "name": "host", "kind": "backend_host" }] }),
            "not representable from a chargeback billing row",
        ),
        (
            json!({ "omit": ["latency_total_ms"] }),
            "schema `omit` references unknown field \"latency_total_ms\"",
        ),
        (
            json!({ "static_fields": { "api_secret": "x" } }),
            "matches a sensitive-data substring",
        ),
        (
            json!({ "rename": { "proxy_id": "namespace" } }),
            "duplicate output key \"namespace\"",
        ),
    ] {
        let err = ApiChargeback::new(&priced_config(json!({ "schema": schema })), "ferrum")
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {schema}"));
        assert!(err.contains(needle), "needle={needle}, got: {err}");
    }
}

#[test]
fn test_charges_schema_and_schema_ref_are_mutually_exclusive() {
    let err = ApiChargeback::new(
        &priced_config(json!({ "schema": {}, "schema_ref": "shared" })),
        "ferrum",
    )
    .err()
    .unwrap();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn test_charges_projection_must_agree_across_enabled_instances() {
    // Two *global* instances also trip the exactly-once rule, so assert on the
    // projection error specifically rather than on overall failure.
    let config = GatewayConfig {
        plugin_configs: vec![
            chargeback_plugin_config(
                "cb-a",
                priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
            ),
            chargeback_plugin_config(
                "cb-b",
                priced_config(json!({ "schema": { "rename": { "proxy_id": "route" } } })),
            ),
        ],
        ..GatewayConfig::default()
    };
    let errors = ferrum_edge::plugins::api_chargeback::validate_composition(&config)
        .expect_err("disagreeing projections must be rejected");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("render projection must match")),
        "{errors:?}"
    );

    // Identical projections raise no projection error.
    let config = GatewayConfig {
        plugin_configs: vec![
            chargeback_plugin_config(
                "cb-a",
                priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
            ),
            chargeback_plugin_config(
                "cb-b",
                priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
            ),
        ],
        ..GatewayConfig::default()
    };
    let matching = ferrum_edge::plugins::api_chargeback::validate_composition(&config)
        .err()
        .unwrap_or_default();
    assert!(
        !matching
            .iter()
            .any(|error| error.contains("render projection must match")),
        "{matching:?}"
    );
}

/// Deleting the final enabled `api_chargeback` instance must clear the
/// process-global `/charges` render projection on accepted-generation commit.
/// Retained billing rows stay; only the projection is unpublished.
#[tokio::test]
async fn test_deleting_final_chargeback_clears_render_projection_on_commit() {
    const CONSUMER: &str = "projection-delete-consumer";
    const PROXY_ID: &str = "projection-delete-proxy";
    const PLUGIN_ID: &str = "projection-delete-chargeback";

    let proxy = chargeback_chain_proxy(PROXY_ID, "/projection-delete", PLUGIN_ID);
    let plugin_config = chargeback_chain_plugin(
        PLUGIN_ID,
        PROXY_ID,
        "USD",
        priced_config(json!({
            "schema": { "rename": { "proxy_id": "route_id" } }
        })),
    );
    let with_chargeback = GatewayConfig {
        proxies: vec![proxy],
        plugin_configs: vec![plugin_config],
        ..GatewayConfig::default()
    };
    let cache = PluginCache::new(&with_chargeback).expect("chargeback cache with projection");
    let plugin = cache
        .get_plugins("ferrum", PROXY_ID)
        .iter()
        .find(|plugin| plugin.name() == "api_chargeback")
        .cloned()
        .expect("chargeback plugin");
    plugin
        .log(&make_summary(PROXY_ID, PROXY_ID, Some(CONSUMER), 200))
        .await;

    let projected = global_registry().render_json_uncached().unwrap();
    assert!(
        projected.contains("\"route_id\""),
        "accepted generation must publish the projection\n{projected}"
    );
    assert!(
        !projected.contains("\"proxy_id\""),
        "projected document must rename proxy_id\n{projected}"
    );

    // Drop the only enabled instance (proxy association + plugin config).
    // Retained rows survive; the projection must not — commit has no plugin
    // callback when zero instances remain.
    let mut bare_proxy = chargeback_chain_proxy(PROXY_ID, "/projection-delete", PLUGIN_ID);
    bare_proxy.plugins.clear();
    let without_chargeback = GatewayConfig {
        proxies: vec![bare_proxy],
        plugin_configs: vec![],
        ..GatewayConfig::default()
    };
    cache
        .rebuild(&without_chargeback)
        .expect("generation without api_chargeback");

    assert!(
        cache
            .get_plugins("ferrum", PROXY_ID)
            .iter()
            .all(|plugin| plugin.name() != "api_chargeback"),
        "accepted generation must retain no enabled api_chargeback instance"
    );

    let restored = global_registry().render_json_uncached().unwrap();
    assert!(
        restored.contains("\"proxy_id\""),
        "zero-instance commit must publish projection absence\n{restored}"
    );
    assert!(
        !restored.contains("\"route_id\""),
        "stale projection must not survive final-instance delete\n{restored}"
    );
    let document: serde_json::Value = serde_json::from_str(&restored).unwrap();
    assert_eq!(
        document["consumers"][CONSUMER]["proxies"][PROXY_ID]["total_calls"],
        json!(1),
        "retained accounting must survive projection clear"
    );
}

/// A JSON render that snapped a prior schema must never repopulate `json_cache`
/// after a projection transition. Coverage is generation-mismatch based, not
/// timing-based.
#[test]
fn test_stale_projection_render_cannot_repopulate_json_cache() {
    let registry = ChargebackRegistry::new();
    registry.configure(60, 3600, 500, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    registry.record_http(
        &scope(),
        "alice",
        "proxy-a",
        "My API",
        200,
        0.5,
        10,
        20,
        0.0,
        0.0,
    );

    let projected = ApiChargeback::new(
        &priced_config(json!({ "schema": { "rename": { "proxy_id": "route_id" } } })),
        "ferrum",
    )
    .expect("schema compiles");
    registry.configure_render_schema(projected.render_schema().cloned());

    let stale_meta = registry.proxy_metadata_generation_for_tests();
    let stale_schema = registry.render_schema_generation_for_tests();
    let stale_body = registry
        .render_json_uncached()
        .expect("projected render under snapped schema");
    assert!(
        stale_body.contains("\"route_id\""),
        "in-flight body must be under the prior projection\n{stale_body}"
    );

    // Schema transition: clears cache and advances projection generation.
    registry.configure_render_schema(None);
    let native = registry.render_json().expect("native render after clear");
    assert!(
        native.contains("\"proxy_id\""),
        "post-transition cache must be native\n{native}"
    );
    assert!(
        !native.contains("\"route_id\""),
        "post-transition cache must not carry the prior projection\n{native}"
    );

    // Completing the in-flight prior-schema render must be refused.
    assert!(
        !registry.try_store_json_cache_for_tests(stale_meta, stale_schema, stale_body),
        "generation mismatch must reject stale-cache repopulation"
    );

    let after = registry
        .render_json()
        .expect("cache hit after rejected stale store");
    assert_eq!(
        after, native,
        "rejected stale store must leave the post-transition document cached"
    );
    assert!(
        after.contains("\"proxy_id\""),
        "live cache must remain native\n{after}"
    );
    assert!(
        !after.contains("\"route_id\""),
        "prior-schema document must not reappear\n{after}"
    );
}

fn chargeback_plugin_config(id: &str, config: serde_json::Value) -> PluginConfig {
    serde_json::from_value(json!({
        "id": id,
        "plugin_name": "api_chargeback",
        "namespace": "ferrum",
        "config": config,
        "scope": "global",
        "enabled": true
    }))
    .expect("test plugin config")
}

#[tokio::test]
async fn explicit_zero_tier_records_a_call_in_the_shared_registry() {
    use ferrum_edge::plugins::chargeback::pricing::PricingConfig;

    let config = json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 0}]});
    let pricing = PricingConfig::from_config(&config, "api_chargeback").unwrap();
    assert!(pricing.has_any_pricing());
    assert!(pricing.compute_http(404, 0, 0).is_none());
    let free = pricing.compute_http(200, 0, 0).unwrap();
    assert_eq!(free.call_count, 1);
    assert_eq!(free.charge_total, 0.0);

    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let summary = make_summary(
        "zero-price-presence",
        "Free API",
        Some("zero-tier-user"),
        200,
    );
    plugin.log(&summary).await;
    let registry = global_registry();
    let rows: Vec<_> = registry
        .entries
        .iter()
        .filter(|entry| entry.proxy_id.as_ref() == "zero-price-presence")
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_count.load(Ordering::Relaxed), 1);
}

// --- Issue #5238: each render cache honors `cache_invalidation_min_age_ms`
//     against its OWN timestamp ---

/// A JSON-only collector must get the documented minimum-age protection even
/// when no Prometheus scrape has ever populated the other cache.
#[test]
fn test_json_cache_honors_min_age_without_a_prometheus_scrape() {
    let registry = ChargebackRegistry::new();
    // Long render TTL and a long invalidation floor: nothing below may rebuild
    // the JSON document.
    registry.configure(600, 3600, 600_000, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    record_payment(&registry, &s, "Payments", 1.0);

    let first = registry.render_json().unwrap();
    let repeat = registry.render_json().unwrap();
    assert_eq!(first, repeat, "an unchanged registry reuses its cache");

    // A billed request lands while the JSON document is far younger than the
    // configured floor. Before the fix this cleared the JSON cache because the
    // ABSENT Prometheus cache was treated as aged.
    record_payment(&registry, &s, "Payments", 1.0);
    let after_record = registry.render_json().unwrap();
    assert_eq!(
        after_record, first,
        "a JSON document younger than cache_invalidation_min_age_ms must survive a record"
    );

    // With no floor the same record may invalidate, and the document rebuilds.
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_payment(&registry, &s, "Payments", 1.0);
    let rebuilt = registry.render_json().unwrap();
    assert_ne!(
        rebuilt, first,
        "a zero minimum age lets a record invalidate the JSON cache"
    );
    let parsed: serde_json::Value = serde_json::from_str(&rebuilt).unwrap();
    assert_eq!(
        parsed["consumers"]["alice"]["proxies"]["payments"]["total_calls"],
        3
    );
}

/// The Prometheus cache keeps the same protection, independently of JSON.
#[test]
fn test_prometheus_cache_honors_min_age_without_a_json_scrape() {
    let registry = ChargebackRegistry::new();
    registry.configure(600, 3600, 600_000, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    record_payment(&registry, &s, "Payments", 1.0);

    let first = registry.render_prometheus().unwrap();
    record_payment(&registry, &s, "Payments", 1.0);
    let after_record = registry.render_prometheus().unwrap();
    assert_eq!(
        after_record, first,
        "a Prometheus document younger than the floor must survive a record"
    );
}

/// Interleaved collectors must not steal one another's protection: neither
/// format's cache lifetime may depend on whether the other is being scraped.
#[test]
fn test_render_caches_age_out_independently_per_format() {
    let registry = ChargebackRegistry::new();
    // Zero floor: every record invalidates whatever cache is populated, which
    // isolates the cross-format defect from minimum-age timing.
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let s = scope();
    record_payment(&registry, &s, "Payments", 1.0);

    let prom_first = registry.render_prometheus().unwrap();
    let json_first = registry.render_json().unwrap();

    record_payment(&registry, &s, "Payments", 1.0);
    let prom_second = registry.render_prometheus().unwrap();
    let json_second = registry.render_json().unwrap();
    assert_ne!(
        prom_first, prom_second,
        "prometheus must observe the record made after its cache was built"
    );
    assert_ne!(
        json_first, json_second,
        "json must observe the record made after its cache was built"
    );

    // Both documents are brand new now. Raising the floor must protect BOTH,
    // regardless of scrape order.
    registry.configure(600, 3600, 600_000, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_payment(&registry, &s, "Payments", 1.0);
    assert_eq!(registry.render_json().unwrap(), json_second);
    assert_eq!(registry.render_prometheus().unwrap(), prom_second);
}

// --- Issue #5276: idle-age eviction requires collection acknowledgement ---

/// An idle entry no completed export has collected must survive eviction, and
/// must be reported as uncollected rather than silently deleted.
#[test]
fn test_uncollected_idle_entry_is_retained_by_eviction() {
    let registry = ChargebackRegistry::new();
    // Zero stale TTL: every entry is idle, so the eviction pass each export
    // runs before rendering also refreshes the uncollected count.
    registry.configure(600, 0, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    assert_eq!(registry.entries.len(), 1);

    // Idle under a zero TTL, but nothing has exported it yet.
    let evicted = registry.evict_stale(0);
    assert_eq!(evicted, 0, "an uncollected row must not be evicted");
    assert_eq!(registry.entries.len(), 1);
    assert_eq!(registry.reserved_entries_for_tests(), 1);

    let document = registry.render_json().unwrap();
    let rendered: serde_json::Value = serde_json::from_str(&document).unwrap();
    let status = &rendered["registry"];
    assert_eq!(status["uncollected_retained_entries"], 1);
    let row = &rendered["consumers"]["user-a"]["proxies"]["proxy-a"];
    assert_eq!(row["total_calls"], 1, "the retained row stays billable");

    // One delivery does not confirm collection; a second one (here a cached
    // re-serve of the same document) does, so the next pass may reclaim it.
    assert_eq!(registry.evict_stale(0), 0);
    registry.render_json().unwrap();
    assert_eq!(registry.evict_stale(0), 1);
    assert!(registry.entries.is_empty());
    assert_eq!(registry.reserved_entries_for_tests(), 0);
}

/// A charge recorded AFTER the last export is uncollected again, so the row
/// must survive the next eviction even though an earlier export saw an older
/// value.
#[test]
fn test_charges_recorded_after_the_last_export_survive_eviction() {
    let registry = ChargebackRegistry::new();
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    registry.render_prometheus().unwrap();

    // The second call postdates the collection watermark.
    record_identity(&registry, "user-a");
    assert_eq!(registry.evict_stale(0), 0);
    let calls = registry
        .entries
        .iter()
        .next()
        .map(|entry| entry.call_count.load(Ordering::Relaxed));
    assert_eq!(calls, Some(2), "the second billed call is retained");

    // Collect again (twice, to confirm), and the row becomes reclaimable.
    registry.render_json().unwrap();
    registry.render_json().unwrap();
    assert_eq!(registry.evict_stale(0), 1);
}

/// A recorder that computed an older timestamp before another same-row update
/// must not overwrite the newer timestamp after the export watermark advances.
#[test]
fn test_delayed_row_timestamp_cannot_make_uncollected_update_evictable() {
    let registry = ChargebackRegistry::new();
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    let earlier_timestamp = registry
        .entries
        .iter()
        .next()
        .expect("recorded row exists")
        .last_updated
        .load(Ordering::Relaxed);
    registry.render_json().unwrap();

    // This update happens after the accepted export and is absent from it.
    record_identity(&registry, "user-a");
    let entry = registry.entries.iter().next().expect("recorded row exists");
    let newer_timestamp = entry.last_updated.load(Ordering::Relaxed);
    assert_eq!(entry.call_count.load(Ordering::Relaxed), 2);

    // Model a recorder that began before the export, then was delayed until
    // afterward to publish its previously captured time.
    entry.publish_timestamp(earlier_timestamp);

    assert_eq!(
        entry.last_updated.load(Ordering::Relaxed),
        newer_timestamp,
        "a delayed older timestamp must not move the row behind the watermark"
    );
    drop(entry);
    assert_eq!(
        registry.evict_stale(0),
        0,
        "the uncollected update must remain protected from eviction"
    );
    assert_eq!(registry.entries.len(), 1);
}

/// Both export formats acknowledge collection, so a JSON-only collector and a
/// Prometheus-only collector each keep the registry draining normally.
#[test]
fn test_either_export_format_acknowledges_collection() {
    for json_collector in [true, false] {
        let registry = ChargebackRegistry::new();
        registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
        record_identity(&registry, "user-a");
        for _ in 0..2 {
            if json_collector {
                registry.render_json().unwrap();
            } else {
                registry.render_prometheus().unwrap();
            }
        }
        let evicted = registry.evict_stale(0);
        assert_eq!(
            evicted, 1,
            "a completed export acknowledges collection (json={json_collector})"
        );
    }
}

/// A render that fails closed on a non-finite monetary value never reached a
/// collector, so it must not acknowledge collection.
#[test]
fn test_failed_render_does_not_acknowledge_collection() {
    let registry = ChargebackRegistry::new();
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    // Two calls at `f64::MAX` overflow `checked_mul_quantity` to infinity, so
    // both renders fail closed before any document is produced.
    let poison = f64::MAX;
    registry.record_http(
        &scope(),
        "alice",
        "proxy-poison",
        "API",
        200,
        poison,
        0,
        0,
        0.0,
        0.0,
    );
    let key = make_key_with_prices(
        "alice",
        "proxy-poison",
        200,
        ProtocolFamily::Http,
        poison,
        0.0,
        0.0,
    );
    // Release the shard guard before eviction takes the same shard's write lock.
    let entry = registry.entries.get(&key).unwrap();
    entry.call_count.store(2, Ordering::Relaxed);
    drop(entry);

    assert!(registry.render_prometheus().is_err());
    assert!(registry.render_json().is_err());
    let evicted = registry.evict_stale(0);
    assert_eq!(evicted, 0, "a failed export acknowledges nothing");
    assert_eq!(registry.entries.len(), 1);
}

/// The uncollected count is exported as a fixed-cardinality, identity-free
/// Prometheus gauge alongside the other registry saturation series.
#[test]
fn test_uncollected_retained_entries_is_exported_without_identities() {
    let registry = ChargebackRegistry::new();
    registry.configure(0, 0, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    record_identity(&registry, "user-b");

    let prometheus = registry.render_prometheus().unwrap();
    let gauge = "ferrum_api_chargeback_uncollected_retained_entries";
    let line = prometheus
        .lines()
        .find(|l| l.starts_with(gauge))
        .unwrap_or_else(|| panic!("missing {gauge}\n{prometheus}"));
    assert!(line.ends_with(" 2"), "both idle rows are uncollected");
    assert!(prometheus.contains(&format!("# TYPE {gauge} gauge")));
    assert!(!line.contains("consumer="), "the gauge carries no labels");
}

// --- Production-launch review fixes ---

/// A one-proxy gateway configuration whose `api_chargeback` uses `pricing`.
fn reservation_config(
    proxy_id: &str,
    proxy_name: &str,
    pricing: serde_json::Value,
) -> GatewayConfig {
    let mut proxy = chargeback_chain_proxy(proxy_id, "/billing", "cb-reserve");
    proxy.name = Some(proxy_name.to_string());
    GatewayConfig {
        proxies: vec![proxy],
        plugin_configs: vec![chargeback_chain_plugin(
            "cb-reserve",
            proxy_id,
            "USD",
            pricing,
        )],
        ..GatewayConfig::default()
    }
}

fn with_reservation_budget(config: &GatewayConfig, budget: usize) -> GatewayConfig {
    let mut config = config.clone();
    for plugin in &mut config.plugin_configs {
        if plugin.plugin_name == "api_chargeback" {
            plugin.config["max_retained_bytes"] = json!(budget);
        }
    }
    config
}

fn reserve_generation(
    registry: &Arc<ChargebackRegistry>,
    config: &GatewayConfig,
) -> ferrum_edge::plugins::api_chargeback::OverflowReservation {
    let reservation = registry
        .prepare_overflow_reservations(&with_reservation_budget(
            config,
            registry.max_retained_bytes_for_test(),
        ))
        .unwrap_or_else(|error| panic!("reserve generation: {error}"));
    reservation.activate();
    reservation
}

fn total_registry_calls(registry: &ChargebackRegistry) -> u64 {
    registry
        .entries
        .iter()
        .map(|entry| entry.value().call_count.load(Ordering::Relaxed))
        .sum()
}

/// api_chargeback-SOL-1 / PR6842-SOL-1: the configured overflow matrix is
/// reserved before ordinary rows can consume it, so every refused tuple —
/// including ones first seen after saturation — folds into an overflow row
/// instead of being dropped.
#[test]
fn test_reserved_overflow_matrix_absorbs_every_refused_tuple() {
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let config = reservation_config(
        "proxy-a",
        "My API",
        json!({"pricing_tiers": [{"status_codes": [200, 201, 202], "price_per_call": 0.00001}]}),
    );
    let matrix = overflow_reservation_matrix(&config);
    assert_eq!(matrix.len(), 3, "one overflow row per priced status");
    let matrix_bytes: usize = matrix.values().sum();
    let budget = 4096;
    assert!(
        2 * matrix_bytes <= budget,
        "the scenario budget admits the protected matrix ({matrix_bytes} bytes)"
    );

    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, budget);
    let _reservation = reserve_generation(&registry, &config);
    assert_eq!(registry.retained_bytes_for_tests(), matrix_bytes);

    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }
    // Tuples first seen after the ordinary share is exhausted.
    for status in [201, 202] {
        registry.record_http(
            &scope(),
            &format!("late-{status}"),
            "proxy-a",
            "My API",
            status,
            0.00001,
            0,
            0,
            0.0,
            0.0,
        );
    }

    assert!(registry.retained_bytes_for_tests() <= budget);
    assert_eq!(
        total_registry_calls(&registry),
        502,
        "no billable call is lost"
    );
    assert!(matrix.keys().all(|key| registry.entries.contains_key(key)));
    let rendered: serde_json::Value =
        serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    assert_eq!(rendered["registry"]["dropped_charges_total"], 0);
}

/// The overflow matrix covers bandwidth-only statuses with one shared row and
/// a stream proxy with its single stream row.
#[test]
fn test_overflow_matrix_is_bounded_by_configuration() {
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let http = reservation_config(
        "proxy-bw",
        "Bandwidth API",
        json!({
            "pricing_tiers": [{"status_codes": [200, 204], "price_per_call": 0.001}],
            "bandwidth_pricing": {"price_per_byte_received": 0.000001}
        }),
    );
    assert_eq!(
        overflow_reservation_matrix(&http).len(),
        3,
        "two priced statuses plus the shared status-0 bandwidth row"
    );

    let stream = GatewayConfig {
        proxies: vec![chargeback_chain_stream_proxy("proxy-tcp", "cb-stream")],
        plugin_configs: vec![chargeback_chain_plugin(
            "cb-stream",
            "proxy-tcp",
            "USD",
            json!({
                "stream_connection_pricing": {"price_per_connection": 0.5},
                "bandwidth_pricing": {"price_per_byte_sent": 0.000001}
            }),
        )],
        ..GatewayConfig::default()
    };
    assert_eq!(overflow_reservation_matrix(&stream).len(), 1);
}

/// A `max_retained_bytes` that cannot hold twice the overflow matrix (the live
/// generation plus a pricing reload's next one) is refused at admission.
#[test]
fn test_budget_below_twice_the_overflow_matrix_is_refused() {
    use ferrum_edge::plugins::api_chargeback::validate_composition;

    let pricing = |budget: u64| {
        json!({
            "pricing_tiers": [{"status_codes": [200, 201, 202], "price_per_call": 0.00001}],
            "max_retained_bytes": budget
        })
    };
    let errors = validate_composition(&reservation_config("proxy-a", "My API", pricing(2048)))
        .expect_err("a budget below twice the matrix must be refused");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("`max_retained_bytes`") && error.contains("overflow")),
        "{errors:?}"
    );
    validate_composition(&reservation_config("proxy-a", "My API", pricing(4096)))
        .unwrap_or_else(|errors| panic!("a budget holding the matrix is admitted: {errors:?}"));
}

fn single_tier_config(price_per_call: f64) -> GatewayConfig {
    reservation_config(
        "proxy-a",
        "My API",
        json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": price_per_call}]}),
    )
}

fn dropped_charges(registry: &ChargebackRegistry) -> serde_json::Value {
    let rendered: serde_json::Value =
        serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    rendered["registry"]["dropped_charges_total"].clone()
}

/// PR6842-SOL-1 (round 2): a reload whose new overflow rows do not fit beside
/// the billing state the registry already retains is refused before it is
/// published, instead of reserving bytes retained history occupies and then
/// dropping current-generation charges.
#[test]
fn test_reload_whose_overflow_rows_do_not_fit_beside_retained_history_is_refused() {
    let budget = 4096;
    let generation_a = single_tier_config(0.00001);
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, budget);
    let _reservation = reserve_generation(&registry, &generation_a);
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }
    assert_eq!(total_registry_calls(&registry), 500);

    // Generation B reprices and adds two statuses: three new overflow rows.
    let generation_b = reservation_config(
        "proxy-a",
        "My API",
        json!({"pricing_tiers": [{"status_codes": [200, 201, 202], "price_per_call": 0.00002}]}),
    );
    let error = match registry
        .prepare_overflow_reservations(&with_reservation_budget(&generation_b, budget))
    {
        Err(error) => error,
        Ok(_) => panic!("B's overflow rows must not fit beside the retained rows"),
    };
    assert!(
        error.contains("`max_retained_bytes`") && error.contains("retained"),
        "{error}"
    );

    // The same reload against a registry with free space is admitted.
    let fresh = Arc::new(ChargebackRegistry::new());
    fresh.configure(5, 3600, 500, TEST_MAX_ENTRIES, budget);
    let _fresh_reservation = reserve_generation(&fresh, &generation_b);
    assert_eq!(dropped_charges(&registry), 0);
}

/// PR6842-SOL-1 (round 2): repeated same-sized repricing consumes free space
/// with each generation's overflow row; once the next one would not fit, the
/// reload is refused, and every accepted generation loses nothing.
#[test]
fn test_repeated_repricing_is_refused_once_retained_history_fills_the_budget() {
    let budget = 4096;
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, budget);
    let reservation_a = reserve_generation(&registry, &single_tier_config(0.00001));
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }

    let generation_b = single_tier_config(0.00002);
    let _reservation_b = reserve_generation(&registry, &generation_b);
    drop(reservation_a);
    registry.record_http(
        &scope(),
        "after-b",
        "proxy-a",
        "My API",
        200,
        0.00002,
        0,
        0,
        0.0,
        0.0,
    );
    assert_eq!(total_registry_calls(&registry), 501);
    assert_eq!(dropped_charges(&registry), 0, "generation B lost nothing");

    let generation_c = single_tier_config(0.00003);
    assert!(
        registry
            .prepare_overflow_reservations(&with_reservation_budget(&generation_c, budget))
            .is_err(),
        "generation C's overflow row no longer fits"
    );
}

fn record_generation_b(registry: &ChargebackRegistry, consumer: &str) {
    registry.record_http(
        &scope(),
        consumer,
        "proxy-a",
        "My API",
        200,
        0.00002,
        0,
        0,
        0.0,
        0.0,
    );
}

/// #6891: a current-generation overflow row stays pinned during eviction,
/// including when the pass removes ordinary rows and records another charge.
/// It never needs a second byte reservation.
#[test]
fn test_charge_on_a_pinned_overflow_row_during_eviction_is_kept() {
    let budget = 4096;
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, budget);
    let reservation_a = reserve_generation(&registry, &single_tier_config(0.00001));
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }
    let _reservation_b = reserve_generation(&registry, &single_tier_config(0.00002));
    drop(reservation_a);
    record_generation_b(&registry, "after-b");
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
    let overflow_before = by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL);
    let ordinary_rows = registry.reserved_entries_for_tests();

    // Every row is idle and collected; the pass unlinks the ordinary rows.
    // The current overflow row and its exported history remain pinned.
    let evicted = registry.evict_stale_interleaved_for_tests(
        0,
        || {},
        || record_generation_b(&registry, "during-eviction"),
    );

    assert_eq!(
        by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL),
        overflow_before + 1,
        "the charge is recorded on the pinned overflow row"
    );
    assert_eq!(dropped_charges(&registry), 0);
    assert_eq!(
        evicted, ordinary_rows,
        "the idle ordinary rows retire; the charged overflow group is kept"
    );
    assert!(registry.retained_bytes_for_tests() <= budget);
}

/// PR6842-MUSE-8 / MUSE-9: the live-registry fit check reads the candidate's
/// own budget, refuses overflow rows that do not fit beside retained history,
/// and does not refuse a budget lowered below occupancy when every reserved
/// row already exists (that keeps draining through eviction).
#[test]
fn test_overflow_preparation_uses_the_candidate_budget() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(5, 3600, 500, TEST_MAX_ENTRIES, 4096);
    let reservation_a = reserve_generation(&registry, &single_tier_config(0.00001));
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }

    let expanded = reservation_config(
        "proxy-a",
        "My API",
        json!({
            "pricing_tiers": [{"status_codes": [200, 201, 202], "price_per_call": 0.00002}],
            "max_retained_bytes": 4096
        }),
    );
    assert!(
        registry.prepare_overflow_reservations(&expanded).is_err(),
        "the expanded matrix does not fit beside retained rows"
    );

    let lowered = reservation_config(
        "proxy-a",
        "My API",
        json!({
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.00001}],
            "max_retained_bytes": 2048
        }),
    );
    let _lowered_reservation = registry
        .prepare_overflow_reservations(&lowered)
        .expect("lowering the budget with every reserved row present is not refused");
    drop(reservation_a);
}

/// PR6842-SOL-5: creating an aggregate overflow row never waits for an
/// eviction pass. The record below runs while this thread holds the
/// retirement lock exclusively; a blocking acquisition would never return.
#[test]
fn test_overflow_creation_during_an_eviction_pass_does_not_wait() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 2, TEST_MAX_BYTES);
    let _reservation = reserve_generation(&registry, &single_tier_config(0.00001));
    record_identity(&registry, "old-user");
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
    record_identity(&registry, "live-user");

    // Both ordinary slots are taken, so this identity folds into the reserved
    // overflow row, already created during staging.
    let evicted = registry.evict_stale_interleaved_for_tests(
        0,
        || record_identity(&registry, "burst-user"),
        || {},
    );
    assert_eq!(evicted, 1, "the idle, collected old-user group retires");
    assert_eq!(by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL), 1);
    assert!(registry.retained_bytes_for_tests() <= TEST_MAX_BYTES);
    assert_eq!(dropped_charges(&registry), 0);
}

/// PR6842-MUSE-4: concurrent first creations of one aggregate row serialize
/// under its shard lock, so a budget that holds one overflow row (but not two
/// speculative reservations of it) loses nothing.
#[test]
fn test_concurrent_first_creation_of_one_overflow_row_drops_nothing() {
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let overflow_row_bytes: usize = overflow_reservation_matrix(&single_tier_config(0.00001))
        .values()
        .sum();
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(5, 3600, 500, 1, TEST_MAX_BYTES);
    record_identity(&registry, "seed");
    let seed_bytes = registry.retained_bytes_for_tests();
    registry.configure(
        5,
        3600,
        500,
        1,
        seed_bytes + overflow_row_bytes + overflow_row_bytes / 2,
    );

    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|threads| {
        for index in 0..16 {
            let registry = &registry;
            let barrier = &barrier;
            threads.spawn(move || {
                barrier.wait();
                record_identity(registry, &format!("burst-{index}"));
            });
        }
    });

    assert_eq!(total_registry_calls(&registry), 17);
    assert_eq!(by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL), 16);
    assert_eq!(dropped_charges(&registry), 0);
}

/// api_chargeback-SOL-2: an idle, collected status row whose bandwidth series
/// is still live must not be evicted on its own — the exported cumulative
/// counter would otherwise decrease and read as a reset.
#[test]
fn test_idle_row_of_a_live_series_is_not_evicted_alone() {
    let registry = ChargebackRegistry::new();
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let record = |status: u16, bytes_received: u64| {
        registry.record_http(
            &scope(),
            "alice-live-series",
            "proxy-live-series",
            "API",
            status,
            0.0,
            0,
            bytes_received,
            0.0,
            0.001,
        );
    };
    record(500, 100_000);
    record(200, 1_000_000);
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
    // Only the 200 row sees traffic after the exports.
    record(200, 1);

    assert_eq!(
        registry.evict_stale(0),
        0,
        "the idle 500 row shares a live bandwidth series"
    );
    assert_eq!(registry.entries.len(), 2);
    let document = registry.render_prometheus().unwrap();
    assert_eq!(
        prometheus_sample(
            &document,
            "ferrum_api_bytes_received_total",
            "alice-live-series"
        ),
        Some(1_100_001.0),
        "the cumulative counter must not decrease:\n{document}"
    );

    // Once every member is idle and confirmed collected, the group retires
    // together.
    registry.render_prometheus().unwrap();
    assert_eq!(registry.evict_stale(0), 2);
    assert!(registry.entries.is_empty());
    assert_eq!(registry.reserved_entries_for_tests(), 0);
}

/// api_chargeback-SOL-2: a retired pricing generation shares its per-call
/// series with the live generation and must not be evicted on its own.
#[test]
fn test_retired_pricing_generation_of_a_live_series_is_not_evicted_alone() {
    let registry = ChargebackRegistry::new();
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let record = |price: f64| {
        registry.record_http(
            &scope(),
            "bob-reprice",
            "proxy-reprice",
            "API",
            200,
            price,
            0,
            0,
            0.0,
            0.0,
        );
    };
    record(0.01);
    record(0.01);
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
    // A pricing reload: new traffic lands on a new pricing-generation row.
    record(0.02);

    assert_eq!(registry.evict_stale(0), 0);
    let document = registry.render_prometheus().unwrap();
    assert_eq!(
        prometheus_sample(
            &document,
            "ferrum_api_chargeable_calls_total",
            "bob-reprice"
        ),
        Some(3.0),
        "{document}"
    );
    registry.render_prometheus().unwrap();
    assert_eq!(registry.evict_stale(0), 2);
}

/// Two idle, confirmed-collected rows of one bandwidth series, ready to retire.
fn collected_live_series(registry: &ChargebackRegistry, consumer: &str) {
    for (status, bytes) in [(500, 100_000), (200, 1_000_000)] {
        registry.record_http(
            &scope(),
            consumer,
            "proxy-race",
            "API",
            status,
            0.0,
            0,
            bytes,
            0.0,
            0.001,
        );
    }
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
}

fn record_race_bytes(registry: &ChargebackRegistry, consumer: &str, status: u16, bytes: u64) {
    registry.record_http(
        &scope(),
        consumer,
        "proxy-race",
        "API",
        status,
        0.0,
        0,
        bytes,
        0.0,
        0.001,
    );
}

/// PR6842-SOL-2: a member refreshed after candidate selection but before
/// removal revives its whole group; no sibling is removed.
#[test]
fn test_member_refreshed_during_eviction_revives_its_whole_group() {
    let registry = ChargebackRegistry::new();
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    collected_live_series(&registry, "carol-refresh");

    let evicted = registry.evict_stale_interleaved_for_tests(
        0,
        || record_race_bytes(&registry, "carol-refresh", 200, 1),
        || {},
    );
    assert_eq!(evicted, 0, "a refreshed member keeps its whole group");
    assert_eq!(registry.entries.len(), 2);
    let document = registry.render_prometheus().unwrap();
    assert_eq!(
        prometheus_sample(
            &document,
            "ferrum_api_bytes_received_total",
            "carol-refresh"
        ),
        Some(1_100_001.0),
        "{document}"
    );
}

/// PR6842-SOL-2: a group that gains a row while its members are being removed
/// is restored in full; a fresh row for a removed key is merged, not lost.
#[test]
fn test_group_revived_during_removal_is_restored_in_full() {
    for (consumer, revive_status) in [("dave-new-member", 404), ("dave-same-key", 200)] {
        let registry = ChargebackRegistry::new();
        registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
        collected_live_series(&registry, consumer);

        let evicted = registry.evict_stale_interleaved_for_tests(
            0,
            || {},
            || record_race_bytes(&registry, consumer, revive_status, 7),
        );
        assert_eq!(evicted, 0, "{consumer}: a revived group keeps every member");
        let document = registry.render_prometheus().unwrap();
        assert_eq!(
            prometheus_sample(&document, "ferrum_api_bytes_received_total", consumer),
            Some(1_100_007.0),
            "{consumer}: {document}"
        );
        assert_eq!(
            registry.reserved_entries_for_tests(),
            registry.entries.len(),
            "{consumer}: one reservation per retained row"
        );
    }
}

/// The value of the first `family` sample labelled with `consumer`.
fn prometheus_sample(document: &str, family: &str, consumer: &str) -> Option<f64> {
    let prefix = format!("{family}{{");
    let label = format!("consumer=\"{consumer}\"");
    document
        .lines()
        .filter(|line| line.starts_with(&prefix))
        .find(|line| line.contains(&label))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|value| value.parse().ok())
}

/// api_chargeback-CLAUDE-1: bandwidth pricing keeps WebSocket sessions on the
/// parsed relay, so tunnel mode cannot change the billing basis.
#[test]
fn test_bandwidth_pricing_requires_the_parsed_websocket_relay() {
    let framing = |config: serde_json::Value| {
        ApiChargeback::new(&config, "ferrum")
            .unwrap()
            .requires_websocket_framing()
    };
    assert!(framing(
        json!({"bandwidth_pricing": {"price_per_byte_sent": 0.001}})
    ));
    assert!(framing(json!({
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}],
        "bandwidth_pricing": {"price_per_byte_sent": 0.0, "price_per_byte_received": 0.002}
    })));
    assert!(!framing(
        json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]})
    ));
    assert!(!framing(
        json!({"stream_connection_pricing": {"price_per_connection": 0.5}})
    ));
}

/// api_chargeback-CLAUDE-2: a gRPC terminal status present on the wire but
/// unreadable by the gateway bills at the documented `500`, not the wire `200`.
#[tokio::test]
async fn test_unreadable_grpc_status_bills_the_500_tier() {
    let config = json!({
        "pricing_tiers": [
            {"status_codes": [200], "price_per_call": 0.001},
            {"status_codes": [500], "price_per_call": 0.008}
        ]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let registry = global_registry();
    let consumer = "grpc-billing-unreadable-user";
    let proxy_id = "grpc-billing-unreadable";
    let mut summary = make_grpc_summary(proxy_id, consumer, None);
    summary.metadata.insert(
        "grpc_status_unreadable".to_string(),
        "compressed_trailer_frame".to_string(),
    );

    let outcome = ferrum_edge::plugins::chargeback::http_billing_outcome(&summary);
    assert_eq!(outcome.status_code, 500);
    assert_eq!(outcome.http_status_code, 200);
    assert_eq!(outcome.grpc_status, None, "the raw status stays unset");

    plugin.log(&summary).await;
    let billed = make_key_with_prices(
        consumer,
        proxy_id,
        500,
        ProtocolFamily::Http,
        0.008,
        0.0,
        0.0,
    );
    assert!(registry.entries.contains_key(&billed));
    let success = make_key_with_prices(
        consumer,
        proxy_id,
        200,
        ProtocolFamily::Http,
        0.001,
        0.0,
        0.0,
    );
    assert!(
        !registry.entries.contains_key(&success),
        "an unreadable status must not be billed as success"
    );
}

/// The gRPC status mapping prices a gRPC response. A request the client declared
/// as gRPC or gRPC-Web that the backend answered in ordinary HTTP is priced at
/// the HTTP status it got, as the same answer to a plain request is.
#[tokio::test]
async fn test_non_grpc_response_to_a_grpc_request_bills_its_http_status() {
    use ferrum_edge::_test_support::{
        clone_log_metadata, note_gateway_grpc_terminal_for_test, set_request_http_flavor_for_test,
        set_request_wire_protocol_for_test, stamp_original_response_metadata_for_test,
        take_log_metadata,
    };
    use ferrum_edge::config::types::HttpWireTransport;
    use ferrum_edge::plugins::RequestContext;

    const MARKER: &str = "non_grpc_response";
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Declared {
        Plain,
        Grpc,
        GrpcWeb,
    }
    let answered = |declared: Declared, head: &[(&str, &str)]| {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/orders".to_string(),
        );
        if declared == Declared::Grpc {
            set_request_http_flavor_for_test(&mut ctx, ferrum_edge::HttpFlavor::Grpc);
        }
        set_request_wire_protocol_for_test(
            &mut ctx,
            HttpWireTransport::Http2,
            declared == Declared::GrpcWeb,
        );
        // A copy a plugin wrote is never the answer.
        ctx.metadata.insert(MARKER.to_string(), "true".to_string());
        let head = head
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        stamp_original_response_metadata_for_test(&mut ctx, 200, &head);
        ctx
    };
    let json_head: &[(&str, &str)] = &[("content-type", "application/json")];

    let config = json!({
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]
    });
    let plugin = ApiChargeback::new(&config, "ferrum").unwrap();
    let registry = global_registry();
    for declared in [Declared::Grpc, Declared::GrpcWeb] {
        for head in [json_head, &[]] {
            let mut ctx = answered(declared, head);
            let metadata = clone_log_metadata(&ctx);
            assert_eq!(
                metadata.get(MARKER).map(String::as_str),
                Some("true"),
                "{declared:?} {head:?}"
            );
            assert_eq!(
                take_log_metadata(&mut ctx).get(MARKER),
                metadata.get(MARKER)
            );
        }

        // The proxy still reports UNKNOWN, which is what a gRPC client saw.
        let proxy_id = format!("non-grpc-answer-{declared:?}");
        let consumer = "non-grpc-answer-user";
        let mut summary = make_grpc_summary(&proxy_id, consumer, Some("2"));
        summary
            .metadata
            .extend(clone_log_metadata(&answered(declared, json_head)));
        let outcome = ferrum_edge::plugins::chargeback::http_billing_outcome(&summary);
        assert_eq!(outcome.status_code, 200, "{declared:?}");
        assert_eq!(outcome.http_status_code, 200, "{declared:?}");
        assert_eq!(outcome.grpc_status, None, "{declared:?}");
        plugin.log(&summary).await;
        assert!(
            registry.entries.contains_key(&make_key_with_prices(
                consumer,
                &proxy_id,
                200,
                ProtocolFamily::Http,
                0.001,
                0.0,
                0.0,
            )),
            "{declared:?}: the delivered 200 is charged"
        );

        // A gRPC response keeps the gRPC mapping, whichever head field says so.
        for head in [
            &[("content-type", "application/grpc")][..],
            &[("content-type", "application/grpc-web+proto")][..],
            &[("content-type", "application/grpc-web-text")][..],
            &[("grpc-status", "14")][..],
        ] {
            let metadata = clone_log_metadata(&answered(declared, head));
            assert!(!metadata.contains_key(MARKER), "{declared:?} {head:?}");
        }

        // A gRPC answer the gateway wrote itself is priced by its gRPC status.
        let mut ctx = answered(declared, json_head);
        note_gateway_grpc_terminal_for_test(&mut ctx);
        assert!(
            !clone_log_metadata(&ctx).contains_key(MARKER),
            "{declared:?}"
        );
    }

    assert!(
        !clone_log_metadata(&answered(Declared::Plain, json_head)).contains_key(MARKER),
        "a plain HTTP request has no gRPC mapping to leave out"
    );

    // A gRPC response with no status at all is still billed as UNKNOWN.
    let unknown = make_grpc_summary("grpc-missing-status", "alice", Some("2"));
    let outcome = ferrum_edge::plugins::chargeback::http_billing_outcome(&unknown);
    assert_eq!(outcome.status_code, 500);
    assert_eq!(outcome.grpc_status, Some(2));
}

/// api_chargeback-CLAUDE-3: rendering a document acknowledges nothing until
/// its receipt is returned, and a cached re-serve carries the same receipt.
#[test]
fn test_pending_render_acknowledges_only_when_its_receipt_is_returned() {
    for json_format in [true, false] {
        let registry = ChargebackRegistry::new();
        registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
        record_identity(&registry, "user-a");
        let render = || {
            if json_format {
                registry.render_json_pending().unwrap()
            } else {
                registry.render_prometheus_pending().unwrap()
            }
        };

        let (document, receipt) = render();
        assert_eq!(
            registry.evict_stale(0),
            0,
            "an undelivered document collected nothing (json={json_format})"
        );
        let (cached, cached_receipt) = render();
        assert_eq!(cached, document, "the retry is served from the cache");
        assert_eq!(cached_receipt, receipt);

        // PR6842-SOL-3: one delivery never confirms collection on its own.
        registry.acknowledge_collection(receipt);
        assert_eq!(
            registry.evict_stale(0),
            0,
            "a single delivery does not confirm collection (json={json_format})"
        );
        registry.acknowledge_collection(cached_receipt);
        assert_eq!(registry.evict_stale(0), 1, "json={json_format}");
    }
}

/// api_chargeback-CLAUDE-3: the admin connection acknowledges a `/charges`
/// document only once it has taken the complete body.
#[tokio::test]
async fn test_charges_delivery_ack_fires_only_once_the_body_is_taken() {
    use ferrum_edge::plugins::api_chargeback::ChargesDeliveryAck;

    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    let (document, receipt) = registry.render_json_pending().unwrap();
    let response_with_ack = || {
        let mut response = hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(
            document.clone(),
        )));
        response
            .extensions_mut()
            .insert(ChargesDeliveryAck::new(Arc::clone(&registry), receipt));
        response
    };

    ferrum_edge::_test_support::drop_guarded_admin_response_unpolled_for_test(response_with_ack());
    assert_eq!(
        registry.evict_stale(0),
        0,
        "a response dropped before its body was taken acknowledges nothing"
    );

    let body =
        ferrum_edge::_test_support::collect_guarded_admin_response_for_test(response_with_ack())
            .await;
    assert_eq!(body.as_ref(), document.as_bytes());
    // PR6842-SOL-3: taking the body is not proof the peer received it, so one
    // delivery does not authorize eviction; a second delivery confirms it.
    assert_eq!(
        registry.evict_stale(0),
        0,
        "one delivered document does not confirm collection"
    );
    let _ =
        ferrum_edge::_test_support::collect_guarded_admin_response_for_test(response_with_ack())
            .await;
    assert_eq!(
        registry.evict_stale(0),
        1,
        "two delivered documents confirm collection"
    );
}

/// GHSA-jjvr-vvwv-8qmh: only a designated collector's `GET /charges`
/// acknowledges delivery. A `viewer` token without the `charges:collect` scope
/// and a `FERRUM_ADMIN_JWT_VIEWER_SECRET` token (whose scope claims grant
/// nothing) read the same document without moving the collection watermark,
/// so an idle row nobody collected stays retained and counted.
#[tokio::test]
async fn test_only_collector_scoped_charges_reads_acknowledge_delivery() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::plugins::api_chargeback::CHARGES_COLLECT_SCOPE;

    const PRIMARY: &str = "charges-collector-primary-secret-0123456789";
    const VIEWER_KEY: &str = "charges-collector-viewer-secret-0123456789";
    const ISSUER: &str = "charges-collector-test";

    let manager = JwtManager::new(JwtConfig {
        secret: PRIMARY.to_string(),
        issuer: ISSUER.to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    })
    .with_viewer_secret(VIEWER_KEY.to_string())
    .expect("distinct viewer secret");
    let bearer = |secret: &str, role: &str, scope: Option<&str>| {
        let now = UtcTimestamp::now();
        let mut claims = json!({
            "iss": ISSUER,
            "sub": "billing",
            "role": role,
            "iat": now.unix_timestamp(),
            "nbf": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(600)).unwrap()).unix_timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(scope) = scope {
            claims["scope"] = json!(scope);
        }
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap();
        format!("Bearer {token}")
    };

    let registry = Arc::new(ChargebackRegistry::new());
    // No render cache and a zero idle TTL: every read walks the registry, and
    // every row is idle, so only collection decides eviction.
    registry.configure(0, 0, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");

    let read = |authorization: String| {
        let manager = manager.clone();
        let registry = Arc::clone(&registry);
        async move {
            let response = ferrum_edge::_test_support::charges_response_for_test(
                &manager,
                &authorization,
                registry,
                Some("format=json"),
            )
            .await
            .expect("token verifies");
            assert_eq!(response.status(), hyper::StatusCode::OK);
            let body =
                ferrum_edge::_test_support::collect_guarded_admin_response_for_test(response).await;
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };

    for (label, authorization) in [
        (
            "viewer without the collector scope",
            bearer(PRIMARY, "viewer", None),
        ),
        (
            "admin without the collector scope",
            bearer(PRIMARY, "admin", None),
        ),
        (
            "viewer-key token claiming the collector scope",
            bearer(VIEWER_KEY, "viewer", Some(CHARGES_COLLECT_SCOPE)),
        ),
    ] {
        for _ in 0..2 {
            let document = read(authorization.clone()).await;
            assert_eq!(
                document["consumers"]["user-a"]["proxies"]["proxy-a"]["total_calls"], 1,
                "{label}: the reader still receives the billing data"
            );
        }
        assert_eq!(
            registry.evict_stale(0),
            0,
            "{label}: two reads must not make an uncollected row evictable"
        );
        let document = read(authorization).await;
        assert_eq!(
            document["registry"]["uncollected_retained_entries"], 1,
            "{label}: the idle row is retained and counted as uncollected"
        );
    }

    // The designated collector: one hand-off is still insufficient, the second
    // confirms collection (issue #5276).
    let collector = bearer(PRIMARY, "viewer", Some(CHARGES_COLLECT_SCOPE));
    read(collector.clone()).await;
    assert_eq!(registry.evict_stale(0), 0, "one collector delivery");
    read(collector).await;
    assert_eq!(registry.evict_stale(0), 1, "two collector deliveries");
}

/// api_chargeback-CLAUDE-4: a reload that invalidates every walk cannot keep
/// one `/charges` render walking forever — each format stops after exactly
/// `MAX_RENDER_ATTEMPTS` walks and returns its last document uncached.
#[test]
fn test_render_returns_after_bounded_walks_when_every_walk_is_invalidated() {
    use ferrum_edge::plugins::api_chargeback::MAX_RENDER_ATTEMPTS;

    let registry = ChargebackRegistry::new();
    registry.configure(600, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-bounded");
    registry.invalidate_every_render_walk_for_tests(true);
    for json_format in [true, false] {
        let before = registry.render_walks_for_tests();
        let (document, _receipt) = if json_format {
            registry.render_json_pending().unwrap()
        } else {
            registry.render_prometheus_pending().unwrap()
        };
        assert!(document.contains("user-bounded"), "{document}");
        assert_eq!(
            registry.render_walks_for_tests() - before,
            MAX_RENDER_ATTEMPTS,
            "json={json_format}"
        );
    }

    // Nothing was cached, and without the churn one walk suffices.
    registry.invalidate_every_render_walk_for_tests(false);
    let before = registry.render_walks_for_tests();
    registry.render_json_pending().unwrap();
    assert_eq!(registry.render_walks_for_tests() - before, 1);
}

/// api_chargeback-CLAUDE-5: an interval whose sleep deadline could overflow is
/// refused instead of panicking the singleton cleanup task.
#[test]
fn test_cleanup_interval_above_one_year_is_rejected() {
    use ferrum_edge::plugins::api_chargeback::{MAX_CLEANUP_INTERVAL_SECS, SharedRegistryTunables};

    let base = json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 0.001}]});
    for value in [MAX_CLEANUP_INTERVAL_SECS + 1, u64::MAX] {
        let mut config = base.clone();
        config["cleanup_interval_seconds"] = json!(value);
        let error = ApiChargeback::new(&config, "ferrum")
            .err()
            .unwrap_or_else(|| panic!("cleanup_interval_seconds={value} must be refused"));
        assert!(error.contains("`cleanup_interval_seconds`"), "{error}");
        assert!(SharedRegistryTunables::from_config(&config).is_err());
    }

    let mut at_max = base;
    at_max["cleanup_interval_seconds"] = json!(MAX_CLEANUP_INTERVAL_SECS);
    assert!(ApiChargeback::new(&at_max, "ferrum").is_ok());
}

/// #6891: staged rows own their bytes before publication, including a matrix
/// larger than the live generation's headroom. Old-generation traffic cannot
/// spend those bytes between admission and activation.
#[test]
fn test_staged_overflow_matrix_survives_prepublication_saturation() {
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let registry = Arc::new(ChargebackRegistry::new());
    let budget = 8192;
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, budget);
    let live = reserve_generation(&registry, &single_tier_config(0.00001));
    let candidate = with_reservation_budget(
        &reservation_config(
            "proxy-a",
            "My API",
            json!({
                "pricing_tiers": [{"status_codes": [200, 201, 202], "price_per_call": 0.00002}]
            }),
        ),
        budget,
    );
    let matrix = overflow_reservation_matrix(&candidate);
    let staged = registry.prepare_overflow_reservations(&candidate).unwrap();
    assert!(matrix.keys().all(|key| registry.entries.contains_key(key)));
    assert_eq!(registry.reserved_entries_for_tests(), 0);
    let before: serde_json::Value = serde_json::from_str(&registry.render_json().unwrap()).unwrap();
    assert!(
        before["consumers"].as_object().unwrap().is_empty(),
        "unused reservations are not billing rows"
    );

    // Saturate while the old cache/budgets are still serving. No call to
    // staged.activate() has occurred yet.
    for index in 0..500 {
        record_identity(&registry, &format!("live-{index}"));
    }
    let bytes_before = registry.retained_bytes_for_tests();
    let rows_before = registry.entries.len();
    for status in [200, 201, 202] {
        registry.record_http(
            &scope(),
            "new-generation",
            "proxy-a",
            "My API",
            status,
            0.00002,
            0,
            0,
            0.0,
            0.0,
        );
    }
    assert_eq!(registry.retained_bytes_for_tests(), bytes_before);
    assert_eq!(registry.entries.len(), rows_before);
    assert_eq!(total_registry_calls(&registry), 503);
    assert_eq!(dropped_charges(&registry), 0);
    assert!(bytes_before <= budget);
    staged.activate();
    drop(live);
}

/// #6891: two distinct reserved rows can receive their first charges while a
/// maintenance pass holds the retirement lock. Neither row needs a second
/// reservation, and the pass cannot double-count either one.
#[test]
fn test_two_reserved_overflow_rows_record_during_one_eviction_pass() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 1, 4096);
    let config = reservation_config(
        "proxy-a",
        "My API",
        json!({
            "pricing_tiers": [{"status_codes": [200, 201], "price_per_call": 0.00001}]
        }),
    );
    let _reservation = reserve_generation(&registry, &config);
    record_identity(&registry, "collected-seed");
    registry.render_prometheus().unwrap();
    registry.render_prometheus().unwrap();
    let bytes_before = registry.retained_bytes_for_tests();
    let rows_before = registry.entries.len();
    let evicted = registry.evict_stale_interleaved_for_tests(
        0,
        || {
            for status in [200, 201] {
                registry.record_http(
                    &scope(),
                    "during-pass",
                    "proxy-a",
                    "My API",
                    status,
                    0.00001,
                    7,
                    11,
                    0.0,
                    0.0,
                );
            }
            assert_eq!(registry.retained_bytes_for_tests(), bytes_before);
            assert_eq!(registry.entries.len(), rows_before);
        },
        || {},
    );
    assert_eq!(evicted, 1);
    assert_eq!(by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL), 2);
    assert_eq!(dropped_charges(&registry), 0);
    assert_eq!(registry.entries.len(), 2);
    assert_eq!(registry.reserved_entries_for_tests(), 0);
}

/// #6891: concurrent first use of a prepared row does not create or reserve
/// anything on the request path, even when the ordinary byte budget is full.
#[test]
fn test_concurrent_first_use_of_precreated_overflow_row_keeps_exact_budget() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 1, 4096);
    let _reservation = reserve_generation(&registry, &single_tier_config(0.00001));
    record_identity(&registry, "seed");
    let before = registry.retained_bytes_for_tests();
    registry.configure(0, 3600, 0, 1, before);
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|threads| {
        for _ in 0..16 {
            let registry = &registry;
            let barrier = &barrier;
            threads.spawn(move || {
                barrier.wait();
                record_identity(registry, "first-use");
            });
        }
    });
    assert_eq!(by_consumer_calls(&registry, OVERFLOW_CONSUMER_SENTINEL), 16);
    assert_eq!(registry.retained_bytes_for_tests(), before);
    assert_eq!(registry.entries.len(), 2);
    assert_eq!(dropped_charges(&registry), 0);
}

/// #6891: competing stages cannot both pass a fit check and publish above the
/// byte ceiling. The losing stage leaves no partial rows or reservations.
#[test]
fn test_concurrent_matrix_preparations_reserve_atomically_and_roll_back() {
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let a = single_tier_config(0.00001);
    let b = single_tier_config(0.00002);
    let a_bytes: usize = overflow_reservation_matrix(&a).values().sum();
    let b_bytes: usize = overflow_reservation_matrix(&b).values().sum();
    let budget = a_bytes + b_bytes - 1;
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 1, budget);
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|threads| {
        let handles: Vec<_> = [a, b]
            .into_iter()
            .map(|config| {
                let registry = &registry;
                let barrier = &barrier;
                threads.spawn(move || {
                    barrier.wait();
                    registry
                        .prepare_overflow_reservations(&with_reservation_budget(&config, budget))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(registry.entries.len(), 1);
    assert!(registry.retained_bytes_for_tests() <= budget);
    drop(results);
    assert!(registry.entries.is_empty());
    assert_eq!(registry.retained_bytes_for_tests(), 0);
}

#[test]
fn test_abandoned_stage_releases_only_its_unused_rows() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 1, TEST_MAX_BYTES);
    let active = reserve_generation(&registry, &single_tier_config(0.00001));
    let active_bytes = registry.retained_bytes_for_tests();
    let duplicate = registry
        .prepare_overflow_reservations(&single_tier_config(0.00001))
        .unwrap();
    drop(duplicate);
    assert_eq!(registry.retained_bytes_for_tests(), active_bytes);
    let unused = registry
        .prepare_overflow_reservations(&single_tier_config(0.00002))
        .unwrap();
    assert!(registry.retained_bytes_for_tests() > active_bytes);
    drop(unused);
    assert_eq!(registry.retained_bytes_for_tests(), active_bytes);

    // The current row stays allocated even after idle collection and only the
    // ordinary seed row is retired. Its fallback is ready for the next charge.
    record_identity(&registry, "seed");
    record_identity(&registry, "overflow");
    registry.render_json().unwrap();
    registry.render_json().unwrap();
    assert_eq!(registry.evict_stale(0), 1);
    assert_eq!(registry.entries.len(), 1);
    assert_eq!(registry.retained_bytes_for_tests(), active_bytes);
    drop(active);
    assert_eq!(
        registry.entries.len(),
        1,
        "dropping a pin never discards billed counters"
    );
    assert_eq!(registry.evict_stale(0), 1);
    assert_eq!(registry.retained_bytes_for_tests(), 0);
}

/// #6891: the global chain's unknown-proxy fallback is a bounded, prepared
/// matrix too, across its namespace and the namespaces known by the config.
#[test]
fn test_global_unknown_proxy_overflow_is_reserved_for_http_and_streams() {
    use ferrum_edge::config::types::PluginScope;
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;

    let mut config = single_tier_config(0.00001);
    config.plugin_configs[0].scope = PluginScope::Global;
    config.plugin_configs[0].proxy_id = None;
    config.plugin_configs[0].config["stream_connection_pricing"] =
        json!({"price_per_connection": 0.5});
    config.plugin_configs[0].config["bandwidth_pricing"] = json!({"price_per_byte_sent": 0.000001});
    config.known_namespaces = vec!["tenant-b".to_string()];
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, 1, TEST_MAX_BYTES);
    let _reservation = reserve_generation(&registry, &config);
    let matrix = overflow_reservation_matrix(&config);
    assert_eq!(
        matrix.len(),
        8,
        "configured HTTP rows plus HTTP/bandwidth/stream fallback per namespace"
    );
    record_identity(&registry, "seed");
    let bytes_before = registry.retained_bytes_for_tests();
    registry.configure(0, 3600, 0, 1, bytes_before);
    for namespace in ["ferrum", "tenant-b"] {
        let scope = scope_for("USD", namespace);
        registry.record_http(
            &scope,
            "http-user",
            "unknown",
            "unknown",
            200,
            0.00001,
            3,
            5,
            0.000001,
            0.0,
        );
        registry.record_stream(
            &scope,
            "stream-user",
            "unknown",
            "unknown",
            0.5,
            7,
            11,
            0.000001,
            0.0,
        );
        registry.record_websocket_bandwidth(
            &scope, "ws-user", "unknown", "unknown", 13, 17, 0.000001, 0.0,
        );
    }
    assert_eq!(total_registry_calls(&registry), 5);
    assert_eq!(registry.retained_bytes_for_tests(), bytes_before);
    assert_eq!(dropped_charges(&registry), 0);
}

/// #6891: a budget-lowering reload can refuse the whole candidate if it also
/// needs a missing fallback row. It leaves live knobs and all charges intact.
#[test]
fn test_lower_budget_reload_with_missing_rows_is_refused_without_mutation() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, 8192);
    let _reservation = reserve_generation(&registry, &single_tier_config(0.00001));
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }
    let before = registry.retained_bytes_for_tests();
    let lowered = with_reservation_budget(&single_tier_config(0.00002), 4096);
    assert!(registry.prepare_overflow_reservations(&lowered).is_err());
    assert_eq!(registry.retained_bytes_for_tests(), before);
    assert_eq!(registry.max_retained_bytes_for_test(), 8192);
    assert_eq!(total_registry_calls(&registry), 500);
    assert_eq!(dropped_charges(&registry), 0);
}

/// #6891: response-extension clones represent one body hand-off, and cannot
/// masquerade as two separate responses for the collection heuristic.
#[test]
fn test_duplicate_delivery_ack_does_not_confirm_collection() {
    use ferrum_edge::plugins::api_chargeback::ChargesDeliveryAck;

    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    record_identity(&registry, "user-a");
    let (_, receipt) = registry.render_json_pending().unwrap();
    let ack = ChargesDeliveryAck::new(Arc::clone(&registry), receipt);
    ack.acknowledge();
    ack.clone().acknowledge();
    ack.acknowledge();
    assert_eq!(
        registry.evict_stale(0),
        0,
        "one response is only one hand-off"
    );
    ChargesDeliveryAck::new(Arc::clone(&registry), receipt).acknowledge();
    assert_eq!(registry.evict_stale(0), 1);
}

/// The last generation owner can be released by a request. It must not wait
/// for an eviction pass to release its pins; the next pass finishes cleanup.
#[test]
fn test_generation_drop_during_retirement_defers_unused_row_cleanup() {
    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, TEST_MAX_BYTES);
    let mut staged = Some(
        registry
            .prepare_overflow_reservations(&single_tier_config(0.00002))
            .unwrap(),
    );
    record_identity(&registry, "collected-seed");
    registry.render_json().unwrap();
    registry.render_json().unwrap();
    let evicted = registry.evict_stale_interleaved_for_tests(
        0,
        || {
            drop(staged.take());
        },
        || {},
    );
    assert_eq!(evicted, 1);
    assert_eq!(registry.entries.len(), 1, "unused row cleanup was deferred");
    assert_eq!(registry.evict_stale(0), 0);
    assert!(registry.entries.is_empty());
    assert_eq!(registry.retained_bytes_for_tests(), 0);
}

/// Composition validation was already pure on the assigned base. Keep its
/// config-only decision separate from the stateful, atomic staging decision;
/// this fixture owns its registry and has no process-order precondition.
#[test]
fn test_composition_validation_remains_independent_of_live_admission() {
    use ferrum_edge::plugins::api_chargeback::validate_composition;

    let registry = Arc::new(ChargebackRegistry::new());
    registry.configure(0, 3600, 0, TEST_MAX_ENTRIES, 8192);
    let _reservation = reserve_generation(&registry, &single_tier_config(0.00001));
    let candidate = with_reservation_budget(&single_tier_config(0.00002), 4096);
    validate_composition(&candidate).unwrap();
    for index in 0..500 {
        record_identity(&registry, &format!("user-{index}"));
    }
    assert!(registry.prepare_overflow_reservations(&candidate).is_err());
    validate_composition(&candidate).unwrap();
}

/// Both full cache builds and incremental rebuilds must own their fallback
/// matrix before serving any transaction, even if it has never overflowed.
#[tokio::test]
async fn test_cache_build_full_reload_and_delta_precreate_overflow_rows() {
    use ferrum_edge::config::db_backend::NamespacedResourceId;
    use ferrum_edge::plugins::api_chargeback::overflow_reservation_matrix;
    use std::collections::HashSet;

    const PROXY_ID: &str = "issue-6891-cache-preallocation";
    let mut config = reservation_config(
        PROXY_ID,
        "Preallocation API",
        json!({
            "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.00001}]
        }),
    );
    let cache = PluginCache::new(&config).unwrap();
    let registry = global_registry();
    let assert_precreated = |config: &GatewayConfig| {
        let matrix = overflow_reservation_matrix(config);
        assert!(!matrix.is_empty());
        for key in matrix.keys() {
            let entry = registry
                .entries
                .get(key)
                .expect("fallback exists before first transaction");
            assert_eq!(entry.call_count.load(Ordering::Relaxed), 0);
        }
    };
    assert_precreated(&config);
    config.plugin_configs[0].config["pricing_tiers"] =
        json!([{"status_codes": [200, 201], "price_per_call": 0.00002}]);
    let changed = HashSet::from([NamespacedResourceId::new("ferrum", PROXY_ID)]);
    cache.apply_delta(&config, &changed, &[], false).unwrap();
    assert_precreated(&config);
    config.plugin_configs[0].config["pricing_tiers"] =
        json!([{"status_codes": [200, 201, 202], "price_per_call": 0.00003}]);
    cache.rebuild(&config).unwrap();
    assert_precreated(&config);
    let final_keys = overflow_reservation_matrix(&config);
    drop(cache);
    assert!(
        final_keys
            .keys()
            .all(|key| !registry.entries.contains_key(key))
    );
}

/// An unused scoped definition may exist before any instance claims the global
/// registry. Cache construction must behave the same in either process order.
#[tokio::test]
async fn test_unattached_chargeback_definition_needs_no_registry_reservation() {
    let mut config = reservation_config(
        "issue-6891-unattached",
        "Unattached API",
        json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 0.00001}]}),
    );
    config.proxies[0].plugins.clear();
    let cache = PluginCache::new(&config).unwrap();
    assert!(
        cache
            .get_plugins("ferrum", "issue-6891-unattached")
            .iter()
            .all(|plugin| plugin.name() != "api_chargeback")
    );
}

// --- GHSA-q9vj-rf66-3j58: billing rows key on the principal, not its display string ---

/// Verifying-authority digests of two `jwks_auth` providers that both issue
/// the subject `alice`.
const PROVIDER_A_AUTHORITY: [u8; 32] = [0xa1; 32];
const PROVIDER_B_AUTHORITY: [u8; 32] = [0xb2; 32];

fn external_alice_key(authority: [u8; 32]) -> String {
    format!("external:jwks_auth:{}:alice", hex::encode(authority))
}

/// A mapped Consumer `alice` and unmapped `jwks_auth` principals `alice` from
/// two providers, each committed exactly as the authentication boundary
/// leaves it. All three share the display identity `alice`.
fn alice_principal_contexts() -> [ferrum_edge::plugins::RequestContext; 3] {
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
    for ctx in [&consumer, &provider_a, &provider_b] {
        assert_eq!(ctx.effective_identity(), Some("alice"));
    }
    [consumer, provider_a, provider_b]
}

/// The summary a production builder stamps from `ctx`: the display identity
/// plus its recorded principal origin.
fn principal_summary(
    proxy_id: &str,
    ctx: &ferrum_edge::plugins::RequestContext,
) -> TransactionSummary {
    let mut summary = make_summary(proxy_id, "Principal API", ctx.effective_identity(), 200);
    summary.principal_origin = ctx.principal_origin();
    summary
}

fn billed_consumers_for_proxy(proxy_id: &str) -> HashMap<String, u64> {
    global_registry()
        .entries
        .iter()
        .filter(|entry| entry.proxy_id.as_ref() == proxy_id)
        .map(|entry| {
            (
                entry.consumer.to_string(),
                entry.call_count.load(Ordering::Relaxed),
            )
        })
        .collect()
}

#[tokio::test]
async fn test_consumer_and_external_principals_from_two_jwks_providers_bill_three_rows() {
    const PROXY_ID: &str = "principal-rows-ghsa-q9vj";
    let plugin = ApiChargeback::new(
        &json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 1.0}]}),
        "ferrum",
    )
    .unwrap();
    let [consumer, provider_a, provider_b] = alice_principal_contexts();

    plugin.log(&principal_summary(PROXY_ID, &consumer)).await;
    for _ in 0..2 {
        plugin.log(&principal_summary(PROXY_ID, &provider_a)).await;
    }
    for _ in 0..3 {
        plugin.log(&principal_summary(PROXY_ID, &provider_b)).await;
    }

    let provider_a_key = external_alice_key(PROVIDER_A_AUTHORITY);
    let provider_b_key = external_alice_key(PROVIDER_B_AUTHORITY);
    assert_eq!(
        billed_consumers_for_proxy(PROXY_ID),
        HashMap::from([
            ("alice".to_string(), 1),
            (provider_a_key.clone(), 2),
            (provider_b_key.clone(), 3),
        ]),
        "the mapped Consumer keeps its bare row and each provider bills its own row"
    );

    // The `/charges` JSON document exposes the same three disjoint rows.
    let rendered: serde_json::Value =
        serde_json::from_str(&global_registry().render_json_uncached().unwrap()).unwrap();
    let consumers = rendered["consumers"].as_object().expect("consumers map");
    for key in ["alice", provider_a_key.as_str(), provider_b_key.as_str()] {
        assert!(
            consumers
                .get(key)
                .and_then(|row| row["proxies"].get(PROXY_ID))
                .is_some(),
            "/charges must render a `{key}` row for {PROXY_ID}: {rendered}"
        );
    }

    // And the Prometheus exposition labels them apart.
    let prometheus = global_registry().render_prometheus_uncached().unwrap();
    for key in ["alice", provider_a_key.as_str(), provider_b_key.as_str()] {
        assert!(
            prometheus.contains(&format!(
                "ferrum_api_chargeable_calls_total{{consumer=\"{key}\",proxy_id=\"{PROXY_ID}\""
            )),
            "Prometheus /charges must carry a `{key}` series"
        );
    }
}

#[tokio::test]
async fn test_stream_external_principal_never_shares_a_consumer_stream_row() {
    const PROXY_ID: &str = "principal-stream-rows-ghsa-q9vj";
    let plugin = ApiChargeback::new(
        &json!({"stream_connection_pricing": {"price_per_connection": 0.5}}),
        "ferrum",
    )
    .unwrap();
    let consumer = make_stream_summary(PROXY_ID, "Stream", Some("alice"), "tcp", 10, 20);
    let mut external = make_stream_summary(PROXY_ID, "Stream", Some("alice"), "tcp", 10, 20);
    external.principal_origin =
        Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::External { realm: None });

    plugin.on_stream_disconnect(&consumer).await;
    plugin.on_stream_disconnect(&external).await;

    assert_eq!(
        billed_consumers_for_proxy(PROXY_ID),
        HashMap::from([
            ("alice".to_string(), 1),
            ("external:-:-:alice".to_string(), 1),
        ])
    );
}

#[tokio::test]
async fn test_websocket_bandwidth_bills_the_external_principal_row() {
    const PROXY_ID: &str = "principal-ws-rows-ghsa-q9vj";
    let plugin = ApiChargeback::new(
        &json!({"bandwidth_pricing": {"price_per_byte_sent": 0.001}}),
        "ferrum",
    )
    .unwrap();
    let [consumer, provider_a, _] = alice_principal_contexts();
    for ctx in [&consumer, &provider_a] {
        let mut ws = super::plugin_utils::create_test_ws_disconnect_context();
        ws.proxy_id = PROXY_ID.to_string();
        ws.bytes_client_to_backend = 100;
        ws.consumer_username = ctx.effective_identity().map(str::to_owned);
        ws.principal_origin = ctx.principal_origin();
        plugin.on_ws_disconnect(&ws).await;
    }

    let rows = billed_consumers_for_proxy(PROXY_ID);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.contains_key("alice"));
    assert!(rows.contains_key(&external_alice_key(PROVIDER_A_AUTHORITY)));
}

/// A summary whose builder recorded no origin is never billed as a Consumer.
#[tokio::test]
async fn test_summary_without_principal_origin_fails_closed_to_external_row() {
    const PROXY_ID: &str = "principal-origin-missing-ghsa-q9vj";
    let plugin = ApiChargeback::new(
        &json!({"pricing_tiers": [{"status_codes": [200], "price_per_call": 1.0}]}),
        "ferrum",
    )
    .unwrap();
    let mut summary = make_summary(PROXY_ID, "Principal API", Some("alice"), 200);
    summary.principal_origin = None;
    plugin.log(&summary).await;

    assert_eq!(
        billed_consumers_for_proxy(PROXY_ID),
        HashMap::from([("external:-:-:alice".to_string(), 1)])
    );
}

#[test]
fn test_principal_billing_identity_classes_are_disjoint() {
    use ferrum_edge::plugins::chargeback::{
        billing_principal, owned_principal_billing_identity, principal_billing_identity,
        with_principal_billing_identity,
    };
    use ferrum_edge::plugins::utils::auth_flow::ExternalIdentityRealm;
    use ferrum_edge::plugins::utils::principal::{Principal, PrincipalOrigin};

    const BOUND: usize = 512;
    /// An unmapped principal verified by `jwks_auth` provider A.
    fn external(identity: &str) -> Principal<'_> {
        Principal::External {
            identity,
            realm: Some(ExternalIdentityRealm::new(
                "jwks_auth",
                Some(PROVIDER_A_AUTHORITY),
            )),
        }
    }
    /// The bounded billing identity, checked on both the owned and the
    /// per-thread paths.
    fn identity_of(principal: Principal<'_>) -> String {
        let owned = principal_billing_identity(principal, BOUND).into_owned();
        let pooled = with_principal_billing_identity(principal, BOUND, str::to_owned);
        assert_eq!(
            owned, pooled,
            "the per-thread path must agree with the owned path for {principal:?}"
        );
        assert_eq!(
            owned_principal_billing_identity(principal, BOUND),
            owned,
            "the event-owned path must agree with the owned path for {principal:?}"
        );
        assert!(owned.len() <= BOUND, "{owned}");
        assert_ne!(owned, OVERFLOW_CONSUMER_SENTINEL);
        owned
    }

    // Consumer rows are unchanged; external rows are the namespaced key.
    assert_eq!(identity_of(Principal::Consumer("alice")), "alice");
    let external_alice = identity_of(external("alice"));
    assert_eq!(external_alice, external_alice_key(PROVIDER_A_AUTHORITY));

    // A Consumer cannot spell an external principal's row.
    let spelled = identity_of(Principal::Consumer(&external_alice));
    assert_ne!(spelled, external_alice);
    assert!(spelled.contains("~sha256:"), "{spelled}");

    // Marker-bearing values are digested under disjoint domains, so the same
    // bytes presented as a Consumer and as an external identity stay apart.
    let marker = "bob~sha256:0000";
    let consumer_marker = identity_of(Principal::Consumer(marker));
    let external_marker = identity_of(external(marker));
    assert!(consumer_marker.contains("~sha256:"));
    assert!(external_marker.contains("~sha256:"));
    assert_ne!(consumer_marker, external_marker);

    // Oversized external identities keep a digest of their complete key.
    let long_a = format!("{}a", "x".repeat(600));
    let long_b = format!("{}b", "x".repeat(600));
    assert_ne!(
        identity_of(external(long_a.as_str())),
        identity_of(external(long_b.as_str()))
    );

    // A Consumer whose username is the complete canonical key of an external
    // principal whose key must itself be digested (marker-bearing, or over
    // the bound): both sides hash the very same text, so only the digest
    // domains keep them apart.
    let long_subject = "y".repeat(500);
    for subject in ["bob~sha256:0000", long_subject.as_str()] {
        let canonical_key = external(subject).key();
        let external_side = identity_of(external(subject));
        let consumer_side = identity_of(Principal::Consumer(&canonical_key));
        for side in [&external_side, &consumer_side] {
            assert!(side.contains("~sha256:"), "{side}");
            assert!(side.len() <= BOUND, "{side}");
        }
        assert_ne!(
            external_side, consumer_side,
            "equal hashed text must still yield distinct rows"
        );
    }

    // Owned and per-thread paths agree at every bound, including a prefix
    // cut that lands inside a multi-byte character and a bound too small for
    // any prefix.
    let wide = "é".repeat(400);
    for bound in [40usize, 80, 81, 512] {
        for principal in [
            Principal::Consumer(wide.as_str()),
            Principal::Consumer(&external_alice),
            external(wide.as_str()),
            external("alice"),
        ] {
            let owned = principal_billing_identity(principal, bound).into_owned();
            let pooled = with_principal_billing_identity(principal, bound, str::to_owned);
            assert_eq!(owned, pooled, "bound {bound}: {principal:?}");
            assert_eq!(
                owned_principal_billing_identity(principal, bound),
                owned,
                "bound {bound}: {principal:?}"
            );
            assert!(owned.len() <= bound, "bound {bound}: {owned}");
        }
    }
    identity_of(Principal::Consumer(&"z".repeat(600)));

    // A custom mechanism name can complete the digest marker at its trailing
    // separator; every path must still digest that key the same way.
    for mechanism in ["partner~sha256", "partner~sha256:x"] {
        let custom = Principal::External {
            identity: "alice",
            realm: Some(ExternalIdentityRealm::new(mechanism, None)),
        };
        let custom_identity = identity_of(custom);
        assert!(custom_identity.contains("~sha256:"), "{custom_identity}");
    }

    // Inputs larger than the per-thread buffer retains take the plain owned
    // path and still agree byte for byte.
    let huge = "h".repeat(8192);
    identity_of(external(huge.as_str()));
    identity_of(Principal::Consumer(huge.as_str()));

    // The overflow sentinel itself is never reproduced by a real principal.
    identity_of(Principal::Consumer(OVERFLOW_CONSUMER_SENTINEL));
    identity_of(external(OVERFLOW_CONSUMER_SENTINEL));

    // Summary entry point: empty identities are not billed, a missing origin
    // fails closed to an external principal, and a recorded origin is kept.
    assert_eq!(
        billing_principal(Some(""), Some(PrincipalOrigin::Consumer)),
        None
    );
    assert_eq!(
        billing_principal(None, Some(PrincipalOrigin::Consumer)),
        None
    );
    assert_eq!(
        billing_principal(Some("alice"), None),
        Some(Principal::External {
            identity: "alice",
            realm: None
        })
    );
    assert_eq!(
        billing_principal(Some("alice"), Some(PrincipalOrigin::Consumer)),
        Some(Principal::Consumer("alice"))
    );
}

/// The origin is provenance only: it never reaches transaction-log output,
/// and the WebSocket session-end projection keeps it for billing.
#[test]
fn test_principal_origin_is_not_serialized_and_survives_ws_session_end_projection() {
    let [_, provider_a, _] = alice_principal_contexts();
    let summary = principal_summary("principal-serialize-ghsa-q9vj", &provider_a);
    assert!(summary.principal_origin.is_some());
    let rendered = serde_json::to_string(&summary).unwrap();
    assert!(!rendered.contains("principal_origin"), "{rendered}");
    assert!(!rendered.contains("external:"), "{rendered}");

    let mut stream = make_stream_summary("s", "S", Some("alice"), "tcp", 1, 1);
    stream.principal_origin =
        Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer);
    let rendered = serde_json::to_string(&stream).unwrap();
    assert!(!rendered.contains("principal_origin"), "{rendered}");

    let mut ws = super::plugin_utils::create_test_ws_disconnect_context();
    ws.principal_origin = provider_a.principal_origin();
    assert_eq!(
        ws.session_end_summary().principal_origin,
        provider_a.principal_origin()
    );
}

/// Struct types whose literals carry a principal's display identity into a
/// summary, or into a context a summary is later built from.
const PRINCIPAL_CARRIERS: &[&str] = &[
    "TransactionSummary",
    "StreamTransactionSummary",
    "WsDisconnectContext",
    "WsSessionMeta",
    "UdpSession",
    "UdpSetupAttribution",
    "DtlsDisconnectContext",
];

/// GHSA-q9vj-rf66-3j58 parity guard: every carrier literal in `src/` that
/// sets `consumer_username` must record that identity's origin beside it,
/// from the same source, and may leave the origin `None` only when there is
/// no identity. The exporter tests above project the origin by hand, so this
/// is what catches a builder (HTTP, gRPC, H3, WebSocket, stream, UDP/DTLS,
/// mesh, abort, HBONE, …) that drops it. See
/// [`principal_origin_violations`] for the accepted pairings.
#[test]
fn every_summary_builder_records_principal_origin_beside_consumer_username() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_rust_sources(&root.join("src"), &mut files);
    assert!(!files.is_empty(), "src/ must contain Rust sources");

    let mut inspected = 0usize;
    let mut violations = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read source");
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let (found, file_violations) = principal_origin_violations(&relative, &source);
        inspected += found;
        violations.extend(file_violations);
    }
    assert!(
        inspected >= 30,
        "the guard must actually find the summary builders (found {inspected})"
    );
    assert!(
        violations.is_empty(),
        "summary builders must record principal_origin beside consumer_username:\n{}",
        violations.join("\n")
    );
}

/// The guard must reject the regressions it exists for, including through
/// shorthand locals (the TCP disconnect builder's shape) and a comment between
/// the type name and its brace.
#[test]
fn principal_origin_guard_rejects_lost_or_mismatched_origins() {
    const TCP_STYLE: &str = r#"
fn build(stream_ctx: &StreamConnectionContext, plugins: &[u8]) -> StreamTransactionSummary {
    let (consumer_username, principal_origin) = if !plugins.is_empty() {
        stream_ctx.summary_identity()
    } else {
        (None, None)
    };
    StreamTransactionSummary {
        namespace: String::new(),
        consumer_username,
        principal_origin,
        auth_method: None,
    }
}
"#;
    let check = |source: &str| principal_origin_violations("fixture.rs", source);

    assert_eq!(
        check(TCP_STYLE),
        (1, Vec::new()),
        "the paired builder passes"
    );

    // The origin local cleared while the identity local survives.
    let cleared = TCP_STYLE.replace(
        "let (consumer_username, principal_origin) = if !plugins.is_empty() {\n        stream_ctx.summary_identity()\n    } else {\n        (None, None)\n    };",
        "let consumer_username = stream_ctx.effective_identity().map(str::to_owned);\n    let principal_origin = None;",
    );
    assert_ne!(cleared, TCP_STYLE, "fixture rewrite must apply");
    let (found, violations) = check(cleared.as_str());
    assert_eq!(found, 1);
    assert_eq!(violations.len(), 1, "{violations:?}");

    // A literal `None` origin beside a carried identity.
    let none_origin = TCP_STYLE.replace(
        "        principal_origin,\n",
        "        principal_origin: None,\n",
    );
    assert_eq!(check(none_origin.as_str()).1.len(), 1);

    // A conditional whose fallback branch keeps the identity but drops the
    // origin.
    let lossy_fallback = TCP_STYLE.replace(
        "        (None, None)\n",
        "        (stream_ctx.effective_identity().map(str::to_owned), None)\n",
    );
    assert_ne!(lossy_fallback, TCP_STYLE, "fixture rewrite must apply");
    let (found, violations) = check(lossy_fallback.as_str());
    assert_eq!(found, 1);
    assert_eq!(violations.len(), 1, "{violations:?}");

    // The same lossy fallback held in a local and returned from the branch.
    let fallback_local = TCP_STYLE
        .replace(
            "    let (consumer_username, principal_origin) = if !plugins.is_empty() {\n",
            "    let fallback = (stream_ctx.effective_identity().map(str::to_owned), None);\n    let (consumer_username, principal_origin) = if !plugins.is_empty() {\n",
        )
        .replace("        (None, None)\n", "        fallback\n");
    assert!(
        fallback_local.contains("let fallback") && fallback_local.contains("        fallback\n"),
        "fixture rewrite must apply"
    );
    let (found, violations) = check(fallback_local.as_str());
    assert_eq!(found, 1);
    assert_eq!(violations.len(), 1, "{violations:?}");

    // A missing origin behind a comment between the type name and its brace.
    let commented = r#"
fn build(ctx: &RequestContext) -> TransactionSummary {
    TransactionSummary /* terminal record */
    {
        consumer_username: ctx.effective_identity().map(str::to_owned),
        ..TransactionSummary::default()
    }
}
"#;
    let (found, violations) = check(commented);
    assert_eq!(
        found, 1,
        "a comment before the brace must not hide the literal"
    );
    assert_eq!(violations.len(), 1, "{violations:?}");

    // Identity and origin from different sources.
    let mismatched = r#"
fn build(ctx: &RequestContext, other: &RequestContext) -> TransactionSummary {
    TransactionSummary {
        consumer_username: ctx.effective_identity().map(str::to_owned),
        principal_origin: other.principal_origin(),
        ..TransactionSummary::default()
    }
}
fn carry(session: &Meta, other: &Meta) -> WsDisconnectContext {
    WsDisconnectContext {
        consumer_username: session.consumer_username.clone(),
        principal_origin: other.principal_origin,
    }
}
fn hardcode(stream_ctx: &StreamConnectionContext) -> StreamTransactionSummary {
    let consumer_username = stream_ctx.effective_identity().map(str::to_owned);
    StreamTransactionSummary {
        consumer_username,
        principal_origin: Some(PrincipalOrigin::Consumer),
    }
}
"#;
    let (found, violations) = check(mismatched);
    assert_eq!(found, 3);
    assert_eq!(violations.len(), 3, "{violations:?}");
}

/// `(inspected, violations)` for one source file. Values are compared with
/// whitespace removed. Accepted pairings for a literal that sets
/// `consumer_username`:
///
/// - both `None`;
/// - `X.effective_identity().map(str::to_owned)` with `X.principal_origin()`;
/// - a carried `X.consumer_username` (optionally `.clone()`) with
///   `X.principal_origin`;
/// - a local (or shorthand) identity bound together with the origin local by
///   the nearest preceding `let (identity, origin) = …` in the same function,
///   whose initializer is exactly one of [`PAIRED_IDENTITY_INITIALIZERS`];
/// - an origin derived from the identity value itself (`identity.…`), as the
///   crate's own test-session helpers do;
/// - a literal fixture identity (`Some(…)`) with a non-`None` origin.
///
/// Everything else, including a missing origin, is a violation.
fn principal_origin_violations(relative: &str, source: &str) -> (usize, Vec<String>) {
    let code = blank_strings_and_comments(source);
    let is_ident = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    let mut inspected = 0usize;
    let mut violations = Vec::new();
    for (offset, body) in carrier_literals(&code, PRINCIPAL_CARRIERS) {
        let fields = top_level_fields(body);
        let Some(consumer) = fields.get("consumer_username") else {
            continue;
        };
        inspected += 1;
        let line = code[..offset].matches('\n').count() + 1;
        let location = format!("{relative}:{line}");
        let Some(origin) = fields.get("principal_origin") else {
            violations.push(format!(
                "{location}: sets consumer_username without principal_origin"
            ));
            continue;
        };
        let accepted = if origin == "None" || consumer == "None" {
            origin == "None" && consumer == "None"
        } else if let Some(receiver) =
            consumer.strip_suffix(".effective_identity().map(str::to_owned)")
        {
            origin.as_str() == format!("{receiver}.principal_origin()")
        } else if let Some(receiver) = consumer
            .strip_suffix(".consumer_username.clone()")
            .or_else(|| consumer.strip_suffix(".consumer_username"))
        {
            origin.as_str() == format!("{receiver}.principal_origin")
        } else {
            let local = consumer
                .strip_suffix(".clone()")
                .unwrap_or(consumer.as_str());
            if !is_ident(local) {
                consumer.starts_with("Some(")
            } else if origin.starts_with(&format!("{local}.")) {
                true
            } else {
                is_ident(origin.as_str())
                    && nearest_let_binding(&code[..offset], local).is_some_and(
                        |(pattern, initializer)| {
                            pattern == format!("({local},{origin})")
                                && PAIRED_IDENTITY_INITIALIZERS.contains(&initializer.as_str())
                        },
                    )
            }
        };
        if !accepted {
            violations.push(format!(
                "{location}: consumer_username `{consumer}` is not paired with principal_origin `{origin}` from the same source"
            ));
        }
    }
    (inspected, violations)
}

/// The only `let (identity, origin) = …` initializers (whitespace removed) the
/// guard accepts for a shorthand/local pair: exactly the forms the TCP, DTLS,
/// and UDP-session builders use, each of which yields `summary_identity()` or
/// `(None, None)` on every branch. A new builder shape must be added here
/// deliberately, after review.
const PAIRED_IDENTITY_INITIALIZERS: &[&str] = &[
    "stream_ctx.summary_identity()",
    "if!plugins.is_empty(){stream_ctx.summary_identity()}else{(None,None)}",
    "ifhandler_has_plugins{stream_ctx.summary_identity()}else{(None,None)}",
];

/// The `(pattern, initializer)` of the last `let` before the end of `code`,
/// within the enclosing function, whose pattern binds `local` (whitespace and
/// `mut` removed from the pattern).
fn nearest_let_binding(code: &str, local: &str) -> Option<(String, String)> {
    let scope_start = code.rfind("fn ").unwrap_or(0);
    let scope = &code[scope_start..];
    let bytes = scope.as_bytes();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut found = None;
    let mut from = 0;
    while let Some(at) = scope[from..].find("let") {
        let start = from + at;
        from = start + 3;
        if (start > 0 && is_ident(bytes[start - 1]))
            || bytes.get(start + 3).is_some_and(|&byte| is_ident(byte))
        {
            continue;
        }
        let rest = &scope[start + 3..];
        let Some(equals) = rest
            .char_indices()
            .find(|&(index, c)| {
                c == '=' && !matches!(rest.as_bytes().get(index + 1), Some(b'=' | b'>'))
            })
            .map(|(index, _)| index)
        else {
            continue;
        };
        let pattern: String = rest[..equals]
            .split_whitespace()
            .filter(|token| *token != "mut")
            .collect::<String>()
            .replace("(mut", "(")
            .replace(",mut", ",");
        let simple = pattern.split(':').next().unwrap_or("").to_string();
        let binds = if pattern.starts_with('(') && pattern.ends_with(')') {
            pattern[1..pattern.len() - 1]
                .split(',')
                .any(|element| element == local)
        } else {
            simple == local
        };
        if !binds {
            continue;
        }
        let initializer = &rest[equals + 1..];
        let mut depth = 0i32;
        let end = initializer
            .char_indices()
            .find(|&(_, c)| {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ';' if depth == 0 => return true,
                    _ => {}
                }
                false
            })
            .map_or(initializer.len(), |(index, _)| index);
        let pattern = if pattern.starts_with('(') {
            pattern
        } else {
            simple
        };
        found = Some((
            pattern,
            initializer[..end].split_whitespace().collect::<String>(),
        ));
    }
    found
}

fn collect_rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read source dir")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rust_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Replace string/char literal contents and comments with spaces (newlines
/// kept) so brace and comma structure can be scanned without a parser.
fn blank_strings_and_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        let to = to.min(bytes.len());
        if from >= to {
            return;
        }
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        let previous_is_ident = i > 0 && is_ident(bytes[i - 1]);
        if bytes[i..].starts_with(b"//") {
            let end = bytes[i..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(bytes.len(), |at| i + at);
            blank(&mut out, i, end);
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let end = source[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |at| i + 2 + at + 2);
            blank(&mut out, i, end);
            i = end;
            continue;
        }
        let raw_start = if !previous_is_ident && bytes[i] == b'r' {
            Some(i + 1)
        } else if !previous_is_ident && bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'r') {
            Some(i + 2)
        } else {
            None
        };
        if let Some(start) = raw_start {
            let hashes = bytes[start..]
                .iter()
                .take_while(|&&byte| byte == b'#')
                .count();
            if bytes.get(start + hashes) == Some(&b'"') {
                let mut closing = vec![b'"'];
                closing.resize(hashes + 1, b'#');
                let body = start + hashes + 1;
                let end = bytes[body..]
                    .windows(closing.len())
                    .position(|window| window == closing.as_slice())
                    .map_or(bytes.len(), |at| body + at + closing.len());
                blank(&mut out, body, end.saturating_sub(closing.len()));
                i = end;
                continue;
            }
        }
        if bytes[i] == b'"' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, i + 1, j);
            i = j + 1;
            continue;
        }
        if bytes[i] == b'\'' {
            // Char/byte literal; a lone quote is a lifetime or label.
            let end = if bytes.get(i + 1) == Some(&b'\\') {
                bytes[i + 2..]
                    .iter()
                    .position(|&byte| byte == b'\'')
                    .map(|at| i + 2 + at)
            } else {
                (i + 2..(i + 6).min(bytes.len()))
                    .find(|&at| bytes[at] == b'\'')
                    .filter(|&at| {
                        std::str::from_utf8(&bytes[i + 1..at])
                            .is_ok_and(|text| text.chars().count() == 1)
                    })
            };
            if let Some(end) = end {
                blank(&mut out, i + 1, end);
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(offset, body)` of each struct literal of a carrier type: the type's name
/// (optionally path-qualified) directly followed by `{`, excluding struct,
/// impl, and function-signature positions.
fn carrier_literals<'a>(code: &'a str, carriers: &[&str]) -> Vec<(usize, &'a str)> {
    let bytes = code.as_bytes();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut literals = Vec::new();
    for carrier in carriers {
        let mut from = 0;
        while let Some(at) = code[from..].find(carrier) {
            let start = from + at;
            let end = start + carrier.len();
            from = end;
            if start > 0 && is_ident(bytes[start - 1]) {
                continue;
            }
            let rest = &code[end..];
            let trimmed = rest.trim_start();
            // Any whitespace (a blanked comment included) may precede the
            // brace.
            if !trimmed.starts_with('{') {
                continue;
            }
            let path_start = code[..start]
                .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                .len();
            let before = code[..path_start].trim_end();
            if ["struct", "impl", "for", "enum", "->", "trait", "union"]
                .iter()
                .any(|keyword| before.ends_with(keyword))
            {
                continue;
            }
            let open = end + (rest.len() - trimmed.len());
            let mut depth = 0usize;
            let mut close = None;
            for (index, byte) in bytes.iter().enumerate().skip(open) {
                match *byte {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(index);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(close) = close {
                literals.push((start, &code[open + 1..close]));
            }
        }
    }
    literals
}

/// Top-level `field: value` pairs of a struct-literal body (shorthand fields
/// map to their own name), with whitespace removed from values.
fn top_level_fields(body: &str) -> HashMap<String, String> {
    let mut segments = Vec::new();
    let mut depth = 0i32;
    let mut segment_start = 0;
    for (index, byte) in body.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                segments.push(&body[segment_start..index]);
                segment_start = index + 1;
            }
            _ => {}
        }
    }
    segments.push(&body[segment_start..]);
    let mut fields = HashMap::new();
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() || segment.starts_with("..") {
            continue;
        }
        let name_len = segment
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        if name_len == 0 {
            continue;
        }
        let (name, rest) = segment.split_at(name_len);
        let rest = rest.trim_start();
        let value = if rest.is_empty() {
            name.to_string()
        } else if let Some(value) = rest
            .strip_prefix(':')
            .filter(|value| !value.starts_with(':'))
        {
            value.split_whitespace().collect::<String>()
        } else {
            continue;
        };
        fields.insert(name.to_string(), value);
    }
    fields
}
