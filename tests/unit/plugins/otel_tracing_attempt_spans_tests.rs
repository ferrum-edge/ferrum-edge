//! `otel_tracing` per-attempt CLIENT spans (issue #5864).
//!
//! These drive the request-context hooks the proxy retry loops use: an
//! attempt begins at its dispatch site (`run_backend_attempt_for_test` also
//! polls it in the attempt scope the connection pools report into) and ends at
//! `record_backend_attempt`. Live retry coverage is in
//! `tests/functional/functional_otel_attempt_spans_test.rs`, and for the
//! HTTP/3 and WebSocket paths (issues #5867 and #5875) in
//! `tests/functional/functional_otel_attempt_spans_protocols_test.rs`.

use std::collections::HashMap;
use std::time::Duration;

use ferrum_edge::_test_support::{
    BackendAttemptForTest, PlainBridgeAttemptEndForTest, note_backend_attempt_handed_off_for_test,
    note_backend_connection_reused_for_test, note_backend_connection_setup_failed_for_test,
    note_backend_connection_setup_for_test, note_backend_connection_setup_timed_for_test,
    record_backend_attempt_for_test, record_plain_bridge_attempt_for_test,
    records_backend_attempts_for_test, run_backend_attempt_for_test,
    run_backend_attempt_with_header_list_for_test, websocket_backend_dial_refusal_for_test,
};
use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, EnvConfig, types::Proxy};
use ferrum_edge::plugins::{
    Plugin, PluginResult, RequestContext, TransactionSummary, otel_tracing::OtelTracing,
    utils::PluginHttpClient,
};
use ferrum_edge::retry::{ErrorClass, WS_BACKEND_TLS_SNI_UNSUPPORTED};
use serde_json::{Value, json};

const BACKEND_URL: &str = "http://backend.internal:8080/api/test";
const CLIENT_IP: &str = "10.0.0.1";

fn otel(endpoint: Option<&str>, extra: Value) -> OtelTracing {
    let mut config = json!({ "batch_size": 50, "flush_interval_ms": 100 });
    if let Some(endpoint) = endpoint {
        config["endpoint"] = json!(endpoint);
    }
    if let Some(extra) = extra.as_object() {
        config
            .as_object_mut()
            .expect("config object")
            .extend(extra.clone());
    }
    OtelTracing::new_with_http_client(&config, PluginHttpClient::default())
        .expect("valid otel_tracing config")
}

async fn collector() -> wiremock::MockServer {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/v1/traces"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

fn endpoint(server: &wiremock::MockServer) -> String {
    format!("{}/v1/traces", server.uri())
}

/// Every span the collector has received, across export batches.
async fn received_spans(server: &wiremock::MockServer) -> Vec<Value> {
    let requests = server.received_requests().await.unwrap_or_default();
    let mut spans = Vec::new();
    for request in requests {
        let payload: Value = request.body_json().expect("OTLP/JSON body");
        for resource in payload["resourceSpans"].as_array().into_iter().flatten() {
            for scope in resource["scopeSpans"].as_array().into_iter().flatten() {
                spans.extend(scope["spans"].as_array().into_iter().flatten().cloned());
            }
        }
    }
    spans
}

/// Wait until the collector holds `expected` spans, then confirm no more
/// arrive.
async fn exported_spans(server: &wiremock::MockServer, expected: usize) -> Vec<Value> {
    for _ in 0..120 {
        if received_spans(server).await.len() >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let spans = received_spans(server).await;
    assert_eq!(spans.len(), expected, "exported spans: {spans:#?}");
    spans
}

async fn assert_nothing_exported(server: &wiremock::MockServer) {
    tokio::time::sleep(Duration::from_millis(400)).await;
    let spans = received_spans(server).await;
    assert!(spans.is_empty(), "unexpected spans: {spans:#?}");
}

fn attr<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|attribute| attribute["key"] == key)
        .map(|attribute| &attribute["value"])
}

fn string_attr<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    attr(span, key)?["stringValue"].as_str()
}

fn int_attr(span: &Value, key: &str) -> Option<i64> {
    attr(span, key)?["intValue"].as_str()?.parse().ok()
}

fn bool_attr(span: &Value, key: &str) -> Option<bool> {
    attr(span, key)?["boolValue"].as_bool()
}

fn double_attr(span: &Value, key: &str) -> Option<f64> {
    attr(span, key)?["doubleValue"].as_f64()
}

fn assert_ms(span: &Value, key: &str, expected: f64) {
    let value = double_attr(span, key).unwrap_or_else(|| panic!("{key} missing: {span:#}"));
    assert!(
        (value - expected).abs() < 1e-6,
        "{key}={value}, want {expected}"
    );
}

fn unix_nanos(span: &Value, key: &str) -> u128 {
    span[key]
        .as_str()
        .and_then(|value| value.parse().ok())
        .expect("unix nanos")
}

/// The CLIENT spans, ordered by attempt number.
fn client_spans(spans: &[Value]) -> Vec<Value> {
    let mut clients: Vec<Value> = spans
        .iter()
        .filter(|span| span["kind"] == 3)
        .cloned()
        .collect();
    clients.sort_by_key(|span| int_attr(span, "gateway.backend.attempt"));
    clients
}

/// A request `otel_tracing` admitted exactly as the proxy path runs it:
/// `on_request_received`, then `before_proxy` over the backend header map.
async fn traced_request(plugin: &OtelTracing) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = RequestContext::new(
        "10.0.0.1".to_string(),
        "GET".to_string(),
        "/api/test".to_string(),
    );
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut headers = HashMap::from([("x-app".to_string(), "kept".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    (ctx, headers)
}

fn summary_for(ctx: &RequestContext, status: u16) -> TransactionSummary {
    TransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        timestamp_received: "2026-03-23T12:00:00Z".to_string(),
        client_ip: "10.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        http_method: "GET".to_string(),
        request_path: "/api/test".to_string(),
        proxy_id: Some("attempts".to_string()),
        proxy_name: None,
        backend_target: Some(BACKEND_URL.to_string()),
        backend_resolved_ip: None,
        response_status_code: status,
        latency_total_ms: 15.0,
        latency_gateway_processing_ms: 3.0,
        latency_backend_ttfb_ms: 10.0,
        latency_backend_total_ms: 12.0,
        latency_plugin_execution_ms: 1.5,
        latency_plugin_external_io_ms: 0.0,
        latency_gateway_overhead_ms: 1.5,
        request_user_agent: None,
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
        metadata: ctx.metadata.clone(),
        ai_usage_export: None,
        proxy_lifecycle_generation: None,
    }
}

fn traceparent_span_id(traceparent: &str) -> &str {
    traceparent.split('-').nth(2).expect("span id")
}

#[tokio::test]
async fn one_client_span_per_attempt_is_parented_under_the_server_span() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;
    let trace_id = ctx.metadata["trace_id"].clone();
    let server_span_id = ctx.metadata["span_id"].clone();
    let server_traceparent = format!("00-{trace_id}-{server_span_id}-01");
    assert_eq!(headers["traceparent"], server_traceparent);

    let outcomes = [
        (Some(ErrorClass::ConnectionRefused), Some(502)),
        (None, Some(503)),
        (None, Some(200)),
    ];
    let mut dispatched = Vec::new();
    for (error_class, status) in outcomes {
        let (attempt_headers, ()) =
            run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {}).await;
        record_backend_attempt_for_test(&ctx, error_class, error_class.is_none(), status);
        dispatched.push(attempt_headers);
    }
    // The request's own header map (and the client's echo) keep the SERVER
    // span's context; only each attempt's dispatched copy names the attempt.
    assert_eq!(headers["traceparent"], server_traceparent);
    assert_eq!(ctx.metadata["traceparent"], server_traceparent);

    plugin.log(&summary_for(&ctx, 200)).await;
    let spans = exported_spans(&server, 4).await;

    let server_spans: Vec<&Value> = spans.iter().filter(|span| span["kind"] == 2).collect();
    assert_eq!(server_spans.len(), 1);
    let server_span = server_spans[0];
    assert_eq!(server_span["spanId"], server_span_id.as_str());
    // The SERVER span keeps its attributes and gains no attempt attributes.
    assert!(double_attr(server_span, "gateway.latency.total_ms").is_some());
    assert_eq!(string_attr(server_span, "client.address"), Some(CLIENT_IP));
    assert!(attr(server_span, "gateway.backend.attempt").is_none());

    let clients = client_spans(&spans);
    assert_eq!(clients.len(), 3);
    let mut span_ids = Vec::new();
    for (index, (span, attempt_headers)) in clients.iter().zip(&dispatched).enumerate() {
        let span_id = span["spanId"].as_str().expect("span id");
        assert_eq!(span["traceId"], trace_id.as_str());
        assert_eq!(span["parentSpanId"], server_span_id.as_str());
        assert_eq!(span["name"], "GET");
        assert_eq!(
            attempt_headers["traceparent"],
            format!("00-{trace_id}-{span_id}-01"),
            "attempt {} must carry its own span as the backend's parent",
            index + 1
        );
        assert_eq!(attempt_headers["x-app"], "kept");
        assert_eq!(attempt_headers.len(), headers.len());
        assert_eq!(
            int_attr(span, "gateway.backend.attempt"),
            Some(index as i64 + 1)
        );
        assert_eq!(string_attr(span, "http.request.method"), Some("GET"));
        assert_eq!(
            string_attr(span, "server.address"),
            Some("backend.internal")
        );
        assert_eq!(int_attr(span, "server.port"), Some(8080));
        assert!(unix_nanos(span, "startTimeUnixNano") <= unix_nanos(span, "endTimeUnixNano"));
        span_ids.push(span_id.to_string());
    }
    span_ids.push(server_span_id.clone());
    span_ids.sort();
    span_ids.dedup();
    assert_eq!(span_ids.len(), 4, "every attempt has its own span id");

    let first = &clients[0];
    assert_eq!(int_attr(first, "http.request.resend_count"), None);
    assert_eq!(string_attr(first, "gateway.backend.retry_reason"), None);
    assert_eq!(string_attr(first, "error.type"), Some("connection_refused"));
    assert_eq!(
        int_attr(first, "http.response.status_code"),
        None,
        "a gateway-classified failure carries no backend status"
    );
    assert_eq!(first["status"]["code"], 2);

    let second = &clients[1];
    assert_eq!(int_attr(second, "http.request.resend_count"), Some(1));
    assert_eq!(
        string_attr(second, "gateway.backend.retry_reason"),
        Some("connection_refused")
    );
    assert_eq!(int_attr(second, "http.response.status_code"), Some(503));
    assert_eq!(string_attr(second, "error.type"), Some("503"));
    assert_eq!(second["status"]["code"], 2);

    let third = &clients[2];
    assert_eq!(int_attr(third, "http.request.resend_count"), Some(2));
    assert_eq!(
        string_attr(third, "gateway.backend.retry_reason"),
        Some("http_status")
    );
    assert_eq!(int_attr(third, "http.response.status_code"), Some(200));
    assert_eq!(string_attr(third, "error.type"), None);
    assert_eq!(third["status"]["code"], 0);
}

#[tokio::test]
async fn attempt_spans_record_connection_setup_and_reuse_only_when_observed() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;

    // Attempt 1 establishes a connection; the pool timed each phase.
    run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_setup_for_test(
            Duration::from_millis(12),
            Duration::from_millis(2),
            Duration::from_millis(3),
            Some(Duration::from_millis(6)),
        );
    })
    .await;
    record_backend_attempt_for_test(&ctx, None, true, Some(503));

    // A pool report outside every attempt's poll belongs to no attempt.
    note_backend_connection_reused_for_test();

    // Attempt 2 rides a pooled connection.
    run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_reused_for_test();
    })
    .await;
    record_backend_attempt_for_test(&ctx, None, true, Some(503));

    // Attempt 3 goes through a dispatch that observes nothing.
    run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(200));

    let clients = client_spans(&exported_spans(&server, 3).await);
    let timings = [
        "gateway.backend.connection.setup_ms",
        "gateway.backend.connection.dns_ms",
        "gateway.backend.connection.tcp_connect_ms",
        "gateway.backend.connection.tls_handshake_ms",
    ];

    let setup = &clients[0];
    assert_eq!(
        bool_attr(setup, "gateway.backend.connection.reused"),
        Some(false)
    );
    assert_ms(setup, "gateway.backend.connection.setup_ms", 12.0);
    assert_ms(setup, "gateway.backend.connection.dns_ms", 2.0);
    assert_ms(setup, "gateway.backend.connection.tcp_connect_ms", 3.0);
    assert_ms(setup, "gateway.backend.connection.tls_handshake_ms", 6.0);

    let reused = &clients[1];
    assert_eq!(
        bool_attr(reused, "gateway.backend.connection.reused"),
        Some(true)
    );
    for key in timings {
        assert!(attr(reused, key).is_none(), "reused attempt reports {key}");
    }

    let unknown = &clients[2];
    assert!(
        attr(unknown, "gateway.backend.connection.reused").is_none(),
        "an unobserved connection is omitted, never guessed"
    );
    for key in timings {
        assert!(
            attr(unknown, key).is_none(),
            "unobserved attempt reports {key}"
        );
    }
}

#[tokio::test]
async fn an_attempt_no_dispatch_site_began_is_counted_but_not_exported() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;

    // Attempt 1 went out on a path that does not begin attempt spans, so the
    // backend saw the SERVER span's context and no CLIENT span may claim it.
    record_backend_attempt_for_test(&ctx, Some(ErrorClass::ConnectionReset), true, None);
    let (dispatched, ()) =
        run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(200));

    let clients = client_spans(&exported_spans(&server, 1).await);
    let retry = &clients[0];
    assert_eq!(int_attr(retry, "gateway.backend.attempt"), Some(2));
    assert_eq!(int_attr(retry, "http.request.resend_count"), Some(1));
    assert_eq!(
        string_attr(retry, "gateway.backend.retry_reason"),
        Some("connection_reset")
    );
    assert_eq!(
        traceparent_span_id(&dispatched["traceparent"]),
        retry["spanId"].as_str().unwrap()
    );
}

#[tokio::test]
async fn a_handed_off_attempt_dropped_before_it_ends_exports_a_cancelled_span() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;
    let trace_id = ctx.metadata["trace_id"].clone();
    let server_span_id = ctx.metadata["span_id"].clone();

    run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(503));

    // The retry reaches the backend, then the client goes away: the handler
    // future, and with it the attempt and the request context, is dropped
    // before the attempt ends.
    let attempt = BackendAttemptForTest::begin(&ctx, BACKEND_URL, &headers);
    let dispatched = attempt.headers(&headers);
    let in_flight = tokio::time::timeout(
        Duration::from_millis(20),
        attempt.run(std::future::pending::<()>()),
    )
    .await;
    assert!(in_flight.is_err(), "the attempt is still in flight");
    drop(attempt);
    drop(ctx);

    let clients = client_spans(&exported_spans(&server, 2).await);
    assert_eq!(string_attr(&clients[0], "error.type"), Some("503"));
    let cancelled = &clients[1];
    assert_eq!(
        cancelled["spanId"].as_str(),
        Some(traceparent_span_id(&dispatched["traceparent"])),
        "the span the backend holds as its parent is exported"
    );
    assert_eq!(cancelled["traceId"], trace_id.as_str());
    assert_eq!(cancelled["parentSpanId"], server_span_id.as_str());
    assert_eq!(string_attr(cancelled, "error.type"), Some("cancelled"));
    assert_eq!(cancelled["status"]["code"], 2);
    assert_eq!(int_attr(cancelled, "gateway.backend.attempt"), Some(2));
    assert_eq!(int_attr(cancelled, "http.request.resend_count"), Some(1));
    assert_eq!(
        string_attr(cancelled, "gateway.backend.retry_reason"),
        Some("http_status")
    );
    assert_eq!(int_attr(cancelled, "http.response.status_code"), None);
}

#[tokio::test]
async fn an_attempt_never_handed_to_the_backend_is_not_exported_when_dropped() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));

    // Begun, then an early return before its dispatch was ever polled.
    let (ctx, headers) = traced_request(&plugin).await;
    let attempt = BackendAttemptForTest::begin(&ctx, BACKEND_URL, &headers);
    drop(attempt);
    drop(ctx);

    // A dispatch that reports its own handoff refused the attempt before it
    // (a backend admission rejection) and the request returned.
    let (ctx, headers) = traced_request(&plugin).await;
    let attempt = BackendAttemptForTest::begin(&ctx, BACKEND_URL, &headers);
    attempt.handoff_reported_by_dispatch();
    attempt.run(async {}).await;
    drop(attempt);
    drop(ctx);

    // The same dispatch, dropped while still waiting to hand the attempt over.
    let (ctx, headers) = traced_request(&plugin).await;
    let attempt = BackendAttemptForTest::begin(&ctx, BACKEND_URL, &headers);
    attempt.handoff_reported_by_dispatch();
    let waiting = tokio::time::timeout(
        Duration::from_millis(20),
        attempt.run(std::future::pending::<()>()),
    )
    .await;
    assert!(waiting.is_err(), "the attempt is still waiting");
    drop(attempt);
    drop(ctx);

    assert_nothing_exported(&server).await;

    // Control: once that dispatch reports the handoff, the dropped attempt
    // is exported.
    let (ctx, headers) = traced_request(&plugin).await;
    let attempt = BackendAttemptForTest::begin(&ctx, BACKEND_URL, &headers);
    attempt.handoff_reported_by_dispatch();
    let sent = tokio::time::timeout(
        Duration::from_millis(20),
        attempt.run(async {
            note_backend_attempt_handed_off_for_test();
            std::future::pending::<()>().await
        }),
    )
    .await;
    assert!(sent.is_err(), "the attempt is still in flight");
    drop(attempt);
    drop(ctx);

    let clients = client_spans(&exported_spans(&server, 1).await);
    assert_eq!(string_attr(&clients[0], "error.type"), Some("cancelled"));
    assert_eq!(int_attr(&clients[0], "gateway.backend.attempt"), Some(1));
}

#[tokio::test]
async fn attempt_span_attributes_respect_max_attribute_bytes() {
    let server = collector().await;
    let plugin = otel(
        Some(&endpoint(&server)),
        json!({ "max_attribute_bytes": 64 }),
    );
    let (ctx, headers) = traced_request(&plugin).await;
    let long_host = format!("{}.example", "backend-label.".repeat(20));
    let backend_url = format!("http://{long_host}:9443/api");

    run_backend_attempt_for_test(&ctx, &backend_url, &headers, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(200));

    let clients = client_spans(&exported_spans(&server, 1).await);
    let address = string_attr(&clients[0], "server.address").expect("server.address");
    assert!(
        address.len() <= 64,
        "server.address is {} bytes",
        address.len()
    );
    assert!(address.ends_with("..."));
    assert_eq!(int_attr(&clients[0], "server.port"), Some(9443));
}

#[tokio::test]
async fn unsampled_requests_dispatch_unchanged_and_export_nothing() {
    let server = collector().await;
    let plugin = otel(
        Some(&endpoint(&server)),
        json!({ "root_sampling": "always_off" }),
    );
    let (ctx, headers) = traced_request(&plugin).await;
    assert!(headers["traceparent"].ends_with("-00"));

    for status in [503, 200] {
        let (dispatched, ()) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
            note_backend_connection_reused_for_test();
        })
        .await;
        assert_eq!(
            dispatched, headers,
            "an unsampled attempt keeps the request headers"
        );
        record_backend_attempt_for_test(&ctx, None, true, Some(status));
    }
    plugin.log(&summary_for(&ctx, 200)).await;
    assert_nothing_exported(&server).await;
}

#[tokio::test]
async fn propagation_only_and_absent_tracing_dispatch_unchanged_headers() {
    // Propagation-only mode has no exporter, so it records no attempt spans
    // and the backend keeps the gateway span's context.
    let plugin = otel(None, json!({}));
    let (ctx, headers) = traced_request(&plugin).await;
    let (dispatched, ()) =
        run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(200));
    assert_eq!(dispatched, headers);
    assert_eq!(
        traceparent_span_id(&dispatched["traceparent"]),
        ctx.metadata["span_id"]
    );

    // Without `otel_tracing` at all, every hook is inert.
    let ctx = RequestContext::new("10.0.0.1".into(), "GET".into(), "/".into());
    let headers = HashMap::from([("x-app".to_string(), "kept".to_string())]);
    let (dispatched, ()) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_reused_for_test();
    })
    .await;
    record_backend_attempt_for_test(&ctx, None, true, Some(200));
    assert_eq!(dispatched, headers);
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

#[tokio::test]
async fn a_header_list_attempt_replaces_every_traceparent_entry_with_its_own_span() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;
    let trace_id = ctx.metadata["trace_id"].clone();
    let server_span_id = ctx.metadata["span_id"].clone();

    // A WebSocket upgrade forwards an ordered header list: repeated names keep
    // their order, and any `traceparent` spelling is the gateway's to replace.
    let upgrade = [
        header("x-app", "first"),
        header("Traceparent", &headers["traceparent"]),
        header("x-app", "second"),
        header("traceparent", "00-stale"),
    ];
    let (dispatched, ()) = run_backend_attempt_with_header_list_for_test(
        &ctx,
        "http://backend.internal:8080/ws",
        &upgrade,
        async {},
    )
    .await;
    record_backend_attempt_for_test(&ctx, None, true, Some(101));

    let clients = client_spans(&exported_spans(&server, 1).await);
    let attempt = &clients[0];
    let span_id = attempt["spanId"].as_str().expect("span id");
    assert_eq!(
        dispatched,
        [
            header("x-app", "first"),
            header("x-app", "second"),
            header("traceparent", &format!("00-{trace_id}-{span_id}-01")),
        ],
        "the upgrade carries exactly one traceparent, naming its attempt"
    );
    assert_eq!(attempt["parentSpanId"], server_span_id.as_str());
    assert_eq!(int_attr(attempt, "gateway.backend.attempt"), Some(1));
    assert_eq!(int_attr(attempt, "http.response.status_code"), Some(101));
    assert_eq!(string_attr(attempt, "error.type"), None);
    assert_eq!(int_attr(attempt, "server.port"), Some(8080));
}

#[tokio::test]
async fn a_header_list_attempt_without_an_exporting_trace_keeps_its_headers() {
    let upgrade = [header("x-app", "kept"), header("traceparent", "00-server")];

    // Without `otel_tracing` the list is dispatched as it is.
    let ctx = RequestContext::new("10.0.0.1".into(), "GET".into(), "/ws".into());
    let (dispatched, ()) =
        run_backend_attempt_with_header_list_for_test(&ctx, BACKEND_URL, &upgrade, async {}).await;
    assert_eq!(dispatched, upgrade);

    // Propagation-only mode records no attempt spans either.
    let plugin = otel(None, json!({}));
    let (ctx, _) = traced_request(&plugin).await;
    let (dispatched, ()) =
        run_backend_attempt_with_header_list_for_test(&ctx, BACKEND_URL, &upgrade, async {}).await;
    record_backend_attempt_for_test(&ctx, None, true, Some(101));
    assert_eq!(dispatched, upgrade);
}

#[tokio::test]
async fn connection_setup_timing_reads_the_clock_only_for_a_traced_attempt() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;

    // Outside every attempt's poll the pools read no clock and report nothing.
    assert!(!note_backend_connection_setup_timed_for_test());

    let (_, armed) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_setup_timed_for_test()
    })
    .await;
    assert!(armed, "a traced attempt arms the connection-setup clock");
    record_backend_attempt_for_test(&ctx, None, true, Some(200));

    let clients = client_spans(&exported_spans(&server, 1).await);
    let setup = &clients[0];
    assert_eq!(
        bool_attr(setup, "gateway.backend.connection.reused"),
        Some(false)
    );
    for key in [
        "gateway.backend.connection.setup_ms",
        "gateway.backend.connection.dns_ms",
        "gateway.backend.connection.tcp_connect_ms",
        "gateway.backend.connection.tls_handshake_ms",
    ] {
        let value = double_attr(setup, key).unwrap_or_else(|| panic!("{key} missing"));
        assert!(value >= 0.0, "{key}={value}");
    }

    // An unsampled request and a request without tracing leave it unarmed.
    let unsampled = otel(
        Some(&endpoint(&server)),
        json!({ "root_sampling": "always_off" }),
    );
    let (ctx, headers) = traced_request(&unsampled).await;
    let (_, armed) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_setup_timed_for_test()
    })
    .await;
    assert!(!armed, "an unsampled attempt reads no clock");

    let ctx = RequestContext::new("10.0.0.1".into(), "GET".into(), "/".into());
    let (_, armed) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_setup_timed_for_test()
    })
    .await;
    assert!(!armed, "a request without tracing reads no clock");
}

#[tokio::test]
async fn a_failed_connection_setup_is_noted_by_the_setup_clock_lookup() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, headers) = traced_request(&plugin).await;

    // Outside every attempt's poll the setup clock reads and notes nothing.
    assert!(!note_backend_connection_setup_failed_for_test());

    let (_, armed) = run_backend_attempt_for_test(&ctx, BACKEND_URL, &headers, async {
        note_backend_connection_setup_failed_for_test()
    })
    .await;
    assert!(armed, "a traced attempt arms the connection-setup clock");
    record_backend_attempt_for_test(&ctx, Some(ErrorClass::ConnectionRefused), false, None);

    // The one lookup that read the clock also noted the setup: a connection
    // that never came up reports `reused: false` without `setup_ms`.
    let clients = client_spans(&exported_spans(&server, 1).await);
    let attempt = &clients[0];
    assert_eq!(
        bool_attr(attempt, "gateway.backend.connection.reused"),
        Some(false)
    );
    assert!(double_attr(attempt, "gateway.backend.connection.setup_ms").is_none());
    assert_eq!(
        string_attr(attempt, "error.type"),
        Some("connection_refused")
    );
}

#[tokio::test]
async fn only_a_request_with_an_attempt_recorder_records_backend_attempts() {
    // Without `otel_tracing` (and without a diagnostic reference) nothing
    // records an attempt, so the HTTP/3 bridge derives no attempt record.
    let ctx = RequestContext::new(CLIENT_IP.into(), "GET".into(), "/".into());
    assert!(!records_backend_attempts_for_test(&ctx));

    let propagation_only = otel(None, json!({}));
    let (ctx, _) = traced_request(&propagation_only).await;
    assert!(!records_backend_attempts_for_test(&ctx));

    let server = collector().await;
    let unsampled = otel(
        Some(&endpoint(&server)),
        json!({ "root_sampling": "always_off" }),
    );
    let (ctx, _) = traced_request(&unsampled).await;
    assert!(!records_backend_attempts_for_test(&ctx));

    let sampled = otel(Some(&endpoint(&server)), json!({}));
    let (ctx, _) = traced_request(&sampled).await;
    assert!(records_backend_attempts_for_test(&ctx));
}

/// Run one HTTP/3 bridge attempt in its scope, then record how it ended at
/// the bridge's one record point.
async fn record_bridge_attempt(
    ctx: &mut RequestContext,
    headers: &HashMap<String, String>,
    end: PlainBridgeAttemptEndForTest,
) {
    let (_, ()) = run_backend_attempt_for_test(ctx, BACKEND_URL, headers, async {}).await;
    record_plain_bridge_attempt_for_test(ctx, end);
}

/// An attempt span's `(http.response.status_code, error.type)`.
fn attempt_outcome(span: &Value) -> (Option<i64>, Option<&str>) {
    (
        int_attr(span, "http.response.status_code"),
        string_attr(span, "error.type"),
    )
}

#[tokio::test]
async fn http3_bridge_attempts_record_the_class_their_terminal_reports() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (mut ctx, headers) = traced_request(&plugin).await;

    // Every way an HTTP/3 → HTTP/1.1/HTTP/2 bridge attempt can end, each
    // recorded once, in order (issue #5875).
    for end in [
        PlainBridgeAttemptEndForTest::Response(503),
        PlainBridgeAttemptEndForTest::HeaderTimeout,
        PlainBridgeAttemptEndForTest::WriteWatermark,
        PlainBridgeAttemptEndForTest::GrpcWebDeadline { handed_off: true },
        PlainBridgeAttemptEndForTest::PeerGone,
        PlainBridgeAttemptEndForTest::UploadTooLarge,
        PlainBridgeAttemptEndForTest::Response(200),
    ] {
        record_bridge_attempt(&mut ctx, &headers, end).await;
    }

    let clients = client_spans(&exported_spans(&server, 7).await);
    let attempts: Vec<Option<i64>> = clients
        .iter()
        .map(|span| int_attr(span, "gateway.backend.attempt"))
        .collect();
    assert_eq!(attempts, (1..=7).map(Some).collect::<Vec<_>>());
    let outcomes: Vec<(Option<i64>, Option<&str>)> = clients.iter().map(attempt_outcome).collect();
    assert_eq!(
        outcomes,
        [
            // The backend's own answer keeps its status.
            (Some(503), Some("503")),
            // A backend read or write watermark before the response head.
            (None, Some("read_write_timeout")),
            (None, Some("read_write_timeout")),
            // A gRPC-Web deadline that was not the route attempt budget, and
            // a client that went away, are the client's.
            (None, Some("client_disconnect")),
            (None, Some("client_disconnect")),
            (None, Some("request_body_too_large")),
            (Some(200), None),
        ]
    );
    assert_eq!(
        string_attr(&clients[1], "gateway.backend.retry_reason"),
        Some("http_status")
    );
}

/// A response-header bound that fired while the client had not finished its
/// own streamed upload is answered with the health-neutral `408`, so the
/// attempt is the client's, as proxy core records it; the same bound with the
/// backend holding the upload stays the backend's timeout.
#[tokio::test]
async fn an_http3_bridge_client_upload_stall_is_recorded_as_the_clients() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (mut ctx, headers) = traced_request(&plugin).await;
    for end in [
        PlainBridgeAttemptEndForTest::ClientUploadStall,
        PlainBridgeAttemptEndForTest::HeaderTimeout,
    ] {
        record_bridge_attempt(&mut ctx, &headers, end).await;
    }

    let clients = client_spans(&exported_spans(&server, 2).await);
    let outcomes: Vec<(Option<i64>, Option<&str>)> = clients.iter().map(attempt_outcome).collect();
    assert_eq!(
        outcomes,
        [
            (None, Some("client_disconnect")),
            (None, Some("read_write_timeout")),
        ]
    );
}

#[tokio::test]
async fn an_http3_bridge_attempt_budget_expiry_is_the_backends_only_after_handoff() {
    let server = collector().await;
    let plugin = otel(Some(&endpoint(&server)), json!({}));
    let (mut ctx, headers) = traced_request(&plugin).await;
    // The route's per-attempt budget (#5646) is the gRPC-Web RPC deadline in
    // force, and it has passed.
    ctx.route_override_attempt_timeout_ms = Some(1);
    ctx.arm_route_request_deadline(true);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(ctx.grpc_deadline_is_route_attempt_budget());
    let deadline = ctx.grpc_deadline_at().expect("RPC deadline");
    assert!(deadline <= tokio::time::Instant::now());

    // The terminal charges the backend only for an attempt it was handed
    // (issue #5875): before the handoff the expiry stays the client's, and the
    // attempt is recorded the same way.
    for handed_off in [true, false] {
        let end = PlainBridgeAttemptEndForTest::GrpcWebDeadline { handed_off };
        record_bridge_attempt(&mut ctx, &headers, end).await;
    }

    let clients = client_spans(&exported_spans(&server, 2).await);
    let outcomes: Vec<(Option<i64>, Option<&str>)> = clients.iter().map(attempt_outcome).collect();
    assert_eq!(
        outcomes,
        [
            (None, Some("read_write_timeout")),
            (None, Some("client_disconnect")),
        ]
    );
}

#[test]
fn websocket_dial_policy_refusals_are_screened_without_dialing() {
    // The screen `connect_websocket_backend` applies before it dials, which
    // the WebSocket handshake loops also run BEFORE an attempt begins, so a
    // refusal exports no CLIENT span (issue #5875).
    let env_config = EnvConfig {
        backend_allow_ips: BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both),
        ..EnvConfig::default()
    };
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "ws-dial-refusal",
        "backend_host": "backend.internal",
        "backend_port": 8443,
        "backend_scheme": "https",
    }))
    .expect("test proxy should deserialize");

    let denied = websocket_backend_dial_refusal_for_test(
        "wss://169.254.169.254:8443/ws",
        &proxy,
        &env_config,
    )
    .expect("a literal-IP backend the egress policy denies is refused");
    assert!(denied.contains("egress policy"), "refusal: {denied}");

    // A hostname is screened by the resolver while the attempt dials, and an
    // allowed literal dials.
    for allowed in ["wss://backend.internal:8443/ws", "wss://127.0.0.1:8443/ws"] {
        assert_eq!(
            websocket_backend_dial_refusal_for_test(allowed, &proxy, &env_config),
            None,
            "{allowed} must dial"
        );
    }

    let mut sni_proxy = proxy.clone();
    sni_proxy.resolved_tls.sni = Some("backend.example.com".to_string());
    assert_eq!(
        websocket_backend_dial_refusal_for_test(
            "wss://backend.internal:8443/ws",
            &sni_proxy,
            &env_config,
        )
        .as_deref(),
        Some(WS_BACKEND_TLS_SNI_UNSUPPORTED),
        "a backend TLS SNI override the WebSocket transport cannot apply is refused"
    );
}
