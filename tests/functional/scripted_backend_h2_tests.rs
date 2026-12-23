//! Phase-2 acceptance tests for the scripted-backend framework.
//!
//! Each test ties the H2 / gRPC scripted backend to a ferrum-edge gateway
//! running in binary mode and asserts an observable failure-mode behavior
//! at the HTTP/2 + gRPC layer: GOAWAY classification, stream reset
//! classification, missing-trailer fallback, gRPC status preservation,
//! gRPC trailer sanitization, flow-control write timeouts, and H2-pool
//! connection reuse.
//! gRPC request header sanitization, flow-control write timeouts, and
//! H2-pool connection reuse.
//!
//! Run with: `cargo build --bin ferrum-edge && cargo test --test
//! functional_tests scripted_backend_h2 -- --ignored --nocapture`.
//!
//! See `docs/plans/test_framework_scripted_backends.md` Phase 2 for the
//! scope of these tests.
//!
//! Step-vocabulary audit: every `GrpcStep` is exercised in this file.
//! `H2Step::SendGoawayAndClose`, `H2Step::SendRstStream`, and
//! `H2Step::DropConnection` are exercised through the corresponding
//! `GrpcStep::{SendGoaway,SendRstStream,CloseAfterHeaders}` lowering.
//! `GrpcStep::{AcceptStreamingRpc,ExpectReset}` cover the live bidi deadline
//! cancellation path.
//! `GrpcStep::AwaitTestSignal` / `H2Step::AwaitTestSignal` gate the pooled
//! GOAWAY canceled-send regression so response headers land before GOAWAY.
//! `H2Step::SendGoaway` (the non-closing graceful form) is intentionally
//! reserved for in-flight graceful-drain coverage: the round-2 matrix needs
//! a terminal connection fault, so it uses `SendGoawayAndClose` instead.

#![allow(clippy::bool_assert_comparison)]

use crate::scaffolding::backends::{
    ConnectionSettings, GrpcStep, H2Step, HttpStep, MatchHeaders, MatchRpc, RequestMatcher,
    ScriptedGrpcBackend, ScriptedH2Backend, ScriptedHttp1Backend, ScriptedTcpBackend, TcpStep,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::raw_h2::join_idle_h2_driver;
use crate::scaffolding::clients::{GrpcClient, Http2Client};
use crate::scaffolding::file_mode_yaml_for_backend_with;
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{reserve_port, reserve_refused_tcp_port};
use crate::scaffolding::to_file_mode_yaml;
use bytes::Bytes;
use ferrum_edge::time_compat::UtcTimestamp;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Test-side signals proving the gateway took the gRPC backend-error
/// path. The assertion below is satisfied when ANY of these appear in
/// the captured log; each is a structured marker tied to a specific
/// gateway code path and is absent from happy-path / startup logs.
///
/// We intentionally keep multiple signals because no single one is
/// available in every reviewer environment:
///
/// * `BACKEND_ERROR_LOG` — `error!()` line at the `ferrum_edge::proxy::
///   grpc_proxy` target. Fires whenever `sender.send_request(...)`
///   returns Err on the streaming-body dispatch (GOAWAY pre-headers,
///   RST during early header exchange). Emitted at ERROR level so it
///   survives any `RUST_LOG` filter that doesn't suppress ERROR (the
///   gateway's default is `warn`, which still shows ERROR). This is the
///   signal a reviewer
///   testing with restrictive `RUST_LOG` will see and was the only
///   one they reported.
/// * `BODY_ERROR_CLASS_FIELD` — `"body_error_class":"..."` in the
///   `TransactionSummary` access-log JSON, fired by the deferred body
///   logger when the response stream errors after headers were already
///   forwarded. Requires the `stdout_logging` plugin (wired in by
///   `spawn_grpc_harness`); the access-log JSON is written straight to
///   stdout, independent of `RUST_LOG` / `FERRUM_LOG_LEVEL`.
/// * `REJECTION_PHASE_FIELD` — `"rejection_phase":"grpc_backend_error"`
///   inside the access-log JSON's metadata, fired by the synchronous
///   gRPC backend-error path in `src/proxy/mod.rs`. Same loading
///   requirements as `BODY_ERROR_CLASS_FIELD`.
///
/// Form note for the access-log signals: `stdout_logging` writes the
/// `TransactionSummary` as its own raw JSON line through the non-blocking
/// access-log writer, so the fields appear unescaped (`"field":"`). The
/// escaped form (`\"field\":\"`), from a summary embedded in an outer tracing
/// JSON `fields.message`, is accepted too, as the sibling suites'
/// `has_read_write_timeout_class` helpers do. Matching only the escaped form
/// made the post-headers RST_STREAM outcome (which records only
/// `body_error_class`) fail whenever the reset lost the header race.
const BACKEND_ERROR_LOG: &str = "gRPC backend request failed";
const BODY_ERROR_CLASS_FIELD: &str = "\"body_error_class\":\"";
const BODY_ERROR_CLASS_FIELD_ESCAPED: &str = "\\\"body_error_class\\\":\\\"";
const REJECTION_PHASE_FIELD: &str = "\"rejection_phase\":\"grpc_backend_error\"";
const REJECTION_PHASE_FIELD_ESCAPED: &str = "\\\"rejection_phase\\\":\\\"grpc_backend_error\\\"";

fn has_backend_error_signal(logs: &str) -> bool {
    logs.contains(BACKEND_ERROR_LOG)
        || logs.contains(BODY_ERROR_CLASS_FIELD)
        || logs.contains(BODY_ERROR_CLASS_FIELD_ESCAPED)
        || logs.contains(REJECTION_PHASE_FIELD)
        || logs.contains(REJECTION_PHASE_FIELD_ESCAPED)
}

/// The pre-header backend-failure signals alone: the ERROR log and the
/// `grpc_backend_error` rejection phase. Unlike [`has_backend_error_signal`]
/// it does not accept any `body_error_class`, so a test that must see a
/// post-header failure classified as a specific class can still accept the
/// pre-header outcome without accepting a wrong class.
fn has_pre_header_backend_failure_signal(logs: &str) -> bool {
    logs.contains(BACKEND_ERROR_LOG)
        || logs.contains(REJECTION_PHASE_FIELD)
        || logs.contains(REJECTION_PHASE_FIELD_ESCAPED)
}

/// Poll the captured output until a backend-error signal appears, then
/// return the full snapshot. Polling is necessary because the
/// `stdout_logging` access-log routes through Ferrum's bounded
/// non-blocking writer, which lags the response by tens of ms; a bare
/// `captured_combined()` snapshot races the flush.
///
/// We force a drain by sending a couple of admin `/health` probes
/// through the same gateway after the failing RPC: each probe emits
/// its own log events, which travel through the same writer thread,
/// guaranteeing that everything queued before them (including our
/// target access-log line) has reached the underlying writer.
///
/// On timeout, return the latest snapshot so the panic message shows
/// what WAS logged. The polling loop exits as soon as ANY of the
/// signals (`BACKEND_ERROR_LOG`, `BODY_ERROR_CLASS_FIELD`,
/// `REJECTION_PHASE_FIELD`) appears — see [`has_backend_error_signal`]
/// for the rationale.
async fn collect_flushed_logs(harness: &GatewayHarness) -> String {
    if let Ok(base) = harness.admin_url("/health").parse::<reqwest::Url>() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(500))
            .build()
            .expect("reqwest client");
        for _ in 0..2 {
            let _ = client.get(base.clone()).send().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let logs = harness.captured_combined().unwrap_or_default();
        if has_backend_error_signal(&logs) {
            return logs;
        }
        if Instant::now() >= deadline {
            return logs;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// GET the backend capability registry and return the single entry (tests
/// configure a single proxy so the registry holds exactly one). Returns
/// `None` until the async warmup probe has classified the backend.
async fn fetch_capability_entry(harness: &GatewayHarness) -> Option<Value> {
    let body = harness.get_admin_json("/backend-capabilities").await.ok()?;
    body["entries"].as_array()?.first().cloned()
}

/// Poll the capability registry until the backend is classified
/// `plain_http.h2_tls == "supported"`, or the deadline expires. Direct-H2
/// dispatch (`ResponseBody::StreamingH2`) only engages once the backend is
/// proven h2-over-TLS capable; before that the request falls back to the
/// reqwest arm, so tests that mean to exercise the direct-H2 inspector must
/// gate on this first.
async fn wait_for_h2_tls_supported(harness: &GatewayHarness, timeout: Duration) -> Option<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(entry) = fetch_capability_entry(harness).await
            && entry["plain_http"]["h2_tls"].as_str() == Some("supported")
        {
            return Some(entry);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Build a file-mode YAML that points a gRPC proxy at the given port over
/// plain HTTP (h2c — the gateway's gRPC pool performs an h2c handshake
/// when `backend_scheme: http`). Callers can merge additional overrides
/// into the proxy definition via `overrides`.
fn grpc_file_config(port: u16, overrides: Value) -> String {
    grpc_file_config_with_log_config(port, overrides, json!({}))
}

fn grpc_file_config_with_log_config(port: u16, overrides: Value, log_config: Value) -> String {
    let mut proxy = json!({
        "id": "grpc-scripted",
        "listen_path": "/grpc",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
    });
    if let (Some(proxy_obj), Some(overrides_obj)) = (proxy.as_object_mut(), overrides.as_object()) {
        for (k, v) in overrides_obj {
            proxy_obj.insert(k.clone(), v.clone());
        }
    }
    // `stdout_logging` emits the `TransactionSummary` as a JSON line on
    // stdout, independent of the log-level filter. This is what the
    // protocol-classification assertions below grep for (`"error_class":"..."` and
    // `"rejection_phase":"grpc_backend_error"`) — structured signals that
    // beat the old broad substring checks ("grpc", "backend"), which
    // matched ordinary startup / routing logs and would have silently
    // passed against a gateway regression that logged no classifier at all.
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "config": log_config,
            "scope": "global",
            "enabled": true,
        }],
    });
    // `to_file_mode_yaml` tags the enum-typed nodes an override may carry
    // (`retry.backoff`); a bare `serde_yaml::to_string` emits the JSON
    // singleton-map spelling, which the file loader rejects.
    to_file_mode_yaml(&config)
}

fn grpc_chargeback_file_config(port: u16, overrides: Value) -> String {
    let mut proxy = json!({
        "id": "grpc-chargeback",
        "listen_path": "/grpc",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "auth_mode": "single",
        "plugins": [
            {"plugin_config_id": "grpc-chargeback-key-auth"},
            {"plugin_config_id": "grpc-chargeback-pricing"}
        ],
    });
    if let (Some(proxy_obj), Some(overrides_obj)) = (proxy.as_object_mut(), overrides.as_object()) {
        for (key, value) in overrides_obj {
            proxy_obj.insert(key.clone(), value.clone());
        }
    }
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [{
            "id": "grpc-chargeback-consumer",
            "username": "grpc-chargeback-user",
            "credentials": {
                "keyauth": [{"key": "grpc-chargeback-key-99887766"}]
            }
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "grpc-chargeback-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "grpc-chargeback",
                "enabled": true,
                "config": {"key_location": "header:x-api-key"},
            },
            {
                "id": "grpc-chargeback-pricing",
                "plugin_name": "api_chargeback",
                "scope": "proxy",
                "proxy_id": "grpc-chargeback",
                "enabled": true,
                "config": {
                    "pricing_tiers": [
                        {"status_codes": [200], "price_per_call": 0.001},
                        {"status_codes": [503], "price_per_call": 0.009}
                    ],
                    "render_cache_ttl_seconds": 0,
                    "cache_invalidation_min_age_ms": 0,
                    "cleanup_interval_seconds": 0,
                },
            }
        ],
    });
    serde_yaml::to_string(&config).expect("serialize gRPC chargeback yaml")
}

/// Same shape as [`grpc_chargeback_file_config`] plus per-byte bandwidth
/// pricing, so a test can assert the uploaded request bytes the gateway
/// actually forwarded (GHSA-8x5h-g4xh-hgc9).
fn grpc_chargeback_bandwidth_file_config(port: u16, overrides: Value) -> String {
    let mut proxy = json!({
        "id": "grpc-chargeback",
        "listen_path": "/grpc",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "auth_mode": "single",
        "plugins": [
            {"plugin_config_id": "grpc-chargeback-key-auth"},
            {"plugin_config_id": "grpc-chargeback-pricing"}
        ],
    });
    if let (Some(proxy_obj), Some(overrides_obj)) = (proxy.as_object_mut(), overrides.as_object()) {
        for (key, value) in overrides_obj {
            proxy_obj.insert(key.clone(), value.clone());
        }
    }
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [{
            "id": "grpc-chargeback-consumer",
            "username": "grpc-chargeback-user",
            "credentials": {
                "keyauth": [{"key": "grpc-chargeback-key-99887766"}]
            }
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "grpc-chargeback-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "grpc-chargeback",
                "enabled": true,
                "config": {"key_location": "header:x-api-key"},
            },
            {
                "id": "grpc-chargeback-pricing",
                "plugin_name": "api_chargeback",
                "scope": "proxy",
                "proxy_id": "grpc-chargeback",
                "enabled": true,
                "config": {
                    "pricing_tiers": [
                        {"status_codes": [200], "price_per_call": 0.001}
                    ],
                    "bandwidth_pricing": {
                        "price_per_byte_sent": 0.01,
                        "price_per_byte_received": 0.02
                    },
                    "render_cache_ttl_seconds": 0,
                    "cache_invalidation_min_age_ms": 0,
                    "cleanup_interval_seconds": 0,
                },
            }
        ],
    });
    serde_yaml::to_string(&config).expect("serialize gRPC chargeback bandwidth yaml")
}

async fn wait_for_chargeback_statuses(
    harness: &GatewayHarness,
    consumer: &str,
    proxy_id: &str,
    expected: &[(u16, u64)],
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let charges = harness
            .get_admin_json("/charges?format=json")
            .await
            .expect("fetch chargeback JSON");
        let by_status = &charges["consumers"][consumer]["proxies"][proxy_id]["by_status"];
        if expected.iter().all(|(status, calls)| {
            let status = status.to_string();
            by_status
                .get(status.as_str())
                .and_then(|entry| entry["calls"].as_u64())
                == Some(*calls)
        }) {
            return charges;
        }
        assert!(
            Instant::now() < deadline,
            "chargeback statuses did not settle: expected={expected:?}, charges={charges:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// gRPC scripted-backend config with one proxy-scoped `grpc_deadline`
/// policy. Kept separate from `grpc_file_config` so the broad scripted H2
/// suite retains its existing stdout-only plugin chain.
fn grpc_deadline_file_config(port: u16, deadline_config: Value) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "grpc-deadline-scripted",
            "listen_path": "/grpc",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "plugins": [{ "plugin_config_id": "grpc-deadline" }],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-deadline",
            "plugin_name": "grpc_deadline",
            "config": deadline_config,
            "scope": "proxy",
            "proxy_id": "grpc-deadline-scripted",
            "enabled": true,
        }],
    });
    serde_yaml::to_string(&config).expect("serialize grpc_deadline yaml")
}

/// Add a one-failure circuit breaker to the deadline fixture. A follow-up
/// healthy RPC then proves client-owned deadline expiry was recorded as neutral
/// rather than poisoning backend health.
fn grpc_deadline_cb_file_config(port: u16, deadline_config: Value) -> String {
    let mut config: Value = serde_yaml::from_str(&grpc_deadline_file_config(port, deadline_config))
        .expect("parse grpc_deadline yaml");
    config["proxies"][0]["circuit_breaker"] = json!({
        "failure_threshold": 1,
        "success_threshold": 1,
        "timeout_seconds": 30,
        "failure_status_codes": [500, 502, 503, 504],
        "half_open_max_requests": 1,
        "trip_on_connection_errors": true,
    });
    serde_yaml::to_string(&config).expect("serialize grpc_deadline circuit-breaker yaml")
}

/// Spawn a gateway harness with the Phase-2 test defaults.
///
/// All tests in this module need the same harness setup:
///   * `.log_level("info")` so the gateway's runtime tracing logs (e.g.
///     the `gRPC backend request failed` ERROR signal) are visible,
///   * `.env("RUST_LOG", "info")` so a reviewer or CI machine with
///     `RUST_LOG=error` (or similar) in their shell doesn't suppress
///     those runtime logs — `EnvFilter` reads `RUST_LOG` first and only
///     falls back to `FERRUM_LOG_LEVEL` when it's unset. The
///     `stdout_logging` access-log JSON is written to stdout
///     independent of this filter, so the access-log signals hold
///     regardless. Matches the pattern in
///     `tests/functional/functional_logging_test.rs`.
///   * `.capture_output()` so `captured_combined()` can read back the
///     subprocess's stdout/stderr files.
///
/// Centralizing these avoids drift — Phase-1 shipped with bare
/// `.log_level("info")` on each builder call, and a reviewer's
/// inherited `RUST_LOG` caused the runtime-log signal in the
/// GOAWAY/RST tests to regress until this helper was introduced.
async fn spawn_grpc_harness(yaml: String) -> GatewayHarness {
    GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway")
}

// ────────────────────────────────────────────────────────────────────────────
// Test 1 — backend GOAWAY mid-request → 502 + ProtocolError class.
// ────────────────────────────────────────────────────────────────────────────
//
// The scripted gRPC backend accepts the RPC, then immediately issues a
// GOAWAY (INTERNAL_ERROR) without answering. The gateway's gRPC pool must
// surface this as a clean failure — not a hang, not a generic 500.
//
// Observables:
//   - HTTP status on the response is 200 (gRPC wraps errors in trailers)
//     OR 502 if the gateway decided to bail before wrapping.
//   - `grpc-status` trailer is a non-OK code (UNAVAILABLE or INTERNAL).
//   - Gateway logs contain a gRPC-error signal (`grpc:` error, `GOAWAY`,
//     `h2 GOAWAY`, etc.).
//   - The backend observed exactly one request stream.
//   - `mark_h3_unsupported` MUST NOT fire — H3 is orthogonal to H2 GOAWAY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_goaway_mid_request_handled_gracefully() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        // INTERNAL_ERROR (2) GOAWAY and close. No RespondHeaders first —
        // we want the gateway to observe the connection-level failure
        // before getting a response body.
        .step(GrpcStep::SendGoaway { error_code: 2 })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let rpc_started = Instant::now();
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("response surfaced");
    let rpc_elapsed = rpc_started.elapsed();

    // "Must not hang" is the core property of this test. `GrpcClient::unary`
    // synthesizes `stream_error: "response timed out"` after its internal
    // 20s budget, so the structural `has_error` predicate below would
    // trivially pass on a gateway hang — the client's timeout masks the
    // regression. Bound the elapsed time FIRST so a hang fails the test
    // before `has_error` gets a chance to swallow it. A correctly-behaving
    // gateway classifies the GOAWAY and responds in milliseconds; three
    // seconds is a generous CI-tolerant ceiling.
    assert!(
        rpc_elapsed < Duration::from_secs(3),
        "gateway appears to have hung on pre-headers GOAWAY — RPC took \
         {rpc_elapsed:?} (client timeout is 20s). The point of this test \
         is to verify the gateway does NOT deadlock."
    );

    // The gateway responds with a well-formed gRPC error (not a hang).
    // HTTP status may be 200 with trailers, or non-200 if the gateway
    // bailed before wrapping — either proves the gateway handled the
    // GOAWAY gracefully. A grpc-status code of OK (0) would indicate the
    // gateway incorrectly masked the failure.
    let has_error = response.http_status == 502
        || response.http_status == 503
        || response.grpc_status().is_some_and(|s| s != 0)
        || response.stream_error.is_some();
    assert!(
        has_error,
        "expected a gRPC error / transport error, got http={} grpc-status={:?} trailers={:?} stream_error={:?}",
        response.http_status,
        response.grpc_status(),
        response.trailers,
        response.stream_error
    );

    // The backend observed exactly one request stream.
    let streams = backend.received_streams().await;
    assert_eq!(
        streams.len(),
        1,
        "expected 1 stream at backend, got {:?}",
        streams
    );

    // Gateway logs: confirm the gateway emitted a *structured* backend-error
    // signal. See [`has_backend_error_signal`] for the three accepted
    // markers and why ANY of them satisfies the "gateway noticed the
    // failure and classified it" guarantee. We use `OR` (rather than
    // requiring all three) because their availability differs by
    // environment: the access-log fields are written to stdout by
    // `stdout_logging` regardless of the log filter, while the `gRPC
    // backend request failed` ERROR log fires at the gateway's default
    // level and is what reviewer environments with restrictive
    // `RUST_LOG` will see. None of the signals appear on
    // the happy path or in ordinary startup / routing logs, so each is
    // load-bearing on its own.
    let logs = collect_flushed_logs(&harness).await;
    assert!(
        has_backend_error_signal(&logs),
        "expected the gateway to emit at least one structured backend-error \
         signal — \"{BACKEND_ERROR_LOG}\" (gRPC proxy ERROR log), \
         {BODY_ERROR_CLASS_FIELD} (access-log body_error_class field), or \
         {REJECTION_PHASE_FIELD} (access-log rejection_phase metadata) — \
         after a pre-headers GOAWAY; logs:\n{logs}"
    );

    // Regression guard: H3 capability must not have been touched by an
    // H2 GOAWAY. The registry's "h3 unsupported" path is orthogonal.
    assert!(
        !logs.contains("mark_h3_unsupported") && !logs.contains("h3 = Unsupported"),
        "H2 GOAWAY incorrectly triggered an H3 capability downgrade:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 2 — backend RST_STREAM mid-response → 502 with ProtocolError class.
// ────────────────────────────────────────────────────────────────────────────
//
// Backend accepts the RPC, sends response headers, then RST_STREAM(2)
// mid-response. Gateway classifies as ProtocolError.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_stream_reset_classified_as_protocol_error() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        // INTERNAL_ERROR (2) RST_STREAM.
        .step(GrpcStep::SendRstStream { error_code: 2 })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let rpc_started = Instant::now();
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("response surfaced");
    let rpc_elapsed = rpc_started.elapsed();

    // See the GOAWAY test for the rationale: `stream_error: "response
    // timed out"` from the client's 20s internal budget would otherwise
    // paper over a gateway hang via the `reset_observed` predicate's
    // `stream_error.is_some()` arm. Bound elapsed first.
    assert!(
        rpc_elapsed < Duration::from_secs(3),
        "gateway appears to have hung on RST_STREAM — RPC took \
         {rpc_elapsed:?} (client timeout is 20s). RST_STREAM after headers \
         should be surfaced promptly, not hung."
    );

    // RST_STREAM after headers means the gateway must emit a gRPC error
    // (non-OK status) or a stream-level error. Either proves the reset
    // was noticed — the alternative, a success with OK trailer, would
    // indicate masking.
    let reset_observed = response.http_status == 502
        || response.http_status == 503
        || response.grpc_status().is_some_and(|s| s != 0)
        || response.stream_error.is_some()
        || response.trailers.is_none(); // trailers missing also signals abnormal close
    assert!(
        reset_observed,
        "expected RST_STREAM to surface as gRPC error; got http={} grpc-status={:?} trailers={:?} stream_error={:?}",
        response.http_status,
        response.grpc_status(),
        response.trailers,
        response.stream_error,
    );

    // Same OR-of-structured-signals predicate as the GOAWAY test —
    // see [`has_backend_error_signal`] for the rationale and the
    // code-path / RUST_LOG mapping.
    //
    // Code-path note specific to RST_STREAM: the RST may arrive
    // before the gateway finishes forwarding initial response headers
    // (in which case `sender.send_request(...)` errors and the
    // `gRPC backend request failed` ERROR log fires + `rejection_phase`
    // is populated), or after (in which case `body_error_class` is
    // populated by the deferred body logger). The OR predicate
    // accepts either outcome.
    let logs = collect_flushed_logs(&harness).await;
    assert!(
        has_backend_error_signal(&logs),
        "expected the gateway to emit at least one structured backend-error \
         signal after an H2 stream reset — \"{BACKEND_ERROR_LOG}\" \
         (gRPC proxy ERROR log), {BODY_ERROR_CLASS_FIELD} (access-log \
         body_error_class field), or {REJECTION_PHASE_FIELD} (access-log \
         rejection_phase metadata); logs:\n{logs}"
    );
}

// A backend reset after DATA and before END_STREAM is a backend protocol
// failure, whatever its reason. `classify_body_error` reads the remote
// `h2::Error` under hyper's body error, so the access log records
// `protocol_error` and the reset counts against backend health.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_backend_cancel_mid_response_is_logged_as_protocol_error() {
    assert_backend_reset_mid_response_is_a_protocol_error("CANCEL", 8).await;
}

// `NO_ERROR` after a complete response is only a request to stop the upload
// (RFC 9113 §8.1). Before END_STREAM it cuts the response short like any other
// reset; hyper masked it as a clean end of body up to 1.13.0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_backend_no_error_mid_response_is_logged_as_protocol_error() {
    assert_backend_reset_mid_response_is_a_protocol_error("NO_ERROR", 0).await;
}

async fn assert_backend_reset_mid_response_is_a_protocol_error(name: &str, error_code: u32) {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptStreamingRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"partial")))
        .step(GrpcStep::SendRstStream { error_code })
        .spawn()
        .expect("spawn backend");

    let harness = GatewayHarness::builder()
        .file_config(grpc_file_config(backend_port, Value::Null))
        .log_level("info")
        .env("RUST_LOG", "info")
        // Select the production zero-buffering H2 body branch so the partial
        // DATA frame is committed to the client before the reset reaches it.
        .env("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"request")),
    )
    .await
    .unwrap_or_else(|_| panic!("backend {name} response timeout"))
    .expect("response surfaced");

    assert_eq!(response.http_status, 200);
    // The client's h2 stack may discard DATA it buffered when the RST_STREAM
    // arrives, so the partial message is not guaranteed to surface; it must
    // never be followed by anything else.
    assert!(
        response.messages.is_empty() || response.messages == [Bytes::from_static(b"partial")],
        "unexpected messages after backend {name}: {:?}",
        response.messages
    );
    assert!(
        response.stream_error.is_some()
            || response.grpc_status().is_some_and(|status| status != 0)
            || response.trailers.is_none(),
        "backend {name} must not become a clean truncated gRPC 200: {response:?}"
    );

    // The reset can win the race with the gateway committing response headers.
    // After headers it is a streamed body error (`body_error_class` =
    // `protocol_error`, deterministic coverage in the `classify_body_error`
    // unit tests); before them it is a pre-header backend failure
    // (`rejection_phase` = `grpc_backend_error`). Either way it is a backend
    // failure, never a clean success.
    let logs = collect_flushed_logs(&harness).await;
    let body_protocol_error = logs.contains("\\\"body_error_class\\\":\\\"protocol_error\\\"")
        || logs.contains("\"body_error_class\":\"protocol_error\"");
    assert!(
        body_protocol_error || has_pre_header_backend_failure_signal(&logs),
        "backend {name} must be recorded as a backend failure; logs:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Round-2 error-code matrices. Error handling is asserted as a family because
// the response may be a Trailers-Only gRPC error or a transport-level stream
// error depending on whether the peer's GOAWAY/RST wins the header race.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_goaway_error_code_matrix_surfaces_error_family() {
    for (name, error_code) in [
        ("PROTOCOL_ERROR", 1_u32),
        ("REFUSED_STREAM", 7_u32),
        ("ENHANCE_YOUR_CALM", 11_u32),
    ] {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(GrpcStep::SendGoaway { error_code })
            .spawn()
            .expect("spawn backend");

        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_file_config(backend_port, Value::Null))
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
        let response = tokio::time::timeout(
            Duration::from_secs(4),
            client.unary("/grpc/ferrum.Echo/Ping", Bytes::new()),
        )
        .await
        .unwrap_or_else(|_| panic!("{name} GOAWAY hung past the outer timeout"))
        .unwrap_or_else(|error| panic!("{name} GOAWAY client error: {error}"));

        let error_family = matches!(response.http_status, 502 | 503)
            || response.grpc_status().is_some_and(|status| status != 0)
            || response.stream_error.is_some();
        assert!(
            error_family,
            "{name} GOAWAY must surface a gateway/gRPC/stream error family; response={response:?}"
        );
        assert_eq!(
            backend.received_stream_count(),
            1,
            "{name} GOAWAY must be driven by one backend RPC"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_rst_stream_error_code_matrix_surfaces_error_family() {
    for (name, error_code) in [
        ("PROTOCOL_ERROR", 1_u32),
        ("REFUSED_STREAM", 7_u32),
        ("ENHANCE_YOUR_CALM", 11_u32),
    ] {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(GrpcStep::SendInitialHeaders)
            .step(GrpcStep::SendRstStream { error_code })
            .spawn()
            .expect("spawn backend");

        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_file_config(backend_port, Value::Null))
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
        let response = tokio::time::timeout(
            Duration::from_secs(4),
            client.unary("/grpc/ferrum.Echo/Ping", Bytes::new()),
        )
        .await
        .unwrap_or_else(|_| panic!("{name} RST_STREAM hung past the outer timeout"))
        .unwrap_or_else(|error| panic!("{name} RST_STREAM client error: {error}"));

        let error_family = matches!(response.http_status, 502 | 503)
            || response.grpc_status().is_some_and(|status| status != 0)
            || response.stream_error.is_some()
            || response.trailers.is_none();
        assert!(
            error_family,
            "{name} RST_STREAM must surface a gateway/gRPC/stream error family; response={response:?}"
        );
        assert_eq!(
            backend.received_stream_count(),
            1,
            "{name} RST_STREAM must be driven by one backend RPC"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_pool_opens_fresh_connection_after_prior_stream_reset() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let grpc_ok_frame = Bytes::from_static(&[0, 0, 0, 0, 2, b'o', b'k']);
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .connection_scripts([
            vec![
                H2Step::ExpectHeaders(MatchHeaders::any()),
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "application/grpc".into()),
                ]),
                H2Step::SendRstStream { error_code: 7 },
            ],
            vec![
                H2Step::ExpectHeaders(MatchHeaders::any()),
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "application/grpc".into()),
                ]),
                H2Step::RespondData {
                    data: grpc_ok_frame,
                    end_stream: false,
                },
                H2Step::RespondTrailers(vec![("grpc-status", "0".into())]),
            ],
        ])
        .spawn()
        .expect("spawn backend");

    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(grpc_file_config(backend_port, Value::Null))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    let first = tokio::time::timeout(
        Duration::from_secs(4),
        client.unary("/grpc/ferrum.Echo/Reset", Bytes::new()),
    )
    .await
    .expect("first RPC bounded")
    .expect("first response surfaced");
    assert!(
        first.grpc_status().is_some_and(|status| status != 0)
            || first.stream_error.is_some()
            || first.trailers.is_none(),
        "first RPC must expose the scripted reset; response={first:?}"
    );

    // The connection-index-0 script terminates after its RST_STREAM and the
    // fixture gives the H2 driver a bounded 100ms flush tail. Wait beyond that
    // tail so request two deterministically exercises stale-pool replacement,
    // not a request-write-vs-connection-close race.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let second = tokio::time::timeout(
        Duration::from_secs(4),
        client.unary("/grpc/ferrum.Echo/Healthy", Bytes::new()),
    )
    .await
    .expect("second RPC bounded")
    .expect("second response surfaced");
    assert_eq!(second.grpc_status(), Some(0), "response={second:?}");
    assert!(
        second
            .messages
            .iter()
            .any(|message| message.as_ref() == b"ok"),
        "replacement connection did not return the healthy payload; response={second:?}"
    );
    assert!(
        backend.accepted_connections() >= 2,
        "the reset connection must not be reused; accepted_connections={} streams={:?}",
        backend.accepted_connections(),
        backend.received_streams().await
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_trailers_only_response_preserves_status_in_initial_headers() {
    for mode in ["coalescing", "direct", "buffered"] {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
            .step(H2Step::ExpectHeaders(MatchHeaders::any()))
            .step(H2Step::DrainRequestBody)
            .step(H2Step::RespondHeadersEndStream(vec![
                (":status", "200".into()),
                ("content-type", "application/grpc".into()),
                ("grpc-status", "5".into()),
                ("grpc-message", "not-found".into()),
                ("grpc-status-details-bin", "CAU=".into()),
            ]))
            .spawn()
            .expect("spawn backend");

        let overrides = if mode == "buffered" {
            json!({"response_body_mode": "buffer"})
        } else {
            Value::Null
        };
        let mut builder = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_file_config(backend_port, overrides))
            .pool_warmup_enabled(false);
        if mode == "direct" {
            builder = builder
                .env("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")
                .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0");
        }
        let harness = builder.spawn().await.expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
        let response = tokio::time::timeout(
            Duration::from_secs(4),
            client.unary("/grpc/ferrum.Echo/Ping", Bytes::new()),
        )
        .await
        .expect("trailers-only RPC bounded")
        .expect("trailers-only response surfaced");

        assert_eq!(response.http_status, 200, "{mode}: {response:?}");
        assert!(response.initial_headers_end_stream, "{mode}: {response:?}");
        assert_eq!(response.grpc_status(), Some(5), "{mode}: {response:?}");
        assert_eq!(response.effective_grpc_status(), 5, "{mode}: {response:?}");
        assert_eq!(
            response.grpc_message(),
            Some("not-found"),
            "{mode}: {response:?}"
        );
        assert_eq!(
            response.headers.get("grpc-status-details-bin").unwrap(),
            "CAU="
        );
        assert!(response.raw_body_frames.is_empty(), "{mode}: {response:?}");
        assert!(response.trailers.is_none(), "{mode}: {response:?}");
        assert!(response.messages.is_empty(), "{mode}: {response:?}");
        assert!(response.stream_error.is_none(), "{mode}: {response:?}");
        assert_eq!(backend.received_stream_count(), 1);
        backend.assert_no_matcher_mismatches().await;
        backend.assert_no_step_errors().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_close_after_headers_surfaces_clean_error_family() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::CloseAfterHeaders)
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(grpc_file_config(backend_port, Value::Null))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = tokio::time::timeout(
        Duration::from_secs(4),
        client.unary("/grpc/ferrum.Echo/Ping", Bytes::new()),
    )
    .await
    .expect("close-after-headers RPC bounded")
    .expect("response surfaced");

    assert!(
        response.effective_grpc_status() != 0 || response.stream_error.is_some(),
        "backend close after headers must not become a successful RPC; response={response:?}"
    );
    assert_eq!(backend.received_stream_count(), 1);
}

// Marker so a foreign RPC that lands on this fixture (issue #4106: a sibling
// test dialing a stolen ephemeral port) is distinguishable from this test's
// own Echo/Ping. `received_stream_count()` increments on every inbound
// HEADERS frame the script accepts — not on completed RPCs — so a sibling
// unary is enough to move the count from 1 to 2.
const STALL_READ_TIMEOUT_MARK: (&str, &str) = ("x-ferrum-test", "stall-read-timeout");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_stall_after_headers_is_bounded_by_backend_read_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::StallAfterHeaders(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(grpc_file_config(
            backend_port,
            json!({ "backend_read_timeout_ms": 300 }),
        ))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        client.unary_with_headers(
            "/grpc/ferrum.Echo/Ping",
            Bytes::new(),
            &[(
                STALL_READ_TIMEOUT_MARK.0,
                STALL_READ_TIMEOUT_MARK.1.to_string(),
            )],
        ),
    )
    .await
    .expect("gateway read timeout must beat the scripted 30s stall")
    .expect("timeout response surfaced");

    assert!(
        response.effective_grpc_status() != 0 || response.stream_error.is_some(),
        "stalled backend must not become a successful RPC; response={response:?}"
    );
    let streams = backend.received_streams().await;
    assert_eq!(
        backend.received_stream_count(),
        1,
        "exactly one backend HEADERS (this test's RPC); accepted={} \
         mismatches={} streams={streams:?}",
        backend.accepted_connections(),
        backend.matcher_mismatches(),
    );
    assert_eq!(
        streams[0].header(STALL_READ_TIMEOUT_MARK.0),
        Some(STALL_READ_TIMEOUT_MARK.1),
        "the counted stream must be this test's RPC, not a sibling; stream={:?}",
        streams[0]
    );
}

// #7810 — on the fully streamed native gRPC path a client `grpc-timeout` is an
// absolute ceiling, never a replacement for `backend_read_timeout_ms`. With a
// one-hour client deadline, a backend that stalls before its response headers
// (after the unary upload ended) or after them must still be cut at the
// operator's read bound, not held open until the client's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_long_client_deadline_keeps_backend_read_timeout_on_streamed_rpc() {
    let cases = [
        ("before-headers", GrpcStep::Sleep(Duration::from_secs(30))),
        (
            "after-headers",
            GrpcStep::StallAfterHeaders(Duration::from_secs(30)),
        ),
    ];
    for (case, stall) in cases {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(stall)
            .spawn()
            .expect("spawn backend");
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_file_config(
                backend_port,
                json!({ "backend_read_timeout_ms": 300 }),
            ))
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
        let started = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            client.unary_with_headers(
                "/grpc/ferrum.Echo/Ping",
                Bytes::new(),
                &[("grpc-timeout", "1H".to_string())],
            ),
        )
        .await
        .unwrap_or_else(|_| {
            panic!("{case}: backend_read_timeout_ms must bound the stall despite the 1H client deadline")
        })
        .unwrap_or_else(|error| panic!("{case}: timeout response failed: {error}"));
        let elapsed = started.elapsed();

        assert!(
            response.effective_grpc_status() != 0 || response.stream_error.is_some(),
            "{case}: a stalled backend must not become a successful RPC; response={response:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(250),
            "{case}: cut by the read bound, not before it; elapsed={elapsed:?}"
        );
        assert_eq!(
            backend.received_stream_count(),
            1,
            "{case}: backend attempts"
        );
    }
}

// #2498 / #2497 — an end-to-end grpc_deadline expiry after the backend's
// initial HEADERS must terminate a no-DATA H2 stream with an explicit
// DEADLINE_EXCEEDED trailers frame. A body error or missing grpc-status is not
// protocol-equivalent: real gRPC clients otherwise surface UNKNOWN/INTERNAL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_deadline_expiry_after_headers_emits_deadline_exceeded_trailers() {
    let cases = [
        (
            "plugin-default",
            json!({
                "default_deadline_ms": 1000,
                "subtract_gateway_processing": true,
            }),
            None,
        ),
        (
            "client-timeout",
            json!({
                "max_deadline_ms": 2000,
                "subtract_gateway_processing": true,
            }),
            Some("1000m".to_string()),
        ),
    ];

    for (case, deadline_config, client_timeout) in cases {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(GrpcStep::StallAfterHeaders(Duration::from_secs(30)))
            .spawn()
            .expect("spawn backend");
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_deadline_file_config(backend_port, deadline_config))
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
        let headers = client_timeout
            .as_ref()
            .map(|timeout| [("grpc-timeout", timeout.clone())]);
        let extra_headers: &[(&str, String)] =
            headers.as_ref().map_or(&[], |headers| headers.as_slice());
        let response = tokio::time::timeout(
            Duration::from_secs(4),
            client.unary_with_headers("/grpc/ferrum.Echo/Ping", Bytes::new(), extra_headers),
        )
        .await
        .unwrap_or_else(|_| panic!("{case}: RPC exceeded its deadline envelope"))
        .unwrap_or_else(|error| panic!("{case}: timeout response failed: {error}"));

        assert_eq!(response.http_status, 200, "{case}: gRPC wire status");
        assert!(
            response.stream_error.is_none(),
            "{case}: expiry must be trailers, not a body error: {response:?}"
        );
        assert_eq!(
            response
                .trailers
                .as_ref()
                .and_then(|trailers| trailers.get("grpc-status"))
                .and_then(|value| value.to_str().ok()),
            Some("4"),
            "{case}: missing DEADLINE_EXCEEDED trailer: {response:?}"
        );
        assert_eq!(
            response.effective_grpc_status(),
            4,
            "{case}: semantic status"
        );
        assert_eq!(
            backend.received_stream_count(),
            1,
            "{case}: backend attempts"
        );
    }
}

// #2498 / #2497 — exercise the real H2 body path after response DATA has
// already reached the client. Once DATA is committed the gateway cannot safely
// append a trailers-only replacement, so expiry must abort downstream, drop the
// upstream body (RST_STREAM), and remain neutral to backend health. Cover both
// a closed unary request direction (server-stream shape) and an open request
// direction (bidi shape).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_deadline_after_partial_data_resets_stream_and_preserves_backend_health() {
    let cases = [
        ("server-stream", "/ferrum.Echo/ServerStream", false),
        ("bidi", "/ferrum.Echo/Bidi", true),
    ];

    for (case, method, bidi) in cases {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let partial_message = Bytes::from_static(b"partial");
        let accept = if bidi {
            GrpcStep::AcceptStreamingRpc(MatchRpc::method(method))
        } else {
            GrpcStep::AcceptRpc(MatchRpc::method(method))
        };
        // Health uses a new frontend connection and may select another backend
        // shard. Its response must not depend on reusing the reset connection.
        let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
            .rpc_scripts([
                vec![
                    accept,
                    GrpcStep::SendInitialHeaders,
                    GrpcStep::RespondMessage(partial_message.clone()),
                    GrpcStep::ExpectReset(Duration::from_secs(4)),
                ],
                vec![
                    GrpcStep::AcceptRpc(MatchRpc::method("/ferrum.Echo/Health")),
                    GrpcStep::SendInitialHeaders,
                    GrpcStep::RespondMessage(Bytes::from_static(b"healthy")),
                    GrpcStep::RespondStatus {
                        code: 0,
                        message: "",
                    },
                ],
            ])
            .expect("method-routed RPC scripts")
            .spawn()
            .expect("spawn backend");
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(grpc_deadline_cb_file_config(
                backend_port,
                json!({
                    "default_deadline_ms": 1000,
                    "subtract_gateway_processing": true,
                }),
            ))
            // Select the production zero-buffering H2 body branch so the
            // backend's first DATA frame is committed before expiry.
            .env("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")
            .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let gw_port = harness
            .proxy_base_url()
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .expect("gateway port");
        let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

        let response = tokio::time::timeout(Duration::from_secs(4), async {
            if bidi {
                client
                    .bidi_with_headers(
                        &format!("/grpc{method}"),
                        Bytes::from_static(b"request remains open"),
                        &[],
                    )
                    .await
            } else {
                client.unary(&format!("/grpc{method}"), Bytes::new()).await
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{case}: partial-DATA RPC exceeded deadline envelope"))
        .unwrap_or_else(|error| panic!("{case}: response failed: {error}"));

        assert_eq!(response.http_status, 200, "{case}: initial gRPC status");
        assert_eq!(
            response.messages,
            vec![partial_message],
            "{case}: partial message must be delivered before expiry"
        );
        assert!(
            response.stream_error.is_some(),
            "{case}: post-DATA expiry must abort instead of ending cleanly: {response:?}"
        );
        assert!(
            response.trailers.is_none(),
            "{case}: terminal grpc-status cannot be appended after DATA: {response:?}"
        );
        let reset_deadline = Instant::now() + Duration::from_secs(1);
        while backend.stream_reset_count() == 0 && Instant::now() < reset_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            backend.stream_reset_count(),
            1,
            "{case}: dropping the expired upstream body must reset its H2 stream"
        );

        let health = client
            .unary("/grpc/ferrum.Echo/Health", Bytes::new())
            .await
            .unwrap_or_else(|error| panic!("{case}: health RPC failed: {error}"));
        assert_eq!(health.grpc_status(), Some(0), "{case}: health RPC");
        assert_eq!(
            health.messages,
            vec![Bytes::from_static(b"healthy")],
            "{case}: health RPC must receive its own response"
        );
        assert_eq!(
            backend.received_stream_count(),
            2,
            "{case}: client deadline must not trip the one-failure circuit breaker"
        );
        assert_grpc_backend_rpc_paths(&backend, &[method, "/ferrum.Echo/Health"], case).await;
    }
}

// #2608 — the constructor's HTTP-style internal rejection is normalized to
// native gRPC wire semantics before it reaches an H2 client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_deadline_missing_required_timeout_is_http_200_trailers_only() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(grpc_deadline_file_config(
            backend_port,
            json!({"reject_no_deadline": true}),
        ))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let response = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"))
        .unary("/grpc/ferrum.Echo/Ping", Bytes::new())
        .await
        .expect("missing-deadline response");

    assert_eq!(response.http_status, 200);
    assert!(
        response
            .headers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|status| status != "0"),
        "missing deadline must be a non-OK trailers-only header: {response:?}"
    );
    assert!(response.raw_body_frames.is_empty());
    assert!(response.trailers.is_none());
    assert_eq!(backend.received_stream_count(), 0);
}

// ────────────────────────────────────────────────────────────────────────────
// Test 3 — gRPC backend omits trailers → client sees a well-formed
//          non-OK status, not a hang.
// ────────────────────────────────────────────────────────────────────────────
//
// Backend responds with headers + a DATA frame (end_stream=true) but no
// `grpc-status` trailer. The `effective_grpc_status()` helper maps this
// to UNKNOWN (2) per the canonical HTTP-to-gRPC mapping doc ("every
// other code ⇒ UNKNOWN"). The gateway must pass this through
// deterministically — either by synthesizing a non-OK trailer itself
// or by forwarding the backend's missing-trailer response so the
// client's spec-following synthesis kicks in. The critical regression
// guard is that the effective status is NOT OK (0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_trailers_missing_produces_non_ok_status() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        // Respond with a body but NO trailers.
        .step(GrpcStep::OmitTrailers {
            body: Some(Bytes::from_static(b"partial")),
        })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config_with_log_config(
        backend_port,
        Value::Null,
        json!({"filter": {"errors_only": true}}),
    );
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("response surfaced");

    // The client got a well-formed response — not a hang. Assert first
    // that SOMETHING came back.
    assert!(
        response.http_status > 0,
        "client never received any response (likely a hang); got {:?}",
        response
    );

    // The core guarantee: the gateway must NOT surface `grpc-status: 0`
    // (OK) when the backend closed without sending trailers. Two wire
    // shapes collapse to the same semantic outcome via
    // `effective_grpc_status()`:
    //
    //   * gateway forwards the backend's missing-trailer response as-is,
    //     and the client-side `effective_grpc_status` rule returns
    //     UNKNOWN (2) per the HTTP-to-gRPC mapping doc — this is today's
    //     gateway behavior;
    //   * a future gateway hardening could synthesize a specific
    //     `grpc-status` trailer (UNKNOWN / INTERNAL / UNAVAILABLE), and
    //     the helper would return that verbatim.
    //
    // Both satisfy the regression guard below — the helper returns a
    // non-zero status in all spec-compliant cases, and a gateway
    // regression that surfaced `grpc-status: 0` would be caught because
    // `grpc_status()` would return `Some(0)` and the helper would pass
    // it through unchanged.
    let effective = response.effective_grpc_status();
    assert_ne!(
        effective,
        0,
        "gateway incorrectly surfaced grpc-status=OK despite missing backend trailers; \
         http={} grpc-status={:?} headers={:?} trailers={:?}",
        response.http_status,
        response.grpc_status(),
        response.headers,
        response.trailers,
    );
    // Pin the current expected value (UNKNOWN per the mapping doc) so a
    // drift in gateway behavior surfaces explicitly instead of silently
    // flipping between non-zero codes.
    assert_eq!(
        effective,
        2,
        "gateway did not surface UNKNOWN(2) for HTTP 200 + missing trailers \
         (per the HTTP-to-gRPC mapping doc); \
         http={} grpc-status={:?} headers={:?} trailers={:?}",
        response.http_status,
        response.grpc_status(),
        response.headers,
        response.trailers
    );
    let logs = harness
        .wait_for_log_contains(
            |logs| {
                logs.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                        entry["proxy_id"] == "grpc-scripted" && entry["grpc_status"] == 2
                    })
                })
            },
            Duration::from_secs(5),
        )
        .await;
    assert!(
        logs.lines().any(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                entry["proxy_id"] == "grpc-scripted"
                    && entry["response_status_code"] == 200
                    && entry["grpc_status"] == 2
            })
        }),
        "missing trailers must emit UNKNOWN(2) through errors_only; logs:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 4 — DEADLINE_EXCEEDED propagates as DEADLINE_EXCEEDED, not UNAVAILABLE.
// ────────────────────────────────────────────────────────────────────────────
//
// Backend answers the RPC with `grpc-status: 4` (DEADLINE_EXCEEDED). The
// gateway's gRPC code path MUST preserve this status — collapsing to
// UNAVAILABLE would mask semantics that clients rely on for retry
// decisions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_deadline_exceeded_propagates_as_deadline_exceeded_not_unavailable() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeadersOverride(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc+proto".into()),
        ]))
        // Empty data frame is fine for unary — trailers carry the status.
        .step(GrpcStep::RespondStatus {
            code: 4, // DEADLINE_EXCEEDED
            message: "backend ran out of time",
        })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("response surfaced");

    // HTTP status on a well-formed gRPC response is 200.
    assert_eq!(
        response.http_status, 200,
        "gRPC errors use HTTP 200; got {}",
        response.http_status
    );
    // The critical assertion: grpc-status is 4 (DEADLINE_EXCEEDED), not
    // 14 (UNAVAILABLE). The gateway must NOT collapse/rewrite upstream
    // status codes.
    let status = response
        .grpc_status()
        .expect("backend-provided grpc-status preserved");
    assert_eq!(
        status, 4,
        "gateway collapsed DEADLINE_EXCEEDED (4) to {}; trailers={:?}",
        status, response.trailers
    );
    // The grpc-message should also survive intact.
    assert_eq!(
        response.grpc_message(),
        Some("backend ran out of time"),
        "grpc-message was not preserved; trailers={:?}",
        response.trailers
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Backend-forged gateway-owned diagnostics on native gRPC (#5759).
// ────────────────────────────────────────────────────────────────────────────
//
// `X-Gateway-Error` / `X-Gateway-Upstream-Status` are gateway-owned. A native
// gRPC backend that forges them in its response HEADERS or its trailers must
// not reach the client on a successful RPC; ordinary trailing metadata still
// passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_backend_forged_gateway_diagnostics_are_stripped_from_headers_and_trailers() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeadersOverride(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
            ("x-gateway-error", "backend_error".into()),
            ("x-gateway-upstream-status", "degraded".into()),
        ]))
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatusWithTrailers {
            code: 0,
            message: "",
            trailers: vec![
                ("x-gateway-error", "backend_timeout".into()),
                ("x-gateway-upstream-status", "degraded".into()),
                ("x-keep", "yes".into()),
            ],
        })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("response surfaced");

    assert_eq!(response.http_status, 200);
    assert_eq!(
        response.grpc_status(),
        Some(0),
        "trailers={:?} stream_error={:?}",
        response.trailers,
        response.stream_error
    );
    let trailers = response.trailers.clone().unwrap_or_default();
    for owned in ["x-gateway-error", "x-gateway-upstream-status"] {
        assert!(
            !response.headers.contains_key(owned),
            "backend-forged {owned} reached the client headers: {:?}",
            response.headers
        );
        assert!(
            !trailers.contains_key(owned),
            "backend-forged {owned} reached the client trailers: {trailers:?}"
        );
    }
    assert_eq!(
        trailers.get("x-keep").and_then(|value| value.to_str().ok()),
        Some("yes"),
        "ordinary trailing metadata must still pass: {trailers:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Gateway-owned `X-Gateway-Error` on the native gRPC builders (#5798).
// ────────────────────────────────────────────────────────────────────────────
//
// The HTTP/1.1 / HTTP/2 native gRPC response builders, streamed and buffered,
// write the gateway's own token after the last response hook, as the plain
// builder and every HTTP/3 response do: a backend's HTTP 5xx reads
// `backend_error`, and a copy a plugin wrote is replaced on a 5xx and removed
// from a success.

/// A one-RPC native gRPC backend that answers HTTP 503 when `unavailable`,
/// otherwise an ordinary successful RPC.
async fn spawn_gateway_error_parity_backend(unavailable: bool) -> (ScriptedGrpcBackend, u16) {
    let reservation = reserve_port().await.expect("reserve port");
    let port = reservation.port;
    let builder = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()));
    let builder = if unavailable {
        builder
            .step(GrpcStep::SendInitialHeadersOverride(vec![
                (":status", "503".into()),
                ("content-type", "application/grpc".into()),
            ]))
            .step(GrpcStep::RespondStatus {
                code: 14,
                message: "unavailable",
            })
    } else {
        builder
            .step(GrpcStep::SendInitialHeaders)
            .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
            .step(GrpcStep::RespondStatus {
                code: 0,
                message: "",
            })
    };
    (builder.spawn().expect("spawn backend"), port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn native_grpc_builders_write_the_gateway_owned_error_token() {
    let (_streamed_503, streamed_503_port) = spawn_gateway_error_parity_backend(true).await;
    let (_buffered_503, buffered_503_port) = spawn_gateway_error_parity_backend(true).await;
    let (_streamed_ok, streamed_ok_port) = spawn_gateway_error_parity_backend(false).await;
    let (_buffered_ok, buffered_ok_port) = spawn_gateway_error_parity_backend(false).await;

    let proxy = |id: &str, port: u16, buffered: bool| {
        let mut proxy = json!({
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
        });
        if buffered {
            // Sends native gRPC through the BUFFERED builder.
            proxy["response_body_mode"] = json!("buffer");
        }
        proxy
    };
    let config = json!({
        "version": "1",
        "proxies": [
            proxy("streamed-503", streamed_503_port, false),
            proxy("buffered-503", buffered_503_port, true),
            proxy("streamed-ok", streamed_ok_port, false),
            proxy("buffered-ok", buffered_ok_port, true),
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            // A plugin-written copy the builders must never forward.
            "id": "forge-gateway-error",
            "plugin_name": "response_transformer",
            "config": {
                "rules": [{
                    "target": "header",
                    "operation": "add",
                    "key": "X-Gateway-Error",
                    "value": "overload",
                }],
            },
            "scope": "global",
            "enabled": true,
        }],
    });
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    for (route, http_status, expected) in [
        ("streamed-503", 503, vec!["backend_error"]),
        ("buffered-503", 503, vec!["backend_error"]),
        ("streamed-ok", 200, Vec::new()),
        ("buffered-ok", 200, Vec::new()),
    ] {
        let response = client
            .unary(
                &format!("/{route}/ferrum.Echo/Ping"),
                Bytes::from_static(b""),
            )
            .await
            .expect("response surfaced");
        assert_eq!(
            response.http_status, http_status,
            "{route}: headers={:?}",
            response.headers
        );
        let tokens: Vec<&str> = response
            .headers
            .get_all("x-gateway-error")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(
            tokens, expected,
            "{route}: exactly the gateway's own token; headers={:?}",
            response.headers
        );
    }
}

/// Prove each method reached the backend once, without assuming a connection
/// count or allowing a retry to hide a wrong fixture response.
async fn assert_grpc_backend_rpc_paths(backend: &ScriptedGrpcBackend, paths: &[&str], case: &str) {
    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), paths.len(), "{case}: {streams:?}");
    assert_eq!(
        backend.received_stream_count() as usize,
        paths.len(),
        "{case}: {streams:?}"
    );
    for path in paths {
        assert_eq!(
            streams
                .iter()
                .filter(|stream| stream.method == "POST" && stream.path == *path)
                .count(),
            1,
            "{case}: expected one backend RPC for {path}: {streams:?}"
        );
    }
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

async fn assert_errors_only_grpc_output(overrides: Value, case: &str) {
    const SUCCESS: &str = "/ferrum.Echo/Success";
    const FAILURE: &str = "/ferrum.Echo/Failure";
    const MALFORMED: &str = "/ferrum.Echo/Malformed";
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // /grpc is stripped by grpc_file_config_with_log_config. Each unary call
    // opens a frontend connection, so route by the rewritten backend method.
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .rpc_scripts([
            vec![
                GrpcStep::AcceptRpc(MatchRpc::method(SUCCESS)),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondMessage(Bytes::from_static(b"ok")),
                GrpcStep::RespondStatus {
                    code: 0,
                    message: "",
                },
            ],
            vec![
                GrpcStep::AcceptRpc(MatchRpc::method(FAILURE)),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondStatus {
                    code: 4,
                    message: "deadline exceeded",
                },
            ],
            vec![
                GrpcStep::AcceptRpc(MatchRpc::method(MALFORMED)),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondRawStatus { value: "malformed" },
            ],
        ])
        .expect("method-routed RPC scripts")
        .spawn()
        .expect("spawn backend");
    let yaml = grpc_file_config_with_log_config(
        backend_port,
        overrides,
        json!({"filter": {"errors_only": true}}),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let gateway_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gateway_port}"));

    let success = client
        .unary("/grpc/ferrum.Echo/Success", Bytes::new())
        .await
        .expect("successful RPC");
    assert_eq!(success.grpc_status(), Some(0), "{case}: {success:?}");
    let failure = client
        .unary("/grpc/ferrum.Echo/Failure", Bytes::new())
        .await
        .expect("failed-status RPC response");
    assert_eq!(failure.grpc_status(), Some(4), "{case}: {failure:?}");
    let malformed = client
        .unary("/grpc/ferrum.Echo/Malformed", Bytes::new())
        .await
        .expect("malformed-status RPC response");
    assert_eq!(malformed.grpc_status(), None, "{case}: {malformed:?}");
    assert_eq!(success.messages, vec![Bytes::from_static(b"ok")], "{case}");
    for (response, status) in [(&success, "0"), (&failure, "4"), (&malformed, "malformed")] {
        assert_eq!(response.http_status, 200, "{case}: {response:?}");
        assert!(response.stream_error.is_none(), "{case}: {response:?}");
        assert!(!response.initial_headers_end_stream, "{case}: {response:?}");
        assert!(
            !response.headers.contains_key("grpc-status"),
            "{case}: {response:?}"
        );
        assert_eq!(
            response
                .trailers
                .as_ref()
                .and_then(|trailers| trailers.get("grpc-status"))
                .and_then(|value| value.to_str().ok()),
            Some(status),
            "{case}: terminal wire status must be preserved: {response:?}"
        );
    }
    for response in [&failure, &malformed] {
        assert!(response.raw_body_frames.is_empty(), "{case}: {response:?}");
    }
    assert_grpc_backend_rpc_paths(&backend, &[SUCCESS, FAILURE, MALFORMED], case).await;

    let logs = harness
        .wait_for_log_contains(
            |logs| {
                let mut statuses: Vec<u64> = logs
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|entry| entry["proxy_id"] == "grpc-scripted")
                    .filter_map(|entry| entry["grpc_status"].as_u64())
                    .collect();
                statuses.sort_unstable();
                statuses.as_slice() == [4, u32::MAX as u64]
            },
            Duration::from_secs(5),
        )
        .await;
    let access_logs: Vec<Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == "grpc-scripted")
        .collect();
    assert_eq!(
        access_logs.len(),
        2,
        "{case}: status-0 success must be excluded and status-4/malformed failures emitted; logs:\n{logs}"
    );
    assert!(
        access_logs
            .iter()
            .all(|entry| entry["response_status_code"] == 200),
        "{case}: {access_logs:?}"
    );
    let mut statuses: Vec<u64> = access_logs
        .iter()
        .filter_map(|entry| entry["grpc_status"].as_u64())
        .collect();
    statuses.sort_unstable();
    assert_eq!(statuses.as_slice(), &[4, u32::MAX as u64], "{case}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn stdout_errors_only_covers_streamed_and_buffered_h2_grpc_status() {
    assert_errors_only_grpc_output(Value::Null, "streamed_h2").await;
    assert_errors_only_grpc_output(
        json!({
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
            }
        }),
        "buffered_h2",
    )
    .await;
}

async fn assert_api_chargeback_uses_terminal_grpc_status(overrides: Value, case: &str) {
    const SUCCESS: &str = "/echo.Echo/Success";
    const FAILURE: &str = "/echo.Echo/Failure";
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // grpc_chargeback_file_config strips /grpc. A connection-local sequence
    // would return status 0 again if /Failure selects another backend shard.
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .rpc_scripts([
            vec![
                GrpcStep::AcceptRpc(MatchRpc::method(SUCCESS)),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondStatus {
                    code: 0,
                    message: "",
                },
            ],
            vec![
                GrpcStep::AcceptRpc(MatchRpc::method(FAILURE)),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondStatus {
                    code: 14,
                    message: "unavailable",
                },
            ],
        ])
        .expect("method-routed RPC scripts")
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .file_config(grpc_chargeback_file_config(backend_port, overrides))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gRPC chargeback gateway");
    let gateway_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gateway_port}"));
    let auth = [("x-api-key", "grpc-chargeback-key-99887766".to_string())];

    let success = client
        .unary_with_headers("/grpc/echo.Echo/Success", Bytes::new(), &auth)
        .await
        .expect("successful RPC");
    assert_eq!(success.http_status, 200, "{case}: {success:?}");
    assert_eq!(success.grpc_status(), Some(0), "{case}: {success:?}");

    let failure = client
        .unary_with_headers("/grpc/echo.Echo/Failure", Bytes::new(), &auth)
        .await
        .expect("failed-status RPC response");
    assert_eq!(failure.http_status, 200, "{case}: {failure:?}");
    assert_eq!(failure.grpc_status(), Some(14), "{case}: {failure:?}");
    for (response, status) in [(&success, "0"), (&failure, "14")] {
        assert!(response.stream_error.is_none(), "{case}: {response:?}");
        assert!(response.raw_body_frames.is_empty(), "{case}: {response:?}");
        assert!(!response.initial_headers_end_stream, "{case}: {response:?}");
        assert!(
            !response.headers.contains_key("grpc-status"),
            "{case}: {response:?}"
        );
        assert_eq!(
            response
                .trailers
                .as_ref()
                .and_then(|trailers| trailers.get("grpc-status"))
                .and_then(|value| value.to_str().ok()),
            Some(status),
            "{case}: terminal wire status must be preserved: {response:?}"
        );
    }
    assert_grpc_backend_rpc_paths(&backend, &[SUCCESS, FAILURE], case).await;

    let charges = wait_for_chargeback_statuses(
        &harness,
        "grpc-chargeback-user",
        "grpc-chargeback",
        &[(200, 1), (503, 1)],
    )
    .await;
    let by_status =
        &charges["consumers"]["grpc-chargeback-user"]["proxies"]["grpc-chargeback"]["by_status"];
    let ok_charge = by_status["200"]["charges"]
        .as_f64()
        .expect("status 200 charge");
    let unavailable_charge = by_status["503"]["charges"]
        .as_f64()
        .expect("status 503 charge");
    assert!((ok_charge - 0.001).abs() < 1e-12, "{case}: {charges:#?}");
    assert!(
        (unavailable_charge - 0.009).abs() < 1e-12,
        "{case}: {charges:#?}"
    );
    assert_eq!(
        charges["consumers"]["grpc-chargeback-user"]["total_calls"].as_u64(),
        Some(2),
        "{case}: {charges:#?}"
    );
}

/// GHSA-8x5h-g4xh-hgc9: the fully-streamed native-gRPC upload publishes no
/// collected request length, so its forwarded DATA bytes must reach
/// `TransactionSummary.bytes_sent` from the request body itself. Before the fix
/// the streamed arm billed zero uploaded bytes while the buffered arm billed
/// the real count.
async fn assert_api_chargeback_bills_grpc_upload_bytes(overrides: Value, case: &str) {
    // The gRPC client prepends the 5-byte length-prefix header, so the wire
    // request body is `PAYLOAD.len() + 5`.
    const PAYLOAD: &[u8] = b"chargeback-upload";
    let expected_bytes_sent = (PAYLOAD.len() + 5) as u64;

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // `AcceptRpc` drains the request body, so the backend answers only after it
    // has received the complete upload and its end-of-stream.
    let _backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .file_config(grpc_chargeback_bandwidth_file_config(
            backend_port,
            overrides,
        ))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gRPC chargeback gateway");
    let gateway_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gateway_port}"));
    let auth = [("x-api-key", "grpc-chargeback-key-99887766".to_string())];

    let body = Bytes::from_static(PAYLOAD);
    let response = client
        .unary_with_headers("/grpc/echo.Echo/Upload", body, &auth)
        .await
        .expect("upload RPC");
    assert_eq!(response.http_status, 200, "{case}: {response:?}");
    assert_eq!(response.grpc_status(), Some(0), "{case}: {response:?}");

    let charges = wait_for_chargeback_statuses(
        &harness,
        "grpc-chargeback-user",
        "grpc-chargeback",
        &[(200, 1)],
    )
    .await;
    let bandwidth =
        &charges["consumers"]["grpc-chargeback-user"]["proxies"]["grpc-chargeback"]["bandwidth"];
    let bytes_sent = bandwidth["bytes_sent"].as_u64();
    assert_eq!(
        bytes_sent,
        Some(expected_bytes_sent),
        "{case}: streamed gRPC upload bytes must be billed; {charges:#?}"
    );
    let charge_sent = bandwidth["charge_sent"]
        .as_f64()
        .expect("sent-bandwidth charge");
    assert!(
        (charge_sent - expected_bytes_sent as f64 * 0.01).abs() < 1e-9,
        "{case}: sent-bandwidth charge must price the forwarded upload; {charges:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn api_chargeback_bills_streamed_and_buffered_h2_grpc_upload_bytes() {
    // No retry configured -> fully-streamed request AND response (the arm that
    // previously published nothing).
    assert_api_chargeback_bills_grpc_upload_bytes(Value::Null, "streamed_h2").await;
    // Retry configured -> the buffered-request arm, which must still report the
    // same count and must not double count.
    assert_api_chargeback_bills_grpc_upload_bytes(
        json!({
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
            }
        }),
        "buffered_h2",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn api_chargeback_prices_streamed_and_buffered_h2_grpc_terminal_status() {
    assert_api_chargeback_uses_terminal_grpc_status(Value::Null, "streamed_h2").await;
    assert_api_chargeback_uses_terminal_grpc_status(
        json!({
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
            }
        }),
        "buffered_h2",
    )
    .await;
}

// ────────────────────────────────────────────────────────────────────────────
// Test 5 — gRPC backend trailers strip hop-by-hop names but preserve status.
// ────────────────────────────────────────────────────────────────────────────
//
// gRPC carries its final status in HTTP/2 trailers. The gateway must forward
// legitimate gRPC/application trailers while filtering RFC 9110 §7.6.1
// response-direction hop-by-hop names. This exercises the live streaming
// response path (`StripHopByHopTrailers`) rather than the unit-only trailer
// collector.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_grpc_response_trailers_strip_hop_by_hop_names() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::new(),
            end_stream: false,
        })
        .step(H2Step::RespondTrailers(vec![
            ("grpc-status", "0".into()),
            ("grpc-message", "ok".into()),
            ("x-application-trailer", "kept".into()),
            ("proxy-authenticate", "Basic realm=\"backend\"".into()),
        ]))
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("unary completes");

    assert_eq!(response.http_status, 200);
    assert_eq!(
        response.grpc_status(),
        Some(0),
        "grpc-status trailer must survive sanitization; trailers={:?}",
        response.trailers
    );
    assert_eq!(response.grpc_message(), Some("ok"));

    let trailers = response
        .trailers
        .as_ref()
        .expect("gateway should forward sanitized gRPC trailers");
    assert_eq!(
        trailers
            .get("x-application-trailer")
            .and_then(|v| v.to_str().ok()),
        Some("kept"),
        "non-hop-by-hop application trailers must be preserved; trailers={trailers:?}"
    );
    assert!(
        trailers.get("proxy-authenticate").is_none(),
        "hop-by-hop trailer `proxy-authenticate` leaked through gateway; trailers={trailers:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 6 — H2 flow-control stall on the gRPC path is bounded by
//           `backend_read_timeout_ms`.
// ────────────────────────────────────────────────────────────────────────────
//
// Configures the scripted H2 backend with a tiny initial window (1 byte),
// accepts the RPC headers, then stalls. The request body stalls on the wire
// because the backend never opens the flow-control window, so the gateway
// never gets response headers either.
//
// The gRPC proxy path (`src/proxy/grpc_proxy.rs`) wraps `send_request(...)`
// in a timeout driven by `backend_read_timeout_ms` (see the
// `effective_timeout_ms` match at the top of the streaming/buffered
// dispatch). That single knob covers both the body-upload stall AND the
// time-to-first-byte wait, which is why this test asserts against it.
//
// HTTP-family `backend_write_timeout_ms` is the upload idle bound
// (`src/proxy/upload_pump.rs`). This gRPC window-stall happens before
// response headers, and the gRPC path still bounds it with
// `backend_read_timeout_ms` around `send_request`. HTTP POST write-timeout
// coverage lives in the `h2_backend_write_timeout_*` tests below. It is
// intentionally omitted from the overrides here so the assertion is
// load-bearing on the read-timeout knob.
//
// Timing tolerance: ±200ms below, +1500ms above — same envelope as the
// Phase-1 read-timeout test. The watchdog granularity can be multi-second
// on loaded CI; we accept that spread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_window_stall_triggers_backend_read_timeout_on_grpc() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // Shrink the initial window to one byte so that any request body
    // above that size stalls immediately.
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    // Accept the RPC, drain the request body (this will stall on the
    // sender side because the backend never opens the flow-control
    // window), then send headers + stall. The gateway should time out
    // before it even gets response headers.
    let _backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        // Stall for 30s — the gateway's watchdog should fire far before this.
        .step(H2Step::StallWindowFor(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    // Drive the test off `backend_read_timeout_ms` alone: it is the knob
    // that the gRPC proxy path actually honors for this stall. Use a
    // tight timeout so the test is fast.
    let read_timeout_ms: u64 = 800;
    let overrides = json!({
        "backend_read_timeout_ms": read_timeout_ms,
    });
    let yaml = grpc_file_config(backend_port, overrides);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let started = Instant::now();
    // Send a modest-sized body — the scripted backend won't issue any
    // WINDOW_UPDATE, so this request's body bytes stall on the wire.
    let _ = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from(vec![b'x'; 4096]))
        .await
        .expect("gateway returns a response or stream error");
    let elapsed = started.elapsed();

    let expected = Duration::from_millis(read_timeout_ms);
    let floor = expected.saturating_sub(Duration::from_millis(200));
    let ceiling = expected + Duration::from_millis(1500);
    assert!(
        elapsed >= floor,
        "timed out too fast: {elapsed:?} < floor {floor:?} (timeout was {read_timeout_ms}ms)"
    );
    assert!(
        elapsed <= ceiling,
        "timed out too slowly: {elapsed:?} > ceiling {ceiling:?} (timeout was {read_timeout_ms}ms)"
    );

    let has_timeout_signal = |logs: &str| {
        logs.contains("timeout")
            || logs.contains("Timeout")
            || logs.contains("read_write_timeout")
            || logs.contains("DEADLINE_EXCEEDED")
            || logs.contains("BackendTimeout")
            || logs.contains("Backend timeout")
            || logs.contains("write timeout")
            || logs.contains("read timeout")
    };
    // Poll the captured logs: the gateway emits the timeout line through
    // non-blocking process-log worker, which lags the client-visible
    // response, so a single snapshot races the flush.
    let logs = harness
        .wait_for_log_contains(&has_timeout_signal, Duration::from_secs(5))
        .await;
    assert!(
        has_timeout_signal(&logs),
        "expected timeout signal in gateway logs; elapsed={elapsed:?}, logs:\n{logs}"
    );
}

// hyperium/hyper#4212: an HTTP/2 peer may advertise any positive stream
// window. Ferrum's former 1 KiB minimum-capacity patch waited forever when a
// backend advertised 512 bytes, even though releasing each received frame
// would have allowed the complete upload to proceed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_upload_progresses_with_512_byte_backend_stream_window() {
    const MESSAGE_LEN: usize = 2043;

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .with_initial_window_size(512)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(&[0, 0, 0, 0, 2, b'o', b'k']),
            end_stream: false,
        })
        .step(H2Step::RespondTrailers(vec![("grpc-status", "0".into())]))
        .spawn()
        .expect("spawn backend");

    let harness = spawn_grpc_harness(grpc_file_config(backend_port, Value::Null)).await;
    let gateway_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gateway_port}"));

    let response = tokio::time::timeout(
        Duration::from_secs(3),
        client.unary(
            "/grpc/ferrum.Echo/Upload",
            Bytes::from(vec![b'x'; MESSAGE_LEN]),
        ),
    )
    .await
    .expect("a legal 512-byte backend stream window must not stall the upload")
    .expect("gateway returns a gRPC response");
    assert_eq!(response.grpc_status(), Some(0));

    let streams = backend.received_streams().await;
    let body = &streams.first().expect("one backend stream").body;
    assert_eq!(body.len(), MESSAGE_LEN + 5);
    assert_eq!(body[0], 0, "gRPC compression flag");
    assert_eq!(
        u32::from_be_bytes(body[1..5].try_into().unwrap()),
        MESSAGE_LEN as u32
    );
    assert!(body[5..].iter().all(|byte| *byte == b'x'));
    backend.assert_no_step_errors().await;
}

// ────────────────────────────────────────────────────────────────────────────
// Test 6b — direct-H2 buffered response body stalls are bounded by
//            `backend_read_timeout_ms`.
// ────────────────────────────────────────────────────────────────────────────
//
// The direct HTTP/2 backend pool used to wrap only `send_request(...)` with
// `backend_read_timeout_ms`. Once response HEADERS arrived, buffered response
// body collection used an unbounded `collect().await`, so a backend could send
// `:status` and then never send DATA/END_STREAM. This pins the missing second
// deadline: every body-frame wait must also honor `backend_read_timeout_ms`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_buffered_response_body_stall_triggers_backend_read_timeout() {
    let ca = TestCa::new("h2-response-stall").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", "4".into()),
        ]))
        .step(H2Step::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    let read_timeout_ms: u64 = 800;
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "backend_read_timeout_ms": read_timeout_ms,
            "response_body_mode": "buffer",
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let response = client
        .get(&format!("{}/api/stall", harness.proxy_base_url()))
        .await
        .expect("gateway returns timeout response");
    let elapsed = started.elapsed();
    let body = String::from_utf8_lossy(&response.body_bytes);

    assert_eq!(response.status, StatusCode::GATEWAY_TIMEOUT, "body={body}");
    assert!(
        body.contains("Backend timeout"),
        "unexpected timeout response body: {body}"
    );

    let expected = Duration::from_millis(read_timeout_ms);
    let floor = expected.saturating_sub(Duration::from_millis(200));
    let ceiling = expected + Duration::from_millis(1500);
    assert!(
        elapsed >= floor,
        "timed out too fast: {elapsed:?} < floor {floor:?} (timeout was {read_timeout_ms}ms)"
    );
    assert!(
        elapsed <= ceiling,
        "timed out too slowly: {elapsed:?} > ceiling {ceiling:?} (timeout was {read_timeout_ms}ms)"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 7 (bonus) — gRPC pool reuses the same H2 connection for back-to-back
// requests.
// ────────────────────────────────────────────────────────────────────────────
//
// Two sequential successful unary RPCs through the gateway must share a
// single h2 connection at the backend. If every request opens a fresh TCP
// connection, the pool isn't reusing, which is a regression.
//
// Observable: one backend TCP accept and H2 handshake, with two completed
// RPCs returning distinct scripted messages. This is the native gRPC pool
// (`GrpcConnectionPool`), not the direct HTTP/2 pool. Keep one frontend H2
// connection alive: gRPC affinity creates a missing shard for a new frontend
// (in the background, while a ready sibling serves its call), so each new
// frontend connection can add a backend connection. GrpcClient::unary opens a
// new frontend per call, so it cannot establish this same-connection reuse
// invariant.
//
// Migrated to `HarnessMode::InProcess` — the assertion is on
// `backend.accepted_connections()` and `backend.received_streams()`,
// neither of which depend on captured gateway logs. Inline the harness
// construction (rather than reuse `spawn_grpc_harness`) so we can opt out
// of `capture_output()`, which is binary-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_pool_reuses_backend_connection_across_requests() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        // Two full happy-path RPCs back-to-back. Each matcher +
        // respond block is per-stream; the same connection serves both.
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"one")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"two")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        // Keep the backend connection alive through all reuse assertions.
        .step(GrpcStep::AwaitTestSignal)
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .spawn()
        .await
        .expect("spawn gateway");

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let (client, mut connection) = tokio::time::timeout(Duration::from_secs(5), async {
        let socket = tokio::net::TcpStream::connect(("127.0.0.1", gw_port))
            .await
            .expect("connect frontend");
        h2::client::handshake(socket).await.expect("frontend h2")
    })
    .await
    .expect("bounded frontend connection");
    // Taken before the driver is spawned: cleanup uses it to wake the driver.
    let frontend_ping = connection.ping_pong().expect("fresh connection PingPong");
    // JoinSet owns the driver even if an RPC assertion panics or times out.
    // Retain the sender until backend inspection, then close and join it.
    let mut frontend_driver = tokio::task::JoinSet::new();
    frontend_driver.spawn(connection);
    let mut stream_ids = Vec::new();
    for expected in [b"\0\0\0\0\x03one", b"\0\0\0\0\x03two"] {
        let stream_id = tokio::time::timeout(Duration::from_secs(20), async {
            let mut sender = client.clone().ready().await.expect("frontend ready");
            let request = http::Request::builder()
                .method("POST")
                .uri(format!("http://127.0.0.1:{gw_port}/grpc/ferrum.Echo/Ping"))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())
                .expect("unary request");
            let (response, mut request_body) = sender
                .send_request(request, false)
                .expect("send unary request");
            let stream_id = request_body.stream_id();
            request_body
                .send_data(Bytes::from_static(&[0, 0, 0, 0, 0]), true)
                .expect("send empty gRPC message");
            let response = response.await.expect("unary response");
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut response_body = response.into_body();
            let mut framed_message = Vec::new();
            while let Some(chunk) = response_body.data().await {
                let chunk = chunk.expect("response DATA");
                response_body
                    .flow_control()
                    .release_capacity(chunk.len())
                    .expect("release response capacity");
                framed_message.extend_from_slice(&chunk);
            }
            let trailers = response_body
                .trailers()
                .await
                .expect("response trailers")
                .expect("successful RPC has trailers");
            assert_eq!(trailers["grpc-status"], "0", "RPC succeeded");
            assert_eq!(
                framed_message.as_slice(),
                expected.as_slice(),
                "complete scripted gRPC message on stream {stream_id:?}"
            );
            stream_id
        })
        .await
        .expect("bounded complete unary RPC");
        stream_ids.push(stream_id);
    }
    assert_ne!(
        stream_ids[0], stream_ids[1],
        "two distinct frontend streams"
    );
    wait_for_backend_awaiting_test_signal(&backend, Duration::from_secs(5)).await;

    // Accept/handshake and stream recording precede the scripted replies.
    // Receipt of both complete bodies/trailers is the counter barrier.
    let backend_streams = backend.received_streams().await;
    assert_eq!(backend_streams.len(), 2, "two actual backend RPC streams");
    assert_eq!(backend.handshakes_completed(), 1);
    // The critical observation: only one TCP connection was accepted.
    // If the pool opened a fresh connection for the second request, this
    // would be >= 2.
    let accepted = backend.accepted_connections();
    assert_eq!(
        accepted, 1,
        "gRPC pool opened {accepted} TCP connections for 2 sequential RPCs; \
         expected connection reuse (each RPC should have ridden the same \
         h2 connection)"
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
    assert!(
        frontend_driver.try_join_next().is_none(),
        "frontend connection must stay alive through reuse inspection"
    );

    backend.release_test_signal();
    // Joining the driver alone can hang on an h2 lost wakeup (see `raw_h2`).
    drop(client);
    tokio::time::timeout(
        Duration::from_secs(5),
        join_idle_h2_driver(frontend_ping, &mut frontend_driver),
    )
    .await
    .expect("bounded frontend cleanup")
    .expect("owned frontend driver")
    .expect("join frontend driver")
    .expect("frontend closed cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_passive_health_ejects_trailer_unavailable_target() {
    let bad_reservation = reserve_port().await.expect("reserve bad backend port");
    let bad_port = bad_reservation.port;
    let mut bad_builder = ScriptedGrpcBackend::builder_plain(bad_reservation.into_listener());
    for _ in 0..6 {
        bad_builder = bad_builder
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(GrpcStep::SendInitialHeaders)
            .step(GrpcStep::RespondStatus {
                code: 14,
                message: "unavailable",
            });
    }
    let bad_backend = bad_builder.spawn().expect("spawn bad backend");

    let good_reservation = reserve_port().await.expect("reserve good backend port");
    let good_port = good_reservation.port;
    let mut good_builder = ScriptedGrpcBackend::builder_plain(good_reservation.into_listener());
    for _ in 0..16 {
        good_builder = good_builder
            .step(GrpcStep::AcceptRpc(MatchRpc::any()))
            .step(GrpcStep::SendInitialHeaders)
            .step(GrpcStep::RespondMessage(Bytes::from_static(b"good")))
            .step(GrpcStep::RespondStatus {
                code: 0,
                message: "",
            });
    }
    let good_backend = good_builder.spawn().expect("spawn good backend");

    let yaml = serde_yaml::to_string(&json!({
        "version": "1",
        "proxies": [{
            "id": "grpc-passive",
            "listen_path": "/grpc",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": bad_port,
            "strip_listen_path": true,
            "upstream_id": "grpc-passive-upstream",
            "backend_connect_timeout_ms": 1000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
        }],
        "upstreams": [{
            "id": "grpc-passive-upstream",
            "name": "gRPC passive health upstream",
            "algorithm": "round_robin",
            "targets": [
                { "host": "127.0.0.1", "port": bad_port, "weight": 1 },
                { "host": "127.0.0.1", "port": good_port, "weight": 1 },
            ],
            "health_checks": {
                "passive": {
                    "unhealthy_status_codes": [500, 502, 503],
                    "unhealthy_threshold": 1,
                    "unhealthy_window_seconds": 60,
                    "healthy_after_seconds": 60,
                },
            },
        }],
        "consumers": [],
        "plugin_configs": [],
    }))
    .expect("serialize grpc passive config");

    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .spawn()
        .await
        .expect("spawn gateway");

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    let mut observed_bad = false;
    for i in 0..4 {
        let response = client
            .unary(
                &format!("/grpc/ferrum.Echo/Warmup{i}"),
                Bytes::from_static(b""),
            )
            .await
            .expect("warmup response");
        match response.grpc_status() {
            Some(14) => {
                observed_bad = true;
                break;
            }
            Some(0) => {}
            other => panic!(
                "unexpected warmup grpc-status={other:?}; headers={:?} trailers={:?}",
                response.headers, response.trailers
            ),
        }
    }
    assert!(
        observed_bad,
        "warmup never reached the bad target; bad_streams={} good_streams={}",
        bad_backend.received_stream_count(),
        good_backend.received_stream_count()
    );

    tokio::time::sleep(Duration::from_millis(250)).await;

    for i in 0..8 {
        let response = client
            .unary(
                &format!("/grpc/ferrum.Echo/AfterEject{i}"),
                Bytes::from_static(b""),
            )
            .await
            .expect("post-ejection response");
        assert_eq!(
            response.grpc_status(),
            Some(0),
            "passive health did not eject the grpc-status=14 target; response={response:?}"
        );
        assert!(
            response.messages.iter().any(|m| m.as_ref() == b"good"),
            "healthy backend response missing expected payload; response={response:?}"
        );
    }

    bad_backend.assert_no_step_errors().await;
    good_backend.assert_no_step_errors().await;
}

// A small-but-mighty regression test: the scripted-backend framework
// itself shouldn't prevent the `TestCa` ECDSA cert from building an h2
// ALPN server. This doesn't exercise the gateway; it catches "did we
// wire up the TLS path correctly" regressions so downstream tests don't
// chase phantom gateway bugs when the fixture is broken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_tls_backend_fixture_can_complete_handshake() {
    let ca = TestCa::new("scripted-h2-tls").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("port");
    let port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls builder")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::new(),
            end_stream: false,
        })
        .step(H2Step::RespondTrailers(vec![("grpc-status", "0".into())]))
        .spawn()
        .expect("spawn");

    let client = GrpcClient::tls_insecure(format!("localhost:{port}"));
    let response = client
        .unary("/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("unary completes");
    assert_eq!(response.grpc_status(), Some(0));
    assert_eq!(backend.handshakes_completed(), 1);
}

// This test permits only the two explicit startup-probe close events. An
// invalid HTTP/2 preface is a protocol defect, even if another connection later
// delivers the governed response successfully (#4720).
fn is_bodyless_h2_startup_probe_close(error: &str) -> bool {
    matches!(
        error,
        "h2 handshake failed: connection closed before reading preface"
            | "ExpectHeaders: connection closed before any stream arrived"
    )
}

#[tokio::test]
async fn bodyless_h2_probe_filter_distinguishes_eof_from_invalid_preface() {
    use tokio::io::AsyncWriteExt;

    async fn handshake_error(prefix: &[u8]) -> String {
        let (server, mut peer) = tokio::io::duplex(128);
        peer.write_all(prefix)
            .await
            .expect("write preface fragment");
        peer.shutdown().await.expect("close peer write half");
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            h2::server::Builder::new().handshake::<_, Bytes>(server),
        )
        .await
        .expect("bounded fixture handshake")
        .expect_err("an incomplete or invalid preface must fail");
        format!("h2 handshake failed: {error}")
    }

    for prefix in [b"".as_slice(), b"PRI * HT".as_slice()] {
        let eof = handshake_error(prefix).await;
        assert_eq!(
            eof,
            "h2 handshake failed: connection closed before reading preface"
        );
        assert!(is_bodyless_h2_startup_probe_close(&eof));
    }
    let invalid = handshake_error(b"GET /health HTTP/1.1\r\n\r\n").await;
    assert!(invalid.contains("unspecific protocol error detected"));
    assert!(!is_bodyless_h2_startup_probe_close(&invalid));
    assert!(!is_bodyless_h2_startup_probe_close(&format!(
        "{invalid}; preface_kind=http1-method-prefix observed_bytes=24"
    )));
    assert!(is_bodyless_h2_startup_probe_close(
        "ExpectHeaders: connection closed before any stream arrived"
    ));
    assert!(!is_bodyless_h2_startup_probe_close(
        "ExpectHeaders: connection closed before any stream arrived; unrelated failure"
    ));
}

// A bodyless request has no request-body marker for the governor's reqwest
// preference. The response must still be governed when capability warmup sends
// it through the direct-H2 `StreamingH2` arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bodyless_direct_h2_sse_response_is_governed() {
    const DENIED_SSE: &str = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"rm_rf\",\"arguments\":\"{\\\"path\\\":\\\"/etc\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );

    let ca = TestCa::new("h2-bodyless-governor").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/event-stream".into()),
            ("content-length", DENIED_SSE.len().to_string()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(DENIED_SSE.as_bytes()),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "direct-h2-governor",
            "listen_path": "/events",
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "pool_enable_http2": true,
            "backend_tls_verify_server_cert": false,
            "plugins": [{"plugin_config_id": "governor"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "governor",
            "proxy_id": "direct-h2-governor",
            "plugin_name": "ai_tool_governor",
            "scope": "proxy",
            "enabled": true,
            "config": {
                "mode": "enforce",
                "tools": {"rm_rf": {"action": "deny"}},
                "default_action": "allow",
                "inspect": {
                    "response_tool_calls": false,
                    "streaming_response_tool_calls": true
                },
                "observability": {"emit_metadata": true}
            }
        }, {
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {}
        }]
    });
    let harness = GatewayHarness::builder()
        .file_config(serde_yaml::to_string(&config).expect("yaml"))
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    // Direct-H2 dispatch (`ResponseBody::StreamingH2`) only engages once the
    // async warmup probe has classified the backend h2-over-TLS capable.
    // Until then the request falls back to the reqwest arm, which governed SSE
    // before this PR — so without this gate a regression that stopped wiring
    // the inspector onto `StreamingH2` could still pass here. Prove the
    // direct-H2 arm is reachable before firing the request.
    let entry = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");
    assert_eq!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("supported"),
        "precondition: direct-H2 streaming arm requires h2_tls=supported; entry: {entry:#?}"
    );

    let response = reqwest::Client::new()
        .get(harness.proxy_url("/events/live"))
        .send()
        .await
        .expect("bodyless request");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().get("content-length").is_none(),
        "an attached inspector may cut or transform the body"
    );
    let body = response.text().await.expect("response body");
    assert!(
        body.contains("ai_tool_governor_tool_blocked"),
        "governor must terminate the direct-H2 stream: {body}"
    );
    assert!(
        !body.contains("/etc"),
        "held denied tool-call frames must not leak: {body}"
    );
    let logs = harness
        .wait_for_log_contains(
            &|logs: &str| logs.contains("ai_tool_governor.decision") && logs.contains("deny"),
            Duration::from_secs(5),
        )
        .await;
    assert!(
        logs.contains("ai_tool_governor.decision") && logs.contains("deny"),
        "stream-terminal metadata must be written before summary logging: {logs}"
    );
    assert!(backend.received_stream_count() >= 1);
    let step_errors = backend.step_errors().await;
    let unexpected_step_errors: Vec<_> = step_errors
        .iter()
        // A speculative warmup can close before its preface, or after a
        // completed handshake while ExpectHeaders awaits the first stream.
        // Neither exact close event hides an invalid-preface protocol error.
        .filter(|error| !is_bodyless_h2_startup_probe_close(error))
        .collect();
    assert!(
        unexpected_step_errors.is_empty(),
        "{} unexpected script step error(s): {unexpected_step_errors:?}",
        unexpected_step_errors.len()
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Tests 8–10 — `preserve_host_header` semantics on the gRPC dispatch path.
// ────────────────────────────────────────────────────────────────────────────
//
// PR 492 backfilled `ctx.headers["host"]` from `:authority` whenever the
// HTTP/2 (or HTTP/3) client sent only the pseudo-header — necessary so
// X-Forwarded-Host, RFC 7239 Forwarded, and `preserve_host_header=true`
// downstream consumers see a usable Host. The plain HTTP and direct H2
// pool paths already applied the per-route `preserve_host_header=false`
// override that swaps the synthesized value for the upstream target host
// before dispatch (see `proxy::proxy_to_backend` and
// `proxy::proxy_to_backend_http2`). The gRPC dispatch path did not, so
// real H2/H3 gRPC clients (which send only `:authority` by convention)
// silently leaked their external authority to the backend even when
// `preserve_host_header` was at its default `false`.
//
// These tests pin both modes across both gRPC dispatch entry points:
//
//   - Test 8 — default (`preserve_host_header=false`), streaming fast path
//     (`proxy_grpc_request_streaming`). Backend Host == upstream target
//     authority (`host:port` when the port is not 80/443).
//   - Test 9 — `preserve_host_header=true`, streaming fast path. Backend
//     Host == client `:authority`.
//   - Test 10 — default, buffered path via `proxy_grpc_request_core`
//     (forced by configuring retries, which makes the body replayable so
//     the gateway must collect it before dispatch). Backend Host == upstream
//     target authority — the override fires symmetrically with the streaming
//     path.
//
// All three drive the gateway via `GrpcClient::h2c`, which sends an H2
// HEADERS frame with `:authority = 127.0.0.1:{gw_port}` and *no* explicit
// `host` header — the canonical wire shape for hyper, tonic, grpc-go, and
// every other production gRPC client. The scripted backend captures the
// regular `host` header that appears alongside the forwarded `:authority`
// (`ReceivedStream::headers` excludes pseudo-headers). The gateway's
// upstream `:authority` is always the backend target — what these tests
// pin is the regular Host header that travels with it.

/// Streaming path (no retries, no body hooks): when `preserve_host_header`
/// is at its default `false`, the gateway must override the synthesized
/// Host with the upstream target host before forwarding to the gRPC
/// backend. Without the override, an H2/H3 client's `:authority` would
/// be leaked downstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_grpc_preserve_false_overrides_client_authority_to_target_host() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"ok")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");

    // Default config: `preserve_host_header` omitted, so it serializes as
    // `false` and the override fires. No retries → streaming dispatch
    // (`proxy_grpc_request_streaming`).
    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("unary completes");
    assert_eq!(
        response.grpc_status(),
        Some(0),
        "RPC must succeed for the host assertion to be meaningful"
    );

    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), 1, "expected exactly one RPC at backend");
    let expected_backend_host = format!("127.0.0.1:{backend_port}");
    let host_header = streams[0].header("host");
    assert_eq!(
        host_header,
        Some(expected_backend_host.as_str()),
        "preserve_host_header=false: backend Host should be the upstream target authority \
         (127.0.0.1:{backend_port}), matching Hyper's :authority. RFC 9113 §8.3.1 forbids \
         a hostname-only Host when :authority carries the non-default port. Without the \
         override the synthesized Host (= client :authority `127.0.0.1:{gw_port}`) would \
         leak to the gRPC backend. received headers: {:?}",
        streams[0].headers
    );
}

/// Streaming path with `preserve_host_header=true`: the synthesized Host
/// must be forwarded unchanged so the backend sees the client's
/// `:authority`. Pins the symmetric "preserve actually preserves" half
/// of the contract for the gRPC dispatch path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_grpc_preserve_true_forwards_client_authority_as_host() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"ok")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");

    let overrides = json!({ "preserve_host_header": true });
    let yaml = grpc_file_config(backend_port, overrides);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("unary completes");
    assert_eq!(response.grpc_status(), Some(0));

    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), 1, "expected exactly one RPC at backend");
    let expected_host = format!("127.0.0.1:{gw_port}");
    let host_header = streams[0].header("host");
    assert_eq!(
        host_header,
        Some(expected_host.as_str()),
        "preserve_host_header=true: backend Host should equal the H2 client's :authority \
         ({expected_host}). Without the synthesis fix from PR 492, no Host would reach \
         the backend at all. received headers: {:?}",
        streams[0].headers
    );
}

/// Buffered gRPC path: when retries are configured the gateway must collect
/// the request body before dispatch so it can replay on retry, exercising the
/// buffered code path rather than the streaming fast path. The override must
/// fire there too — regression guard against drift between buffered and
/// streaming dispatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_grpc_preserve_false_buffered_path_overrides_host_to_target() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"ok")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");

    // Configure retries so the gateway picks buffered dispatch instead of the
    // streaming fast path. The first attempt succeeds, so no actual retry
    // fires — we just need the buffered code path executed once.
    let overrides = json!({
        "retry": {
            "max_retries": 1,
            "retry_on_connect_failure": true,
        }
    });
    let yaml = grpc_file_config(backend_port, overrides);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("unary completes");
    assert_eq!(response.grpc_status(), Some(0));

    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), 1, "expected exactly one RPC at backend");
    let expected_backend_host = format!("127.0.0.1:{backend_port}");
    let host_header = streams[0].header("host");
    assert_eq!(
        host_header,
        Some(expected_backend_host.as_str()),
        "preserve_host_header=false on the buffered gRPC path: backend Host should be \
         the upstream target authority (127.0.0.1:{backend_port}), matching Hyper's \
         :authority. Drift between proxy_grpc_request_streaming and \
         proxy_grpc_request_core would surface here. received headers: {:?}",
        streams[0].headers
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Request-side gRPC metadata sanitization.
// ────────────────────────────────────────────────────────────────────────────
//
// `proxy-authorization` is hop-by-hop on backend-bound requests and must not
// leak to the gRPC upstream. Normal end-to-end metadata must still pass, and
// the gRPC-specific `te: trailers` requirement must be present on the backend
// request even if the generic hop-by-hop strip removes client-supplied `te`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_grpc_request_headers_strip_hop_by_hop_metadata() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"ok")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(backend_port, Value::Null);
    let harness = spawn_grpc_harness(yaml).await;

    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let response = client
        .unary_with_headers(
            "/grpc/ferrum.Echo/Ping",
            Bytes::from_static(b""),
            &[
                ("authorization", "Bearer keep".to_string()),
                ("x-application-header", "kept".to_string()),
                ("proxy-authorization", "Bearer strip".to_string()),
            ],
        )
        .await
        .expect("unary completes");
    assert_eq!(
        response.grpc_status(),
        Some(0),
        "RPC must succeed for backend header assertions; response={response:?}"
    );

    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), 1, "expected exactly one RPC at backend");
    let stream = &streams[0];
    assert_eq!(
        stream.header("authorization"),
        Some("Bearer keep"),
        "end-to-end authorization metadata must be forwarded; headers={:?}",
        stream.headers
    );
    assert_eq!(
        stream.header("x-application-header"),
        Some("kept"),
        "application metadata must be forwarded; headers={:?}",
        stream.headers
    );
    assert_eq!(
        stream.header("te"),
        Some("trailers"),
        "gRPC backend requests must include te: trailers; headers={:?}",
        stream.headers
    );
    assert!(
        stream.header("proxy-authorization").is_none(),
        "backend MUST NOT see hop-by-hop proxy-authorization metadata; headers={:?}",
        stream.headers
    );
}

fn grpc_nack_success_script() -> Vec<H2Step> {
    vec![
        H2Step::ExpectHeaders(MatchHeaders::any()),
        H2Step::DrainRequestBody,
        H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]),
        H2Step::RespondData {
            data: Bytes::from_static(&[0, 0, 0, 0, 2, b'o', b'k']),
            end_stream: false,
        },
        H2Step::RespondTrailers(vec![("grpc-status", "0".into())]),
    ]
}

/// h2's server API advances last_stream_id when it parses request HEADERS.
/// Write this one rejection directly so the test proves last_stream_id=0,
/// rather than merely closing a connection whose request may be processed.
/// The same held listener then serves the replay through the existing fixture.
async fn reject_grpc_stream_with_goaway_zero(
    listener: tokio::net::TcpListener,
) -> (ScriptedH2Backend, tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut stream, _) = listener.accept().await.expect("accept H2");
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.expect("H2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // Empty server SETTINGS. The capability probe sends no request, so keep
    // this connection alive until the client RPC actually supplies HEADERS.
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .expect("server SETTINGS");
    loop {
        let mut header = [0; 9];
        stream.read_exact(&mut header).await.expect("frame header");
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        assert!(len <= 16_384, "fixture expects default-size H2 frames");
        let mut payload = vec![0; len];
        stream
            .read_exact(&mut payload)
            .await
            .expect("frame payload");
        match header[3] {
            4 if header[4] & 1 == 0 => {
                stream
                    .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                    .await
                    .expect("ack client SETTINGS");
            }
            1 => {
                let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
                assert_eq!(id, 1, "first request stream");
                assert_ne!(header[4] & 4, 0, "small request fits one HEADERS frame");
                // GOAWAY, length=8, connection stream=0, last_stream_id=0,
                // error=NO_ERROR. No request DATA is accepted by this script.
                stream
                    .write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                    .await
                    .expect("GOAWAY(NO_ERROR, last_stream_id=0)");
                break;
            }
            _ => {}
        }
    }
    let backend = ScriptedH2Backend::builder_plain(listener)
        .connection_scripts([grpc_nack_success_script()])
        .spawn()
        .expect("serve replay on the same backend port");
    // Retain the first socket until the RPC finishes. Closing it with unread
    // DATA could race the GOAWAY with a TCP reset and hide the typed NACK.
    (backend, stream)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_protocol_nack_goaway_zero_replays_buffered_post() {
    let reservation = reserve_port().await.expect("reserve backend");
    let harness = GatewayHarness::builder()
        .file_config(grpc_file_config(
            reservation.port,
            json!({
                "retry": {
                    "max_retries": 1,
                    "retryable_methods": ["GET"],
                    "retryable_status_codes": [],
                    "retry_on_connect_failure": true,
                    "backoff": { "fixed": { "delay_ms": 25 } },
                },
            }),
        ))
        .pool_warmup_enabled(false)
        .env("FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST", "1")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = GrpcClient::h2c(harness.proxy_base_url().trim_start_matches("http://"));
    let exchange = async {
        tokio::join!(
            client.unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"ok")),
            reject_grpc_stream_with_goaway_zero(reservation.into_listener()),
        )
    };
    let result = tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .expect("GOAWAY replay bounded");
    let (response, (backend, _rejected_socket)) = result;
    let response = response.expect("RPC response");
    assert_eq!(response.grpc_status(), Some(0), "{response:?}");
    assert_eq!(response.messages, vec![Bytes::from_static(b"ok")]);
    // One HEADERS frame was asserted by the raw rejection above; the scripted
    // backend must see exactly one replay, for two backend requests total.
    // Read through the awaited recorder so the count cannot race the
    // backend's bookkeeping relative to the client-visible response.
    let streams = backend.received_streams().await;
    assert_eq!(1 + streams.len(), 2);
    assert_eq!(streams[0].body, [0, 0, 0, 0, 2, b'o', b'k']);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_protocol_nack_refused_stream_replay_and_controls() {
    // POST is deliberately absent from retryable_methods. Only the typed
    // never-processed proof may bypass that side-effect gate.
    for (case, reason, drain, max_retries, retry_connect, rejections, expected_requests, ok) in [
        ("refused", 7, false, 1, true, 1, 2, true),
        ("processed-reset", 2, true, 1, true, 1, 1, false),
        ("budget-exhausted", 7, false, 1, true, 2, 2, false),
        ("zero-budget", 7, false, 0, true, 1, 1, false),
        ("connect-retry-disabled", 7, false, 1, false, 1, 1, false),
    ] {
        let reservation = reserve_port().await.expect("reserve backend");
        let mut rejection = vec![H2Step::ExpectHeaders(MatchHeaders::any())];
        if drain {
            rejection.push(H2Step::DrainRequestBody);
        }
        rejection.push(H2Step::SendRstStream { error_code: reason });
        let mut scripts = vec![rejection; rejections];
        scripts.push(grpc_nack_success_script());
        let backend_port = reservation.port;
        let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
            .connection_scripts(scripts)
            .spawn()
            .expect("spawn backend");
        let harness = GatewayHarness::builder()
            .file_config(grpc_file_config(
                backend_port,
                json!({
                    "retry": {
                        "max_retries": max_retries,
                        "retryable_methods": ["GET"],
                        "retryable_status_codes": [502, 503],
                        "retry_on_connect_failure": retry_connect,
                        "backoff": { "fixed": { "delay_ms": 25 } },
                    },
                }),
            ))
            .pool_warmup_enabled(false)
            .env("FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST", "1")
            .spawn()
            .await
            .expect("spawn gateway");
        let client = GrpcClient::h2c(harness.proxy_base_url().trim_start_matches("http://"));
        let started = Instant::now();
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            client.unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"ok")),
        )
        .await
        .expect("reset RPC bounded")
        .expect("RPC response");
        assert_eq!(
            response.grpc_status(),
            Some(if ok { 0 } else { 14 }),
            "{case}: {response:?}"
        );
        // Await the recorder before counting so a loaded runner cannot sample
        // `received_stream_count()` one scheduling tick before the replay is
        // booked (issue #5434).
        let streams = backend.received_streams().await;
        assert_eq!(streams.len(), expected_requests, "{case}");
        if expected_requests > 1 {
            assert!(started.elapsed() >= Duration::from_millis(25), "{case}");
        }
        if ok || drain {
            let processed = if ok { 1 } else { 0 };
            assert_eq!(
                streams[processed].body,
                [0, 0, 0, 0, 2, b'o', b'k'],
                "{case}"
            );
        }
        if ok {
            assert_eq!(response.messages, vec![Bytes::from_static(b"ok")]);
        }
        backend.assert_no_matcher_mismatches().await;
        backend.assert_no_step_errors().await;
    }
}

/// #2932: after a successful buffered unary RPC, the backend issues GOAWAY
/// while keeping TCP open. The next buffered unary must retry on
/// `DispatchCanceled` (hyper never-dispatched) when
/// `retry_on_connect_failure` is enabled, redial a fresh connection, and
/// complete with `grpc-status: 0` instead of a spurious UNAVAILABLE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn pooled_h2_goaway_canceled_send_retries_buffered_unary() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(reservation.into_listener())
        .connection_scripts([
            vec![
                GrpcStep::AcceptRpc(MatchRpc::any()),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondStatus {
                    code: 0,
                    message: "",
                },
                // Park until the test confirms the warmup RPC completed. Hosted
                // evidence showed GOAWAY in the same script burst as the warmup
                // response racing hyper's client: request headers reached
                // AcceptRpc (acceptors_waiting→0) while send_request still
                // failed with "connection error" / grpc-status 14 before
                // response headers were delivered. AwaitTestSignal makes that
                // ordering an explicit fixture barrier instead of a sleep.
                GrpcStep::AwaitTestSignal,
                // Keep the socket open so the pool can still hand out the
                // dying sender for one more send_request (hyper is_canceled).
                GrpcStep::SendGoawayKeepOpen { error_code: 0 },
                GrpcStep::Sleep(Duration::from_secs(2)),
            ],
            vec![
                GrpcStep::AcceptRpc(MatchRpc::any()),
                GrpcStep::SendInitialHeaders,
                GrpcStep::RespondStatus {
                    code: 0,
                    message: "",
                },
            ],
        ])
        .spawn()
        .expect("spawn backend");

    let yaml = grpc_file_config(
        backend_port,
        json!({
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
                "backoff": { "fixed": { "delay_ms": 1 } },
            },
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        // Force a single pooled sender so the second RPC reuses the GOAWAY'd
        // connection instead of landing on a healthy sibling shard.
        .env("FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST", "1")
        // `accepted_connections()` is asserted below, so the reqwest `HEAD /`
        // warmup must not add an extra dial to the count. Note this does NOT
        // make the gateway cold: with warmup off, `modes::file::serve` sets
        // `run_initial_refresh = true` and the backend-capability refresh task
        // probes this plaintext backend via `ProxyState::probe_h2c` ->
        // `grpc_pool.get_sender_for_capability_probe()` after required
        // listeners have bound (issue #4080). That probe uses a clone of this
        // proxy whose only delta is a clamped connect timeout — a field
        // deliberately excluded from the pool key — so it lands on the SAME
        // single-shard gRPC pool entry the request path uses. The probe is
        // spawned after `/health` flips ready rather than awaited.
        // `wait_for_grpc_h2c_probe_accept_armed` below waits until that probe
        // has finished inserting its sender *and* connection 0's AcceptRpc is
        // parked, so the warmup RPC reuses the healthy probe sender instead of
        // racing an empty-script teardown / dying-sender hand-out.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    // Settle the startup capability probe on connection 0 before traffic so
    // the warmup RPC is the first AcceptRpc on the GOAWAY script.
    wait_for_grpc_h2c_probe_accept_armed(&harness, &backend, Duration::from_secs(5)).await;

    let first = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("first RPC");
    assert_eq!(
        first.grpc_status(),
        Some(0),
        "warmup RPC must succeed: {first:?}; accepted_connections={}, \
         acceptors_waiting={}, handshakes_completed={}, backend_step_errors={:?}\n\
         --- captured gateway output ---\n{}",
        backend.accepted_connections(),
        backend.acceptors_waiting(),
        backend.handshakes_completed(),
        backend.step_errors().await,
        harness.captured_combined().unwrap_or_default()
    );
    assert_eq!(
        backend.accepted_connections(),
        1,
        "warmup must reuse the single probe-pooled sender; a proactive redial \
         before GOAWAY would hide the DispatchCanceled path; \
         handshakes={}, streams={}, backend_step_errors={:?}\n\
         --- captured gateway output ---\n{}",
        backend.handshakes_completed(),
        backend.received_stream_count(),
        backend.step_errors().await,
        harness.captured_combined().unwrap_or_default()
    );
    assert_eq!(
        backend.goaways_sent(),
        0,
        "GOAWAY must not fire until after the warmup RPC is observed complete"
    );

    // Release the scripted GOAWAY only after the warmup RPC completed, then
    // wait until the fixture has actually issued it. Hyper may observe the
    // GOAWAY either in the pool readiness check (proactive redial) or after
    // handing out the stale sender (`is_canceled`); both are valid outcomes
    // of the same race. Deterministic unit coverage below the functional
    // layer verifies that the latter classifies pre-wire and is retryable.
    wait_for_backend_awaiting_test_signal(&backend, Duration::from_secs(5)).await;
    backend.release_test_signal();
    wait_for_backend_goaway_sent(&backend, 1, Duration::from_secs(5)).await;

    let second = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b""))
        .await
        .expect("second RPC");
    assert_eq!(
        second.grpc_status(),
        Some(0),
        "buffered unary after pooled GOAWAY must redial and succeed; got \
         {second:?}; accepted_connections={}, backend_step_errors={:?}\n\
         --- captured gateway output ---\n{}",
        backend.accepted_connections(),
        backend.step_errors().await,
        harness.captured_combined().unwrap_or_default()
    );
    assert!(
        backend.accepted_connections() >= 2,
        "GOAWAY recovery must dial a fresh backend connection; \
         accepted={}\n--- captured gateway output ---\n{}",
        backend.accepted_connections(),
        harness.captured_combined().unwrap_or_default()
    );
}

/// Wait until the binary harness's startup h2c capability probe has finished
/// `grpc_pool.get_sender_for_capability_probe()` and connection 0's scripted
/// `AcceptRpc` is armed.
///
/// With `FERRUM_POOL_WARMUP_ENABLED=false` the binary harness still gets
/// `run_initial_refresh = true` after required listeners bind (see
/// `modes::file::serve`), so a spawned capability-refresh pass dials
/// plaintext backends through the shared gRPC pool via `probe_h2c` →
/// `get_sender_for_capability_probe()`. Under
/// `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST=1` that probe occupies the only
/// shard and inserts a pooled sender the request path will reuse.
///
/// Hosted evidence showed two failing sync strategies:
/// * Waiting only for `h2c=supported` / handshake let warmup run before
///   `AcceptRpc` was parked, or against a sender that was not yet usable.
/// * Reserving connection 0 as an empty probe sink and sleeping past its
///   end-of-script Stop still raced hyper's client-side close bookkeeping:
///   warmup could observe `accepted_connections=2` yet fail with hyper
///   `connection error` / grpc-status 14 (BackendRequest / connection_reset)
///   without ever reaching a scripted `AcceptRpc`.
///
/// The production-observable barrier is therefore: registry `h2c=supported`
/// (probe `get_sender` finished and cached the sender), server handshake
/// complete, *and* `acceptors_waiting >= 1` (connection 0's AcceptRpc is
/// blocked on the inbound stream channel). Warmup then reuses that healthy
/// probe sender, exercises the GOAWAY → `DispatchCanceled` retry on the
/// second RPC, and still fails closed if the probe never dials this backend.
async fn wait_for_grpc_h2c_probe_accept_armed(
    harness: &GatewayHarness,
    backend: &ScriptedGrpcBackend,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(body) = harness.get_admin_json("/backend-capabilities").await
            && let Some(entries) = body["entries"].as_array()
            && let Some(entry) = entries.first()
            && entry["grpc_transport"]["h2c"].as_str() == Some("supported")
            && backend.handshakes_completed() >= 1
            && backend.acceptors_waiting() >= 1
        {
            return;
        }
        if Instant::now() >= deadline {
            let registry = harness
                .get_admin_json("/backend-capabilities")
                .await
                .unwrap_or_else(|e| json!({ "fetch_error": e.to_string() }));
            panic!(
                "startup h2c capability probe did not arm AcceptRpc within {timeout:?}; \
                 registry={registry:?}; handshakes_completed={}, acceptors_waiting={}, \
                 accepted_connections={}, backend_step_errors={:?}",
                backend.handshakes_completed(),
                backend.acceptors_waiting(),
                backend.accepted_connections(),
                backend.step_errors().await
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_backend_awaiting_test_signal(backend: &ScriptedGrpcBackend, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if backend.awaiting_test_signal() >= 1 {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "script did not park on AwaitTestSignal within {timeout:?}; \
                 awaiting={}, goaways_sent={}, accepted={}, streams={}, \
                 backend_step_errors={:?}",
                backend.awaiting_test_signal(),
                backend.goaways_sent(),
                backend.accepted_connections(),
                backend.received_stream_count(),
                backend.step_errors().await
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_for_backend_goaway_sent(
    backend: &ScriptedGrpcBackend,
    at_least: u32,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if backend.goaways_sent() >= at_least {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "fixture did not issue GOAWAY within {timeout:?}; \
                 goaways_sent={}, awaiting_test_signal={}, accepted={}, \
                 backend_step_errors={:?}",
                backend.goaways_sent(),
                backend.awaiting_test_signal(),
                backend.accepted_connections(),
                backend.step_errors().await
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// #2934: retry attempts must preserve duplicate metadata field lines from
/// the real collected HeaderMap (not rebuild from stringified ctx.headers).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_retry_preserves_duplicate_metadata_on_second_attempt() {
    // Bound-but-not-listening: the kernel refuses the connect AND no parallel
    // test can steal the port. A released port can be re-bound by another
    // test, and then attempt 1 gets a real answer instead of a refusal.
    // Issue #4106: that stolen listener was `grpc_stall_after_headers_*`'s
    // scripted backend in the same protocols shard — attempt 1 sent a real
    // unary there (stall HEADERS, no trailers; this test then saw
    // `trailers: None`) and the stall fixture's stream count went 1 to 2.
    // Hold the reservation for the whole test so neither this assertion nor
    // a sibling stream-count can be perturbed. Same helper as #4114.
    let down = reserve_refused_tcp_port().expect("reserve refused down port");
    let down_port = down.port;

    let up = reserve_port().await.expect("reserve up port");
    let up_port = up.port;
    let backend = ScriptedGrpcBackend::builder_plain(up.into_listener())
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn backend");

    let proxy = json!({
        "id": "grpc-scripted",
        "listen_path": "/grpc",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": down_port,
        "strip_listen_path": true,
        "upstream_id": "grpc-retry-md",
        "retry": {
            "max_retries": 1,
            "retry_on_connect_failure": true,
            "backoff": { "fixed": { "delay_ms": 1 } },
        },
        "backend_connect_timeout_ms": 500,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
    });
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [{
            "id": "grpc-retry-md",
            "algorithm": "round_robin",
            "targets": [
                { "host": "127.0.0.1", "port": down_port, "weight": 100 },
                { "host": "127.0.0.1", "port": up_port, "weight": 100 },
            ],
        }],
        "plugin_configs": [{
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "config": {},
            "scope": "global",
            "enabled": true,
        }],
    });
    // Tagged-enum aware: `retry.backoff` must reach the loader as `!fixed`.
    let yaml = to_file_mode_yaml(&config);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        // Warmup would dial both targets at startup and advance the
        // round-robin counter, so attempt 1 could land on the LIVE target and
        // the retry path would never run — the assertion below would then
        // pass against the un-fixed code.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    let response = client
        .unary_with_headers(
            "/grpc/ferrum.Echo/Ping",
            Bytes::from_static(b""),
            &[("x-md", "a".to_string()), ("x-md", "b".to_string())],
        )
        .await
        .expect("RPC response");
    let streams = backend.received_streams().await;
    assert_eq!(
        response.grpc_status(),
        Some(0),
        "{response:?}; accepted={} live_target_streams={streams:?}",
        backend.accepted_connections(),
    );

    // Prove the observed stream came from a RETRY, not from a first attempt
    // that happened to select the live target. Without this the duplicate-
    // metadata assertion is satisfied by the (always-correct) initial attempt.
    let saw_grpc_retry = |logs: &str| logs.contains("Retrying gRPC backend request");
    let logs = harness
        .wait_for_log_contains(&saw_grpc_retry, Duration::from_secs(5))
        .await;
    assert!(
        saw_grpc_retry(&logs),
        "the gRPC retry loop must have fired (attempt 1 hit the refused port); \
         without a retry this test cannot observe retry headers"
    );

    assert_eq!(streams.len(), 1, "only the live target should see the RPC");
    let md_values: Vec<&str> = streams[0]
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-md"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        md_values,
        ["a", "b"],
        "retry attempt must forward duplicate x-md as two field lines; headers={:?}",
        streams[0].headers
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2952 — spoofed client Forwarded must not survive on direct-H2.
// ────────────────────────────────────────────────────────────────────────────

/// With `FERRUM_ADD_FORWARDED_HEADER=true`, the direct-H2 builder must strip a
/// spoofed client `Forwarded` and emit exactly one gateway-owned element.
///
/// Fixture notes (hosted jobs 89647762460 / 89765485950 returned a 502 here):
///
/// 1. **Direct-H2 preference**: ordinary (non-SNI) dispatch takes the direct-H2
///    pool when the capability registry shows `h2_tls=supported` and the
///    request is body-compat. Nonzero body-size limits are enforced in-path
///    (issue #3622) and no longer force reqwest. This fixture still zeros the
///    limits so the ownership assertion is independent of size-limit adapters —
///    same contract as `bodyless_direct_h2_sse_response_is_governed`.
///
/// 2. **Pooled probe / warmup connections**: capability probing and pool
///    warmup dial this backend before the ownership GET. A one-shot script
///    closes those connections after its final step, so a later request that
///    reuses a pooled sender can 502. `repeat_script(true)` keeps every
///    accepted connection serving unbounded streams. Warmup is enabled so the
///    registry populates; the test still gates on `h2_tls=supported` before
///    firing the ownership GET.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_strips_spoofed_client_forwarded_when_regenerating() {
    let ca = TestCa::new("h2-forwarded-ownership").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", "2".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"ok"),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        // Opt into capability probing (registry gate below). Body limits are
        // zeroed so the ownership assertion is independent of size-limit
        // adapters — same contract as `bodyless_direct_h2_sse_response_is_governed`.
        // `repeat_script(true)` absorbs any warmup `HEAD /` on the same
        // connection without tearing it down.
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .env("FERRUM_ADD_FORWARDED_HEADER", "true")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");
    assert_eq!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("supported"),
        "precondition: direct-H2 ownership coverage requires h2_tls=supported; entry: {entry:#?}"
    );

    let response = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client")
        .get(harness.proxy_url("/api/ownership"))
        .header(reqwest::header::HOST, "example.com")
        .header("forwarded", "for=10.0.0.1;proto=https")
        .header("x-forwarded-for", "198.51.100.9")
        .header("x-real-ip", "8.8.8.8")
        .send()
        .await
        .expect("gateway response");
    let status = response.status();
    let body = response.text().await.expect("response body");
    if status != StatusCode::OK {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "direct-H2 ownership request must succeed; status={status} body={body}\n\
             --- registry: {entry:#?}\n--- logs ---\n{logs}"
        );
    }
    assert_eq!(
        body, "ok",
        "direct-H2 ownership path must reach the scripted backend"
    );

    let streams = backend.received_streams().await;
    let stream = streams
        .iter()
        .find(|s| s.method == "GET" && s.path == "/ownership")
        .unwrap_or_else(|| {
            panic!(
                "direct-H2 backend never received the ownership GET — path not exercised. \
                 streams={streams:#?}"
            )
        });
    let forwarded: Vec<&str> = stream
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("forwarded"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        forwarded,
        vec!["for=127.0.0.1;proto=http;host=example.com"],
        "direct-H2 path must emit exactly one gateway-owned Forwarded; got {forwarded:?} \
         (headers={:?})",
        stream.headers
    );
    assert!(
        forwarded.iter().all(|v| !v.contains("10.0.0.1")),
        "spoofed client Forwarded must not reach the direct-H2 backend: {forwarded:?}"
    );
    let xff: Vec<&str> = stream
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        xff,
        vec!["127.0.0.1"],
        "untrusted inbound XFF must not reach the direct-H2 backend; got {xff:?} \
         (headers={:?})",
        stream.headers
    );
    let real_ip: Vec<&str> = stream
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-real-ip"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert!(
        real_ip.is_empty(),
        "untrusted X-Real-IP must not reach the direct-H2 backend: {real_ip:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2954 — backend TLS SNI override must serve under default nonzero
// body-size limits (direct-H2 in-path enforcement), not 502 all traffic.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_backend_tls_sni_serves_under_default_body_limits() {
    let ca = TestCa::new("h2-sni-default-limits").expect("ca");
    // Cert SAN is other.test — dial host is connect.example.com, so verification
    // only succeeds when the gateway presents backend_tls_sni=other.test.
    let (cert, key) = ca.wrong_san().expect("leaf");
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let ca_path = temp_dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca.cert_pem).expect("write CA");

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", "2".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"ok"),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = serde_yaml::to_string(&json!({
        "version": "1",
        "proxies": [{
            "id": "sni-proxy",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "connect.example.com",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "upstream_id": "sni-upstream",
            "pool_enable_http2": true,
            "dns_override": "127.0.0.1",
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
        }],
        "upstreams": [{
            "id": "sni-upstream",
            "name": "SNI upstream",
            "algorithm": "round_robin",
            "targets": [{
                "host": "connect.example.com",
                "port": backend_port,
                "weight": 1
            }],
            "backend_tls_sni": "other.test",
            "backend_tls_verify_server_cert": true,
            "backend_tls_server_ca_cert_path": ca_path.display().to_string(),
        }],
        "consumers": [],
        "plugin_configs": [],
    }))
    .expect("yaml");

    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        // Intentionally leave FERRUM_MAX_*_BODY_SIZE_BYTES at defaults
        // (response default 10 MiB). Pre-fix this combination 502'd every
        // request with backend_tls_sni_requires_direct_h2.
        .pool_warmup_enabled(true)
        .spawn()
        .await
        .expect("spawn gateway");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let response = client
        .get(&format!("{}/api/sni", harness.proxy_base_url()))
        .await
        .expect("SNI override must serve under default body limits");
    let body = String::from_utf8_lossy(&response.body_bytes);
    assert_eq!(
        response.status,
        StatusCode::OK,
        "expected 200 via direct-H2 SNI under default body limits; body={body}"
    );
    assert_eq!(body, "ok");
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #3622 — ordinary direct-H2 under nonzero body limits: in-path 413/502
// with the same ErrorClass / connection_error contracts as the reqwest path.
// ────────────────────────────────────────────────────────────────────────────

/// Declared Content-Length over the request limit must 413 before dial on
/// ordinary (non-SNI) direct-H2 — the backend must not see a new stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_rejects_oversized_declared_request_under_nonzero_limits() {
    let ca = TestCa::new("h2-req-limit-cl").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", "2".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"ok"),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        // Tiny positive limits: must still prefer direct-H2 (issue #3622).
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "64")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "10485760")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");
    assert_eq!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("supported"),
        "precondition: direct-H2 requires h2_tls=supported; entry: {entry:#?}"
    );

    let streams_before = backend.received_stream_count();
    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let response = client
        .as_reqwest()
        .post(format!("{}/api/upload", harness.proxy_base_url()))
        .body(vec![b'x'; 128])
        .send()
        .await
        .expect("oversized declared body must surface a gateway response");
    // Capture the status before `text()` consumes the response.
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "expected 413 via direct-H2 in-path request limit; body={body}"
    );
    assert!(
        body.contains("Request body exceeds maximum size"),
        "unexpected 413 body: {body}"
    );
    assert_eq!(
        backend.received_stream_count(),
        streams_before,
        "declared Content-Length overrun must reject before dial/admission \
         so the H2-only backend never sees the oversized request"
    );
}

/// Unknown-length (no Content-Length) upload past the limit must 413
/// frame-by-frame on ordinary direct-H2 via SizeLimitedIncoming.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_rejects_streaming_oversized_request_under_nonzero_limits() {
    let ca = TestCa::new("h2-req-limit-stream").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", "2".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"ok"),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "64")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "10485760")
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    // Stream frames without Content-Length so the gateway cannot fast-path
    // reject and must enforce via SizeLimitedIncoming on the H2 sender.
    let chunks = vec![
        Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 32])),
        Ok(Bytes::from(vec![b'b'; 32])),
        Ok(Bytes::from(vec![b'c'; 32])),
    ];
    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let send = client
        .as_reqwest()
        .post(format!("{}/api/upload", harness.proxy_base_url()))
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(
            chunks,
        )))
        .send()
        .await;

    match send {
        Ok(response) => {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "expected 413 from frame-by-frame direct-H2 limit; body={body}"
            );
            assert!(
                body.contains("Request body exceeds maximum size"),
                "unexpected 413 body: {body}"
            );
        }
        // Under HTTP/2 full-duplex a mid-stream size abort can also reset the
        // client stream before headers arrive — that is an equally valid
        // fail-closed outcome for an unknown-length overrun.
        Err(err) => {
            assert!(
                err.is_body() || err.is_request() || err.is_connect(),
                "streaming overrun must fail closed (413 or stream reset), got: {err:?}"
            );
        }
    }
}

/// Issue #6022: a non-gRPC upload relayed through the direct-H2 pool whose
/// client resets it with `RST_STREAM(NO_ERROR)` must reach the backend as a
/// reset, never as a complete request, on both the unlimited passthrough arm
/// and the size-limited arm. An explicit client CANCEL is reset the same way.
///
/// `write_timeout_ms > 0` additionally installs the consumer-armed upload pump
/// on the size-limited arm, proving the pump forwards the frontend body's
/// `require_end_stream` gate. With `0` the body is polled in place and no pump
/// exists.
///
/// The backend answers before the upload ends. A client reset that arrived
/// earlier would cancel the gateway's pending backend send, which resets the
/// backend stream on its own; after the backend answered, only the relayed
/// upload itself can carry the client's reset to the backend.
async fn direct_h2_client_reset_reaches_backend_as_reset(
    size_limited: bool,
    write_timeout_ms: u64,
) {
    const CANCEL: u32 = 0x8;
    let ca = TestCa::new("h2-upload-client-reset").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::ReadRequestData)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H2Step::ExpectRequestReset(Duration::from_secs(10)))
        .spawn()
        .expect("spawn backend");

    // With write_timeout_ms == 0 there is no write watermark, so no upload
    // pump: the direct-H2 request body polls the frontend body in place. A
    // non-zero value installs the pump and forwards `require_end_stream` into
    // it on the size-limited arm.
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
            "backend_write_timeout_ms": write_timeout_ms,
        }),
    );
    let max_request_body_bytes = if size_limited { "1048576" } else { "0" };
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", max_request_body_bytes)
        .spawn()
        .await
        .expect("spawn gateway");
    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("h2c socket");
    let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
    let driver = tokio::spawn(connection);
    let resets = [h2::Reason::NO_ERROR, h2::Reason::CANCEL];
    for (index, reason) in resets.into_iter().enumerate() {
        let mut client = client.clone().ready().await.expect("client ready");
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost:{port}/api/upload"))
            .header("content-type", "application/octet-stream")
            .body(())
            .expect("request");
        let (response, mut upload) = client.send_request(request, false).expect("open upload");
        upload
            .send_data(Bytes::from_static(b"partial upload"), false)
            .expect("initial DATA");
        if size_limited {
            // The size-limited arm withholds the early response until the
            // upload ends, so wait for the backend to have read the DATA it
            // answers right after.
            let deadline = Instant::now() + Duration::from_secs(10);
            while backend
                .received_streams()
                .await
                .get(index)
                .is_none_or(|stream| stream.body.is_empty())
            {
                assert!(
                    Instant::now() < deadline,
                    "the backend never read the relayed DATA"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            upload.send_reset(reason);
            drop(response);
        } else {
            let response = tokio::time::timeout(Duration::from_secs(10), response)
                .await
                .expect("early response timeout")
                .expect("early response");
            assert_eq!(response.status(), 200);
            upload.send_reset(reason);
            drop(response);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while backend.request_reset_codes().len() <= index {
            let errors = backend.step_errors().await;
            assert!(
                !errors
                    .iter()
                    .any(|error| error.contains("request body ended without a reset")),
                "a client {reason:?} reset reached the backend as END_STREAM: {errors:?}"
            );
            assert!(
                Instant::now() < deadline,
                "the backend never saw the client {reason:?} reset: {errors:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            backend.request_reset_codes()[index],
            CANCEL,
            "the client {reason:?} reset must reach the backend as RST_STREAM(CANCEL)"
        );
    }
    driver.abort();
    let _ = driver.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_passthrough_client_reset_reaches_backend_as_reset() {
    direct_h2_client_reset_reaches_backend_as_reset(false, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_size_limited_client_reset_reaches_backend_as_reset() {
    direct_h2_client_reset_reaches_backend_as_reset(true, 0).await;
}

/// The size-limited arm with a live `backend_write_timeout_ms`, so the upload
/// pump is installed and must forward the body's `require_end_stream` gate. A
/// client NO_ERROR or CANCEL reset still reaches the backend as CANCEL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_size_limited_upload_pump_client_reset_reaches_backend_as_reset() {
    direct_h2_client_reset_reaches_backend_as_reset(true, 5_000).await;
}

/// Declared backend Content-Length over the response limit must 502 on
/// ordinary direct-H2 with ResponseBodyTooLarge semantics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_rejects_oversized_declared_response_under_nonzero_limits() {
    let ca = TestCa::new("h2-resp-limit-cl").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let oversized = Bytes::from(vec![b'z'; 128]);
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/octet-stream".into()),
            ("content-length", oversized.len().to_string()),
        ]))
        .step(H2Step::RespondData {
            data: oversized,
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
            // Buffer mode so the declared-CL fast path rejects with JSON 502
            // before any body bytes are committed downstream.
            "response_body_mode": "buffer",
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "10485760")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "64")
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let response = client
        .get(&format!("{}/api/big", harness.proxy_base_url()))
        .await
        .expect("oversized response must surface a gateway 502");
    let body = String::from_utf8_lossy(&response.body_bytes);
    assert_eq!(
        response.status,
        StatusCode::BAD_GATEWAY,
        "expected 502 via direct-H2 in-path response limit; body={body}"
    );
    assert!(
        body.contains("Backend response body exceeds maximum size"),
        "unexpected 502 body: {body}"
    );
}

fn assert_timeout_envelope(elapsed: Duration, timeout_ms: u64) {
    let expected = Duration::from_millis(timeout_ms);
    let floor = expected.saturating_sub(Duration::from_millis(200));
    let ceiling = expected + Duration::from_millis(1500);
    assert!(
        elapsed >= floor,
        "timed out too fast: {elapsed:?} < floor {floor:?} (timeout was {timeout_ms}ms)"
    );
    assert!(
        elapsed <= ceiling,
        "timed out too slowly: {elapsed:?} > ceiling {ceiling:?} (timeout was {timeout_ms}ms)"
    );
}

fn has_read_write_timeout_class(logs: &str) -> bool {
    logs.contains("\"body_error_class\":\"read_write_timeout\"")
        || logs.contains("\\\"body_error_class\\\":\\\"read_write_timeout\\\"")
        || logs.contains("\"error_class\":\"read_write_timeout\"")
        || logs.contains("\\\"error_class\\\":\\\"read_write_timeout\\\"")
}

fn http_timeout_access_log_yaml(
    port: u16,
    read_timeout_ms: u64,
    write_timeout_ms: u64,
    extra: Value,
) -> String {
    let mut proxy = json!({
        "id": "scripted",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": read_timeout_ms,
        "backend_write_timeout_ms": write_timeout_ms,
    });
    if let (Some(proxy_obj), Some(extra_obj)) = (proxy.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            proxy_obj.insert(k.clone(), v.clone());
        }
    }
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "access-log",
            "plugin_name": "stdout_logging",
            "config": {},
            "scope": "global",
            "enabled": true,
        }],
    }))
}

const H2_UPLOAD_STALL_BYTES: usize = 8 * 1024 * 1024;
const H2_SSE_FIRST_EVENT: &[u8] = b"data: hello\r\n\n";
// Pin the listener before accept so the backend cannot autotune a large receive
// window. The upload remains larger than ordinary sender buffers, guaranteeing
// that a backend which never reads eventually backpressures the upload pump.
const BACKEND_RECEIVE_BUFFER_BYTES: usize = 1024;

// #4055 H2 frontend → reqwest (H1 backend that never reads).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_reqwest_backend_write_timeout_maps_to_504() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .receive_buffer_size(BACKEND_RECEIVE_BUFFER_BYTES)
        .step(TcpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let write_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(backend_port, 8_000, write_timeout_ms, Value::Null);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/twrite", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        .body(vec![b'x'; H2_UPLOAD_STALL_BYTES])
        .send()
        .await
        .expect("gateway returns a response");
    let elapsed = started.elapsed();
    let status = resp.status();
    let gateway_error = resp
        .headers()
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.text().await.expect("body");

    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "H2/reqwest write timeout must be 504, got {status} body={body}"
    );
    assert_eq!(gateway_error.as_deref(), Some("backend_timeout"));
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "write timeout must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4411: h2c frontend → the bundled HTTP client's HTTP/1.1 backend. 2 MiB with
// no receive-window pin, so the upload pump reaches a clean EOS and only the
// post-EOS send-queue drain bound can produce the 504. That bound reaches this
// path only through vendored reqwest patch 004
// (`docs/upstream-reqwest-patches/004-connection-established-fd/`).
const H2_KERNEL_ABSORB_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_reqwest_kernel_absorb_write_timeout_maps_to_504() {
    if !ferrum_edge::_test_support::send_queue_probe_supported() {
        // No send-queue query on this target; `backend_read_timeout_ms` is the
        // only bound, as documented next to `backend_write_timeout_ms`.
        return;
    }
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .step(TcpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let write_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(backend_port, 8_000, write_timeout_ms, Value::Null);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/twrite", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        .header("expect", "")
        .body(vec![b'x'; H2_KERNEL_ABSORB_UPLOAD_BYTES])
        .send()
        .await
        .expect("gateway returns a response");
    let elapsed = started.elapsed();
    let status = resp.status();
    let gateway_error = resp
        .headers()
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.text().await.expect("body");

    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "h2c kernel-absorbed never-read POST must be 504, got {status} body={body}"
    );
    assert_eq!(gateway_error.as_deref(), Some("backend_timeout"));
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "write timeout must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #5588: the fully streamed native-gRPC upload with no authorization lifetime
// is bounded by hyper's HTTP/2 pipe (vendored hyper patch 004) instead of the
// gateway upload pump. A backend with a 1-byte window that never reads must
// end the RPC at `backend_write_timeout_ms` with DEADLINE_EXCEEDED, well
// before the much longer read timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_streaming_backend_write_timeout_maps_to_deadline_exceeded() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::ExpectRequestReset(Duration::from_secs(10)))
        .spawn()
        .expect("spawn backend");

    let write_timeout_ms: u64 = 800;
    let yaml = grpc_file_config(
        backend_port,
        json!({
            "backend_read_timeout_ms": 8_000,
            "backend_write_timeout_ms": write_timeout_ms,
        }),
    );
    let harness = spawn_grpc_harness(yaml).await;
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let started = Instant::now();
    let response = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from(vec![b'x'; 64 * 1024]))
        .await
        .expect("gateway returns a gRPC response");
    let elapsed = started.elapsed();

    assert_eq!(
        response.grpc_status(),
        Some(4),
        "a backend that stops reading the upload must end the RPC with DEADLINE_EXCEEDED"
    );
    assert_timeout_envelope(elapsed, write_timeout_ms);
    // The bound fired inside hyper's pipe, not in the upload pump: only that
    // path tags its warning `write_bound=h2_pipe`.
    let fired_in_pipe = |logs: &str| {
        logs.lines().any(|line| {
            line.contains("gRPC backend write watermark expired before response headers")
                && line.contains("h2_pipe")
        })
    };
    let logs = harness
        .wait_for_log_contains(fired_in_pipe, Duration::from_secs(5))
        .await;
    assert!(
        fired_in_pipe(&logs),
        "expected the h2_pipe write-timeout warning; elapsed={elapsed:?}, logs:\n{logs}"
    );
    assert_backend_saw_cancel_reset(&backend).await;
}

/// The backend saw the gateway reset the stalled request stream with
/// RST_STREAM(CANCEL), the reset hyper's pipe sends when the bound fires.
async fn assert_backend_saw_cancel_reset(backend: &ScriptedH2Backend) {
    const CANCEL: u32 = 0x8;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let codes = backend.request_reset_codes();
        if codes.contains(&CANCEL) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "backend never saw RST_STREAM(CANCEL) on the request stream; codes={codes:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// #5588: `backend_write_timeout_ms: 0` disables the bound. The same stalled
// gRPC upload is NOT cut at a write bound; it runs until the read timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_streaming_zero_write_timeout_is_not_cut() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    let _backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::StallWindowFor(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    let read_timeout_ms: u64 = 2_000;
    let yaml = grpc_file_config(
        backend_port,
        json!({
            "backend_read_timeout_ms": read_timeout_ms,
            "backend_write_timeout_ms": 0,
        }),
    );
    let harness = spawn_grpc_harness(yaml).await;
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("gateway port");
    let client = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));
    let started = Instant::now();
    let _ = client
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from(vec![b'x'; 64 * 1024]))
        .await
        .expect("gateway returns a gRPC response");
    let elapsed = started.elapsed();
    // Ended by the read timeout, not by any write bound.
    assert_timeout_envelope(elapsed, read_timeout_ms);
    // Give the log writer time to flush any write-bound warning.
    let logs = harness
        .wait_for_log_contains(
            |logs: &str| logs.contains("write watermark expired"),
            Duration::from_secs(1),
        )
        .await;
    assert!(
        !logs.contains("write watermark expired"),
        "a zero write timeout must not cut the upload; logs:\n{logs}"
    );
}

// #5588: with no request-size limit and no authorization lifetime the
// direct-H2 upload takes the passthrough arm, which has no pump. hyper's
// HTTP/2 pipe now enforces `backend_write_timeout_ms` there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_direct_passthrough_backend_write_timeout_maps_to_504() {
    let ca = TestCa::new("h2-passthrough-write-timeout").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::ExpectRequestReset(Duration::from_secs(10)))
        .spawn()
        .expect("spawn backend");

    let write_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(
        backend_port,
        8_000,
        write_timeout_ms,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        // No request-size limit: the direct-H2 upload takes the passthrough arm.
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/twrite", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        .body(vec![b'x'; H2_UPLOAD_STALL_BYTES])
        .send()
        .await
        .expect("gateway returns a response");
    let elapsed = started.elapsed();
    let status = resp.status();
    let gateway_error = resp
        .headers()
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.text().await.expect("body");

    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "direct-H2 passthrough write timeout must be 504, got {status} body={body}"
    );
    assert_eq!(gateway_error.as_deref(), Some("backend_timeout"));
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);
    let fired_in_pipe = |logs: &str| {
        logs.lines().any(|line| {
            line.contains("HTTP/2: backend stopped reading the request body")
                && line.contains("h2_pipe")
        })
    };
    let logs = harness
        .wait_for_log_contains(fired_in_pipe, Duration::from_secs(5))
        .await;
    assert!(
        fired_in_pipe(&logs),
        "expected the h2_pipe write-timeout warning; logs:\n{logs}"
    );
    assert_backend_saw_cancel_reset(&backend).await;
}

// #4055 direct-H2 pool: HTTPS backend with a 1-byte window that never reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_direct_backend_write_timeout_maps_to_504() {
    let ca = TestCa::new("h2-write-timeout").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::StallWindowFor(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    let write_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(
        backend_port,
        8_000,
        write_timeout_ms,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/twrite", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        .body(vec![b'x'; H2_UPLOAD_STALL_BYTES])
        .send()
        .await
        .expect("gateway returns a response");
    let elapsed = started.elapsed();
    let status = resp.status();
    let gateway_error = resp
        .headers()
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.text().await.expect("body");

    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "direct-H2 write timeout must be 504, got {status} body={body}"
    );
    assert_eq!(gateway_error.as_deref(), Some("backend_timeout"));
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);
}

// #4055 direct-H2 pool, EARLY response: the backend sends response HEADERS
// before it drains the upload, then stalls reading the request body. The
// upload-completion gate must surface the pump's write-watermark expiry as a
// deterministic 504 `read_write_timeout` — the backend response was never
// committed — rather than the 502 `protocol_error` an indeterminate size
// outcome would produce.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_direct_early_response_write_stall_maps_to_504_not_502() {
    let ca = TestCa::new("h2-early-response-write-stall").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let settings = ConnectionSettings {
        initial_window_size: Some(1),
        initial_connection_window_size: Some(1),
        max_concurrent_streams: Some(16),
    };
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .with_settings(settings)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        // Response headers land while the upload is still open; `StallWindowFor`
        // then keeps the 1-byte window closed so the backend reads no further
        // DATA and the gateway's write watermark fires.
        .step(H2Step::RespondHeaders(vec![(":status", "200".into())]))
        .step(H2Step::StallWindowFor(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    let write_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(
        backend_port,
        8_000,
        write_timeout_ms,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/twrite", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        .body(vec![b'x'; H2_UPLOAD_STALL_BYTES])
        .send()
        .await
        .expect("gateway returns a response");
    let elapsed = started.elapsed();
    let status = resp.status();
    let gateway_error = resp
        .headers()
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.text().await.expect("body");

    assert_eq!(
        status,
        StatusCode::GATEWAY_TIMEOUT,
        "early-response direct-H2 write stall must be 504, got {status} body={body}"
    );
    assert_eq!(gateway_error.as_deref(), Some("backend_timeout"));
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "early-response write stall must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4057 H2 frontend → reqwest streaming body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_reqwest_sse_stall_after_first_event_classifies_read_write_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "text/event-stream".into(),
        })
        .step(HttpStep::RespondBodyChunk(H2_SSE_FIRST_EVENT.to_vec()))
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(backend_port, read_timeout_ms, 5_000, Value::Null);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let resp = client
        .as_reqwest()
        .get(format!("{}/api/ssestall", harness.proxy_base_url()))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("headers");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), reqwest::Version::HTTP_2);
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE event bounded")
        .expect("first SSE event present")
        .expect("first SSE event readable");
    assert!(
        first
            .windows(b"data: hello".len())
            .any(|w| w == b"data: hello"),
        "first event missing from {first:?}"
    );

    let stall_started = Instant::now();
    let rest = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(item) = stream.next().await {
            item?;
        }
        Ok::<(), reqwest::Error>(())
    })
    .await;
    let stall_elapsed = stall_started.elapsed();
    match rest {
        Ok(Ok(())) => panic!("H2 SSE stall closed cleanly; stall_elapsed={stall_elapsed:?}"),
        Ok(Err(_)) | Err(_) => {
            assert_timeout_envelope(stall_elapsed, read_timeout_ms);
        }
    }

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "H2 SSE stall must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4057 direct-H2 streaming body after HEADERS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_direct_sse_stall_after_first_event_classifies_read_write_timeout() {
    let ca = TestCa::new("h2-sse-stall").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/event-stream".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(H2_SSE_FIRST_EVENT),
            end_stream: false,
        })
        .step(H2Step::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn backend");

    let read_timeout_ms: u64 = 800;
    let yaml = http_timeout_access_log_yaml(
        backend_port,
        read_timeout_ms,
        5_000,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let resp = client
        .as_reqwest()
        .get(format!("{}/api/ssestall", harness.proxy_base_url()))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("headers");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE event bounded")
        .expect("first SSE event present")
        .expect("first SSE event readable");
    assert!(
        first
            .windows(b"data: hello".len())
            .any(|w| w == b"data: hello"),
        "first event missing from {first:?}"
    );

    let stall_started = Instant::now();
    let rest = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(item) = stream.next().await {
            item?;
        }
        Ok::<(), reqwest::Error>(())
    })
    .await;
    let stall_elapsed = stall_started.elapsed();
    match rest {
        Ok(Ok(())) => panic!("direct-H2 SSE stall closed cleanly; stall_elapsed={stall_elapsed:?}"),
        Ok(Err(_)) | Err(_) => {
            assert_timeout_envelope(stall_elapsed, read_timeout_ms);
        }
    }

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "direct-H2 SSE stall must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4074 (finding H1): direct-H2 with request-size limits DISABLED and no
// authenticated principal takes the arm that installs NO upload-completion
// gate, so `proxy_to_backend_http2` returns the instant response headers
// arrive. Arming cancel-on-drop on that arm cancelled the still-live upload
// when the dispatcher's join handle dropped, which errored the transport body
// and reset a healthy full-duplex exchange. The backend here answers early,
// keeps the response open, THEN drains the rest of the upload — so the
// response can only complete if the upload survived the dispatcher's return.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_early_response_survives_an_unlimited_unauthenticated_upload() {
    direct_h2_early_response_upload(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_response_before_request_data_survives_upload() {
    direct_h2_early_response_upload(false).await;
}

async fn direct_h2_early_response_upload(read_request_data_before_response: bool) {
    // Larger than the backend's default 65,535-byte stream window, so the
    // upload is provably unfinished when the response head arrives.
    const UPLOAD_LEN: usize = 2 * 1024 * 1024;
    let ca = TestCa::new("h2-early-response-upload").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let mut backend_builder =
        ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
            .expect("h2 tls backend")
            .step(H2Step::ExpectHeaders(MatchHeaders::any()));
    if read_request_data_before_response {
        // One DATA frame proves the upload started; the rest is still in
        // flight when the response head goes out.
        backend_builder = backend_builder.step(H2Step::ReadRequestData);
    }
    let backend = backend_builder
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"early"),
            end_stream: false,
        })
        // Only reachable if the gateway is still writing the client upload
        // after `proxy_to_backend_http2` returned.
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondData {
            data: Bytes::from_static(b"tail"),
            end_stream: true,
        })
        .spawn()
        .expect("spawn backend");

    // 30s: the shipped `backend_write_timeout_ms` default, so this proves the
    // default configuration, not a special one.
    let yaml = http_timeout_access_log_yaml(
        backend_port,
        30_000,
        30_000,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("RUST_LOG", "info")
        // Unlimited request bodies: this is what disables the upload-completion
        // gate and selects the arm under test. No consumer/auth is configured,
        // so no authorization lifetime is armed either.
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .pool_warmup_enabled(true)
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    let client = Http2Client::h2c_prior_knowledge().expect("h2c client");
    let upload = vec![b'x'; UPLOAD_LEN];
    let resp = client
        .as_reqwest()
        .post(format!("{}/api/early", harness.proxy_base_url()))
        .header("content-type", "application/octet-stream")
        // Bound the whole exchange, body included, so a hang fails here rather
        // than running to the job timeout.
        .timeout(Duration::from_secs(30))
        .body(upload)
        .send()
        .await
        .expect("gateway returns a response");
    let status = resp.status();
    let body = resp.text().await.expect("response body");

    assert_eq!(status, StatusCode::OK, "unexpected status; body={body}");
    assert_eq!(
        body, "earlytail",
        "the early response must complete: a truncated body means the \
         dispatcher cancelled the still-live upload on return"
    );
    let streams = backend.received_streams().await;
    assert_eq!(streams.len(), 1, "the exchange must use one backend stream");
    assert_eq!(
        streams[0].body.len(),
        UPLOAD_LEN,
        "the backend must receive the whole upload after the early response"
    );
    backend.assert_no_step_errors().await;
}

/// gRPC pool shards per backend host in the affinity tests.
const AFFINITY_SHARDS: usize = 4;

/// One empty native-gRPC call on `client`, returning the backend connection
/// that served it.
async fn grpc_affinity_probe(
    client: &mut h2::client::SendRequest<Bytes>,
    port: u16,
    scheme: &str,
    authorization: Option<&str>,
) -> http::HeaderValue {
    *client = client.clone().ready().await.expect("probe ready");
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("{scheme}://localhost:{port}/api/affinity"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    let request = request.body(()).expect("probe request");
    let (response, _) = client.send_request(request, true).expect("empty probe");
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("probe timeout")
        .expect("probe response");
    assert_eq!(response.headers()["grpc-status"], "0");
    let backend = response.headers()["x-backend-connection"].clone();
    let mut body = response.into_body();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("probe body timeout")
            .is_none()
    );
    backend
}

/// Warm one HTTP/2 frontend connection per pool shard until each serves its
/// calls from its own shard, and return the first connection's backend
/// connection.
///
/// File mode's startup capability probe may already own a random shard, so a
/// connection's first call can borrow that connection while its own shard is
/// created in the background. The connections take one affinity slot each on
/// their first calls, so they cover every shard. A call whose shard is not
/// pooled yet borrows a ready sibling, and the sibling's own connection then
/// reports the same backend connection, unless it was called earlier in the
/// round, before its shard existed (the first connection called can only
/// borrow from a later one). One sequential round that reports a distinct
/// backend connection per frontend connection therefore proves no call
/// borrowed.
async fn warm_grpc_affinity_shards(
    clients: &mut [h2::client::SendRequest<Bytes>],
    port: u16,
    scheme: &str,
    authorization: Option<&str>,
) -> http::HeaderValue {
    assert_eq!(clients.len(), AFFINITY_SHARDS);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut backends = Vec::with_capacity(clients.len());
            for client in clients.iter_mut() {
                backends.push(grpc_affinity_probe(client, port, scheme, authorization).await);
            }
            let distinct = backends
                .iter()
                .enumerate()
                .all(|(index, backend)| !backends[..index].contains(backend));
            if distinct {
                return backends.swap_remove(0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("every frontend connection's own shard is pooled")
}

const GRPC_EARLY_RESPONSE_JWT_SECRET: &str = "grpc-affinity-auth-lifetime-hmac-secret-2026";

/// File-mode config for the raw gRPC early-response backends. Unlimited write
/// time keeps the unauthenticated upload on hyper's own pipe; `authenticated`
/// adds a JWT consumer, which arms the upload's authorization lifetime.
fn grpc_early_response_yaml(backend_port: u16, authenticated: bool) -> String {
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_write_timeout_ms": 0,
            "backend_read_timeout_ms": 30_000,
        }),
    );
    if !authenticated {
        return yaml;
    }
    let mut config: Value = serde_yaml::from_str(&yaml).expect("affinity config");
    config["proxies"][0]["plugins"] = json!([{
        "plugin_config_id": "affinity-auth-lifetime-jwt"
    }]);
    config["consumers"] = json!([{
        "id": "affinity-consumer",
        "username": "affinity-consumer",
        "credentials": {"jwt": [{"secret": GRPC_EARLY_RESPONSE_JWT_SECRET}]},
    }]);
    config["plugin_configs"] = json!([{
        "id": "affinity-auth-lifetime-jwt",
        "plugin_name": "jwt_auth",
        "scope": "proxy",
        "proxy_id": "scripted",
        "enabled": true,
        "config": {
            "token_lookup": "header:Authorization",
            "consumer_claim_field": "sub",
        },
    }]);
    to_file_mode_yaml(&config)
}

/// Bearer token for the consumer that [`grpc_early_response_yaml`] configures.
fn grpc_early_response_authorization() -> String {
    let now = UtcTimestamp::now().unix_timestamp();
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &json!({"sub": "affinity-consumer", "iat": now, "exp": now + 600}),
        &jsonwebtoken::EncodingKey::from_secret(GRPC_EARLY_RESPONSE_JWT_SECRET.as_bytes()).unwrap(),
    )
    .expect("consumer JWT with active authorization lifetime");
    format!("Bearer {token}")
}

// A raw backend keeps the receive half alive after sending a Trailers-Only
// response. Raw frontend send handles likewise keep each upload open, so
// sequentially draining responses cannot disguise concurrent backend streams.
async fn grpc_early_response_upload_affinity(tls_frontend: bool, authenticated: bool) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;

    let reservation = reserve_port().await.expect("backend port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    let accepted = Arc::new(AtomicUsize::new(0));
    let task_accepted = Arc::clone(&accepted);
    let (ended_tx, mut ended_rx) = tokio::sync::mpsc::unbounded_channel();
    let backend = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let id = task_accepted.fetch_add(1, Ordering::Relaxed);
            let ended_tx = ended_tx.clone();
            connections.spawn(async move {
                let mut connection = h2::server::handshake(socket).await.expect("backend h2");
                let mut uploads = tokio::task::JoinSet::new();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let upload_id = request
                        .headers()
                        .get("x-upload-id")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<usize>().ok());
                    if authenticated && upload_id.is_some() {
                        assert_eq!(
                            request.headers()["x-consumer-username"],
                            "affinity-consumer"
                        );
                    }
                    let ended_tx = ended_tx.clone();
                    uploads.spawn(async move {
                        let mut body = request.into_body();
                        let mut received = Vec::new();
                        if upload_id.is_some_and(|upload_id| upload_id != 82) {
                            // Prove the initial message reached the backend before
                            // answering. The frontend keeps the upload open until
                            // it has drained this terminal response. The H1
                            // chunked case (82) sends its complete body up front.
                            while received.len() < 6 {
                                let data = body
                                    .data()
                                    .await
                                    .expect("initial upload DATA")
                                    .expect("initial upload DATA result");
                                received.extend_from_slice(&data);
                                body.flow_control()
                                    .release_capacity(data.len())
                                    .expect("release initial upload credit");
                            }
                            assert_eq!(received, [0, 0, 0, 0, 1, b'x']);
                            assert!(!body.is_end_stream(), "upload remains open at response");
                        }
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .header("x-backend-connection", id.to_string())
                            .body(())
                            .expect("early terminal response");
                        respond.send_response(response, true).expect("respond");
                        let mut reset = None;
                        while let Some(data) = body.data().await {
                            match data {
                                Ok(data) => {
                                    received.extend_from_slice(&data);
                                    body.flow_control()
                                        .release_capacity(data.len())
                                        .expect("release upload credit");
                                }
                                Err(error) => {
                                    assert!(error.is_reset(), "unexpected upload error: {error}");
                                    reset = error.reason();
                                    assert_eq!(
                                        reset,
                                        Some(h2::Reason::CANCEL),
                                        "upload {upload_id:?} preserves frontend cancellation"
                                    );
                                    break;
                                }
                            }
                        }
                        if let Some(upload_id) = upload_id {
                            if reset.is_some() {
                                assert_eq!(
                                    received,
                                    [0, 0, 0, 0, 1, b'x'],
                                    "a reset upload forwards no further DATA"
                                );
                                assert!(!body.is_end_stream(), "reset must not become END_STREAM");
                                let error = body
                                    .data()
                                    .await
                                    .expect("reset remains a DATA error")
                                    .expect_err("no DATA or clean EOF after reset");
                                assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
                                let error = body
                                    .trailers()
                                    .await
                                    .expect_err("no terminal trailers after reset");
                                assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
                            } else {
                                let trailers = body.trailers().await.expect("upload trailers");
                                if upload_id % 4 == 0 {
                                    let trailers = trailers.expect("native request trailers");
                                    assert_eq!(trailers["x-client-trailer"], "end");
                                    assert_eq!(trailers.len(), 1, "one terminal metadata block");
                                    assert_eq!(received, [0, 0, 0, 0, 1, b'x']);
                                } else {
                                    assert!(trailers.is_none(), "DATA EOF has no trailers");
                                    if upload_id % 8 == 6 {
                                        assert_eq!(received, [0, 0, 0, 0, 1, b'x']);
                                    } else {
                                        assert_eq!(
                                            received,
                                            [0, 0, 0, 0, 1, b'x', 0, 0, 0, 0, 1, b'y']
                                        );
                                    }
                                }
                                assert!(body.is_end_stream(), "backend received END_STREAM");
                            }
                            ended_tx
                                .send((upload_id, reset))
                                .expect("report upload termination");
                        }
                    });
                }
            });
        }
    });
    let yaml = grpc_early_response_yaml(backend_port, authenticated);
    let scratch = tempfile::tempdir().expect("frontend certificates");
    let ca = TestCa::new("affinity-frontend").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let cert_path = scratch.path().join("frontend.crt");
    let key_path = scratch.path().join("frontend.key");
    std::fs::write(&cert_path, cert).expect("write cert");
    std::fs::write(&key_path, key).expect("write key");
    let mut builder = GatewayHarness::builder().file_config(yaml).env(
        "FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST",
        AFFINITY_SHARDS.to_string(),
    );
    let tls_port = if tls_frontend {
        let reservation = reserve_port().await.expect("frontend TLS port");
        let port = reservation.drop_and_take_port();
        builder = builder
            .env("FERRUM_PROXY_HTTPS_PORT", port.to_string())
            .env("FERRUM_FRONTEND_TLS_CERT_PATH", cert_path.to_string_lossy())
            .env("FERRUM_FRONTEND_TLS_KEY_PATH", key_path.to_string_lossy());
        Some(port)
    } else {
        None
    };
    let harness = builder.spawn().await.expect("gateway");
    let authorization = authenticated.then(grpc_early_response_authorization);
    if let Some(port) = tls_port {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()) {
            roots.add(cert.expect("CA certificate")).expect("root");
        }
        let provider = Arc::new(crate::ring_provider::provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let mut sockets = Vec::with_capacity(AFFINITY_SHARDS);
        for _ in 0..AFFINITY_SHARDS {
            let socket = TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("TLS socket");
            let name = rustls::pki_types::ServerName::try_from("localhost").expect("SNI");
            let socket = connector
                .connect(name, socket)
                .await
                .expect("TLS handshake");
            assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            sockets.push(socket);
        }
        exercise_grpc_retained_uploads(
            sockets,
            port,
            "https",
            authorization.as_deref(),
            &mut ended_rx,
        )
        .await;
    } else {
        let port = reqwest::Url::parse(harness.proxy_base_url())
            .expect("frontend URL")
            .port()
            .expect("frontend port");
        let mut sockets = Vec::with_capacity(AFFINITY_SHARDS);
        for _ in 0..AFFINITY_SHARDS {
            let socket = TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("h2c socket");
            sockets.push(socket);
        }
        exercise_grpc_retained_uploads(
            sockets,
            port,
            "http",
            authorization.as_deref(),
            &mut ended_rx,
        )
        .await;
    }
    // H1 chunked EOF need not set Incoming::is_end_stream(). Exercise the
    // same bare/pumped native-gRPC source without applying the H2 reset rule.
    exercise_grpc_chunked_upload(&harness, authorization.as_deref(), &mut ended_rx).await;
    if authenticated {
        let metrics = harness
            .get_admin_json("/metrics/runtime")
            .await
            .expect("authorization metrics");
        assert_eq!(
            metrics["authorization_lifetime"]["credential_expired"]["grpc"].as_u64(),
            Some(0),
            "the upload resets must not count as authorization expiry"
        );
    }
    assert!(
        accepted.load(Ordering::Relaxed) >= 1,
        "the uploads reached the backend"
    );
    drop(harness);
    backend.abort();
    let _ = backend.await;
}

async fn exercise_grpc_retained_uploads<T>(
    sockets: Vec<T>,
    port: u16,
    scheme: &str,
    authorization: Option<&str>,
    ended: &mut tokio::sync::mpsc::UnboundedReceiver<(usize, Option<h2::Reason>)>,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    const UPLOADS: usize = 40;
    let mut clients = Vec::with_capacity(sockets.len());
    let mut drivers = Vec::with_capacity(sockets.len());
    for socket in sockets {
        let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
        clients.push(client);
        drivers.push(tokio::spawn(connection));
    }
    // The uploads run on the first connection, once it is known to call its
    // own shard; the other connections only fill the remaining shards.
    let preferred = warm_grpc_affinity_shards(&mut clients, port, scheme, authorization).await;
    let mut client = clients[0].clone();
    let mut seen = [false; UPLOADS * 2];
    // Repeat the saturation and release on the SAME frontend connection. A
    // leaked or duplicate affinity release must not shift the spill threshold
    // or prevent the second wave from reusing its original preferred backend.
    for wave in 0..2 {
        let mut uploads = Vec::new();
        let mut backend_ids = Vec::new();
        for index in 0..UPLOADS {
            client = client.ready().await.expect("client ready");
            let mut request = http::Request::builder()
                .method("POST")
                .uri(format!("{scheme}://localhost:{port}/api/affinity"))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("x-upload-id", (wave * UPLOADS + index).to_string());
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            let request = request.body(()).expect("request");
            let (response, mut upload) = client.send_request(request, false).expect("open upload");
            upload
                .send_data(Bytes::from_static(&[0, 0, 0, 0, 1, b'x']), false)
                .expect("initial DATA");
            let response = tokio::time::timeout(Duration::from_secs(5), response)
                .await
                .expect("early response timeout")
                .expect("early response");
            assert_eq!(response.headers()["grpc-status"], "0");
            backend_ids.push(response.headers()["x-backend-connection"].clone());
            let mut body = response.into_body();
            assert!(body.data().await.is_none(), "terminal response has no DATA");
            drop(body);
            uploads.push(upload);
        }
        // A stream counts for affinity until its response terminates. Each
        // terminal response was drained, so the uploads it left open no longer
        // count and every call stays on the connection's own shard.
        assert!(
            backend_ids.iter().all(|id| *id == preferred),
            "uploads stop counting once their terminal responses end in wave {wave}"
        );
        assert!(
            ended.try_recv().is_err(),
            "none of the retained uploads ended yet, and prior uploads terminate once"
        );

        // Empty/nonempty DATA END_STREAM, terminal trailers, and frontend
        // CANCEL/NO_ERROR resets terminate the independent upload half. Require
        // actual backend CANCEL for each reset; accepting an arbitrary error would hide a
        // changed wire reason or a truncated clean upload.
        for (index, mut upload) in uploads.into_iter().enumerate() {
            if index % 4 == 0 {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-client-trailer", http::HeaderValue::from_static("end"));
                upload.send_trailers(trailers).expect("upload trailers");
            } else if index % 2 == 0 {
                let final_data = if index % 8 == 6 {
                    Bytes::new()
                } else {
                    Bytes::from_static(&[0, 0, 0, 0, 1, b'y'])
                };
                upload.send_data(final_data, true).expect("DATA END_STREAM");
            } else {
                let reason = if index % 4 == 1 {
                    h2::Reason::CANCEL
                } else {
                    h2::Reason::NO_ERROR
                };
                upload.send_reset(reason);
            }
        }
        for _ in 0..UPLOADS {
            let (index, reset) = tokio::time::timeout(Duration::from_secs(5), ended.recv())
                .await
                .expect("upload termination timeout")
                .expect("upload termination");
            assert_eq!(index / UPLOADS, wave, "termination belongs to this wave");
            assert!(!seen[index], "upload terminates once");
            seen[index] = true;
            let expected = (index % 2 != 0).then_some(h2::Reason::CANCEL);
            assert_eq!(reset, expected, "upload {index} reset versus clean EOF");
        }
        for _ in 0..16 {
            client = client.ready().await.expect("client ready after releases");
            let mut request = http::Request::builder()
                .method("POST")
                .uri(format!("{scheme}://localhost:{port}/api/affinity"))
                .header("content-type", "application/grpc")
                .header("te", "trailers");
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            let request = request.body(()).expect("probe request");
            let (response, _) = client.send_request(request, true).expect("finished upload");
            let response = tokio::time::timeout(Duration::from_secs(5), response)
                .await
                .expect("probe timeout")
                .expect("probe response");
            assert_eq!(response.headers()["grpc-status"], "0");
            assert_eq!(response.headers()["x-backend-connection"], preferred);
        }
    }
    assert!(seen.into_iter().all(|ended| ended));
    assert!(ended.try_recv().is_err(), "no duplicate upload terminals");
    for driver in drivers {
        driver.abort();
        let _ = driver.await;
    }
}

async fn exercise_grpc_chunked_upload(
    harness: &GatewayHarness,
    authorization: Option<&str>,
    ended: &mut tokio::sync::mpsc::UnboundedReceiver<(usize, Option<h2::Reason>)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("H1 socket");
    let mut head = format!(
        "POST /api/affinity HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Content-Type: application/grpc\r\nTransfer-Encoding: chunked\r\n\
         X-Upload-Id: 82\r\n"
    );
    if let Some(authorization) = authorization {
        head.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    head.push_str("\r\n");
    let mut request = head.into_bytes();
    request.extend_from_slice(
        b"6\r\n\x00\x00\x00\x00\x01x\r\n6\r\n\x00\x00\x00\x00\x01y\r\n0\r\n\r\n",
    );
    socket.write_all(&request).await.expect("chunked upload");
    let response_head = tokio::time::timeout(Duration::from_secs(5), async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 16 * 1024, "bounded response head");
            head.push(socket.read_u8().await.expect("response head byte"));
        }
        String::from_utf8(head).expect("response head text")
    })
    .await
    .expect("H1 response timeout");
    assert!(response_head.starts_with("HTTP/1.1 200"), "{response_head}");
    let terminal = tokio::time::timeout(Duration::from_secs(5), ended.recv())
        .await
        .expect("chunked upload completion timeout")
        .expect("chunked upload completion");
    assert_eq!(
        terminal,
        (82, None),
        "valid H1 EOF must not reset the backend"
    );
    assert!(ended.try_recv().is_err(), "H1 upload terminates once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_early_response_uploads_on_plaintext_frontend() {
    grpc_early_response_upload_affinity(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_early_response_uploads_on_tls_frontend() {
    grpc_early_response_upload_affinity(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_authenticated_early_response_uploads_on_plaintext_frontend() {
    grpc_early_response_upload_affinity(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_authenticated_early_response_uploads_on_tls_frontend() {
    grpc_early_response_upload_affinity(true, true).await;
}

// #6019 item 4: `grpc_early_response_upload_affinity` reads the initial
// message before its Trailers-Only answer. Here the backend answers on request
// HEADERS alone, and the client holds every DATA frame until it has the whole
// terminal response, so the response provably precedes any request DATA. The
// still-open upload must then reach the backend intact, and it must end only
// with what the client sent: END_STREAM after its one message, or the client's
// CANCEL with no DATA forwarded.
async fn grpc_trailers_only_response_before_request_data(authenticated: bool) {
    use tokio::net::TcpStream;

    const MESSAGE: [u8; 6] = [0, 0, 0, 0, 1, b'x'];
    let reservation = reserve_port().await.expect("backend port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    let (ended_tx, mut ended_rx) = tokio::sync::mpsc::unbounded_channel();
    let backend = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let ended_tx = ended_tx.clone();
            connections.spawn(async move {
                let mut connection = h2::server::handshake(socket).await.expect("backend h2");
                let mut uploads = tokio::task::JoinSet::new();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let upload_id = request
                        .headers()
                        .get("x-upload-id")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<usize>().ok());
                    if authenticated && upload_id.is_some() {
                        assert_eq!(
                            request.headers()["x-consumer-username"],
                            "affinity-consumer"
                        );
                    }
                    let ended_tx = ended_tx.clone();
                    uploads.spawn(async move {
                        let mut body = request.into_body();
                        if upload_id.is_some() {
                            assert!(!body.is_end_stream(), "upload open at response");
                        }
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header("grpc-status", "0")
                            .body(())
                            .expect("terminal response");
                        respond.send_response(response, true).expect("respond");
                        let mut received = Vec::new();
                        let mut reset = None;
                        while let Some(data) = body.data().await {
                            match data {
                                Ok(data) => {
                                    received.extend_from_slice(&data);
                                    body.flow_control()
                                        .release_capacity(data.len())
                                        .expect("release upload credit");
                                }
                                Err(error) => {
                                    assert!(error.is_reset(), "unexpected upload error: {error}");
                                    reset = error.reason();
                                    break;
                                }
                            }
                        }
                        if let Some(upload_id) = upload_id {
                            let trailers = if reset.is_none() {
                                assert!(body.is_end_stream(), "backend received END_STREAM");
                                body.trailers().await.expect("upload trailers")
                            } else {
                                assert!(!body.is_end_stream(), "reset must not become END_STREAM");
                                None
                            };
                            assert!(trailers.is_none(), "the client sent no request trailers");
                            ended_tx
                                .send((upload_id, received, reset))
                                .expect("report upload termination");
                        }
                    });
                }
            });
        }
    });
    let harness = GatewayHarness::builder()
        .file_config(grpc_early_response_yaml(backend_port, authenticated))
        .spawn()
        .await
        .expect("gateway");
    let authorization = authenticated.then(grpc_early_response_authorization);
    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let socket = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("h2c socket");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
    let driver = tokio::spawn(connection);

    for (upload_id, client_cancels) in [(0_usize, false), (1, true)] {
        client = client.ready().await.expect("client ready");
        let mut request = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost:{port}/api/early"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("x-upload-id", upload_id.to_string());
        if let Some(authorization) = authorization.as_deref() {
            request = request.header("authorization", authorization);
        }
        let request = request.body(()).expect("request");
        let (response, mut upload) = client.send_request(request, false).expect("open upload");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("a response on request HEADERS alone")
            .expect("early response");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()["grpc-status"], "0");
        let mut body = response.into_body();
        let data = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("terminal response body timeout");
        assert!(data.is_none(), "Trailers-Only response has no DATA");
        assert!(
            ended_rx.try_recv().is_err(),
            "upload {upload_id} stays open after its terminal response"
        );

        if client_cancels {
            upload.send_reset(h2::Reason::CANCEL);
        } else {
            upload
                .send_data(Bytes::from_static(&MESSAGE), true)
                .expect("DATA END_STREAM");
        }
        let (ended_id, received, reset) =
            tokio::time::timeout(Duration::from_secs(5), ended_rx.recv())
                .await
                .expect("upload termination timeout")
                .expect("upload termination");
        assert_eq!(ended_id, upload_id, "termination belongs to this upload");
        if client_cancels {
            assert_eq!(
                reset,
                Some(h2::Reason::CANCEL),
                "the client's CANCEL reaches the backend as a reset, not a clean EOF"
            );
            assert!(received.is_empty(), "a cancelled upload forwards no DATA");
        } else {
            assert_eq!(reset, None, "a completed upload ends with END_STREAM");
            assert_eq!(
                received, MESSAGE,
                "DATA sent after the terminal response reaches the backend"
            );
        }
    }
    assert!(ended_rx.try_recv().is_err(), "each upload terminates once");
    if authenticated {
        let metrics = harness
            .get_admin_json("/metrics/runtime")
            .await
            .expect("authorization metrics");
        assert_eq!(
            metrics["authorization_lifetime"]["credential_expired"]["grpc"].as_u64(),
            Some(0),
            "the early response must not count as authorization expiry"
        );
    }
    driver.abort();
    let _ = driver.await;
    drop(harness);
    backend.abort();
    let _ = backend.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_trailers_only_response_before_request_data_keeps_upload_open() {
    grpc_trailers_only_response_before_request_data(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_trailers_only_response_before_request_data_keeps_authenticated_upload_open() {
    grpc_trailers_only_response_before_request_data(true).await;
}

// The backend grants only 1 KiB, answers before consuming the upload, and
// withholds all further credit. Each final 16 KiB DATA keeps a backend stream
// occupied after Hyper drops its source and the response ends; affinity counts
// only until the response ends, so the calls stay on one shard while every
// body representation still delivers its DATA and trailers once credit returns.
#[derive(Clone, Copy)]
enum QueuedGrpcUpload {
    Streaming,
    RetryBuffered,
    WebTrailers,
    WebPumped,
}

async fn grpc_affinity_with_queued_final_data(mode: QueuedGrpcUpload) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;

    const UPLOADS: usize = 40;
    const DATA_LEN: usize = 16 * 1024;
    const WINDOW: usize = 1024;
    let web = matches!(
        mode,
        QueuedGrpcUpload::WebTrailers | QueuedGrpcUpload::WebPumped
    );
    let reservation = reserve_port().await.expect("backend port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    let accepted = Arc::new(AtomicUsize::new(0));
    let task_accepted = Arc::clone(&accepted);
    let (blocked_tx, mut blocked_rx) = tokio::sync::mpsc::unbounded_channel();
    let (ended_tx, mut ended_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let backend = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let id = task_accepted.fetch_add(1, Ordering::Relaxed);
            let blocked_tx = blocked_tx.clone();
            let ended_tx = ended_tx.clone();
            let release_rx = release_rx.clone();
            connections.spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .initial_window_size(WINDOW as u32)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .max_concurrent_streams(128)
                    .handshake::<_, Bytes>(socket)
                    .await
                    .expect("backend h2");
                let mut uploads = tokio::task::JoinSet::new();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    assert_eq!(request.headers()["content-type"], "application/grpc");
                    let index = request
                        .headers()
                        .get("x-upload-id")
                        .map(|value| value.to_str().unwrap().parse::<usize>().unwrap());
                    let response = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "0")
                        .header("x-backend-connection", id.to_string())
                        .body(())
                        .expect("early terminal response");
                    let mut send = respond.send_response(response, true).expect("respond");
                    let Some(index) = index else {
                        assert!(request.into_body().is_end_stream(), "probe upload is empty");
                        continue;
                    };
                    let blocked_tx = blocked_tx.clone();
                    let ended_tx = ended_tx.clone();
                    let mut release_rx = release_rx.clone();
                    uploads.spawn(async move {
                        let mut body = request.into_body();
                        let mut received = Vec::new();
                        while received.len() < WINDOW {
                            let data = tokio::time::timeout(Duration::from_secs(5), body.data())
                                .await
                                .expect("initial DATA timeout")
                                .expect("initial DATA")
                                .expect("initial DATA result");
                            received.extend_from_slice(&data);
                        }
                        assert_eq!(received.len(), WINDOW);
                        assert!(!body.is_end_stream(), "final DATA remains flow controlled");
                        blocked_tx.send(index).expect("report withheld credit");
                        while !*release_rx.borrow_and_update() {
                            release_rx.changed().await.expect("release signal");
                        }
                        if index % 2 != 0 {
                            send.send_reset(h2::Reason::CANCEL);
                            // Drop discards unread upload bytes after the reset.
                            drop(body);
                            ended_tx.send((index, true)).expect("report reset");
                            return;
                        }
                        body.flow_control()
                            .release_capacity(received.len())
                            .expect("release withheld credit");
                        while let Some(data) = body.data().await {
                            let data = data.expect("drained DATA");
                            body.flow_control()
                                .release_capacity(data.len())
                                .expect("release drain credit");
                            received.extend_from_slice(&data);
                        }
                        assert_eq!(
                            received.len(),
                            DATA_LEN,
                            "complete native DATA representation"
                        );
                        assert_eq!(&received[..5], &[0, 0, 0, 63, 251]);
                        assert!(received[5..].iter().all(|byte| *byte == b'x'));
                        let trailers = body.trailers().await.expect("request trailers");
                        if web {
                            assert_eq!(
                                trailers.expect("translated trailers")["x-client-trailer"],
                                "end"
                            );
                        } else {
                            assert!(trailers.is_none());
                        }
                        ended_tx
                            .send((index, false))
                            .expect("report drained upload");
                    });
                }
                while let Some(result) = uploads.join_next().await {
                    result.expect("backend upload task");
                }
            });
        }
    });

    // A held refused port forces a real buffered-native retry. The successful
    // target retains the same 1 KiB window as the other representations.
    let refused = reserve_refused_tcp_port().expect("refused retry target");
    let write_timeout_ms = if matches!(mode, QueuedGrpcUpload::WebPumped) {
        30_000
    } else {
        0
    };
    let mut proxy = json!({
        "id": "queued-grpc",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "backend_write_timeout_ms": write_timeout_ms,
        "backend_read_timeout_ms": 30_000,
    });
    let mut upstreams = json!([]);
    if matches!(mode, QueuedGrpcUpload::RetryBuffered) {
        proxy["backend_port"] = json!(refused.port);
        proxy["upstream_id"] = json!("retry-targets");
        proxy["retry"] = json!({
            "max_retries": 1,
            "retry_on_connect_failure": true,
            "backoff": { "fixed": { "delay_ms": 1 } },
        });
        upstreams = json!([{
            "id": "retry-targets",
            "algorithm": "round_robin",
            "targets": [
                { "host": "127.0.0.1", "port": refused.port, "weight": 100 },
                { "host": "127.0.0.1", "port": backend_port, "weight": 100 },
            ],
        }]);
    }
    let plugins = if web {
        json!([{
            "id": "web",
            "plugin_name": "grpc_web",
            "config": {},
            "scope": "global",
            "enabled": true,
        }])
    } else {
        json!([])
    };
    let yaml = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [proxy],
        "upstreams": upstreams,
        "consumers": [],
        "plugin_configs": plugins,
    }));
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .env(
            "FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST",
            AFFINITY_SHARDS.to_string(),
        )
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("gateway");
    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let mut clients = Vec::with_capacity(AFFINITY_SHARDS);
    let mut drivers = Vec::with_capacity(AFFINITY_SHARDS);
    for _ in 0..AFFINITY_SHARDS {
        let socket = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("frontend socket");
        let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
        clients.push(client);
        drivers.push(tokio::spawn(connection));
    }
    // The uploads run on the first connection, once it is known to call its
    // own shard; the other connections only fill the remaining shards.
    let preferred = warm_grpc_affinity_shards(&mut clients, port, "http", None).await;
    // The warm-up probes cross the refused target too and log the same retry
    // line, so only a line logged after them proves an upload was retried.
    let count_retries = |logs: &str| logs.matches("Retrying gRPC backend request").count();
    let warm_up_retries = if matches!(mode, QueuedGrpcUpload::RetryBuffered) {
        harness
            .wait_for_stable_log_count(&count_retries, 0, Duration::from_secs(5))
            .await
    } else {
        0
    };
    let mut client = clients[0].clone();
    let mut data = vec![b'x'; DATA_LEN];
    data[..5].copy_from_slice(&[0, 0, 0, 63, 251]);
    if web {
        let trailers = b"x-client-trailer: end\r\n";
        data.push(0x80);
        data.extend_from_slice(&(trailers.len() as u32).to_be_bytes());
        data.extend_from_slice(trailers);
    }
    let data = Bytes::from(data);
    let mut backend_ids = Vec::new();
    for index in 0..UPLOADS {
        client = client.ready().await.expect("frontend ready");
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost:{port}/api/affinity"))
            .header(
                "content-type",
                if web {
                    "application/grpc-web+proto"
                } else {
                    "application/grpc"
                },
            )
            .header("te", "trailers")
            .header("x-upload-id", index.to_string())
            .body(())
            .expect("request");
        let (response, mut upload) = client.send_request(request, false).expect("upload");
        upload
            .send_data(data.clone(), true)
            .expect("final 16 KiB DATA");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("early response timeout")
            .expect("early response");
        assert_eq!(response.status(), http::StatusCode::OK);
        if web {
            assert_eq!(
                response.headers()["content-type"],
                "application/grpc-web+proto"
            );
            assert!(
                !response.headers().contains_key("x-backend-connection"),
                "Trailers-Only application metadata belongs in the terminal DATA frame"
            );
        } else {
            assert_eq!(response.headers()["grpc-status"], "0");
            backend_ids.push(response.headers()["x-backend-connection"].clone());
        }
        let mut body = response.into_body();
        let mut response_bytes = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("terminal response timeout")
        {
            let chunk = chunk.expect("terminal response DATA");
            body.flow_control()
                .release_capacity(chunk.len())
                .expect("response credit");
            response_bytes.extend_from_slice(&chunk);
        }
        if web {
            // All application metadata in a native Trailers-Only response is
            // terminal. Translation moves the connection ID with grpc-status
            // into one 0x80 DATA frame, rather than leaving it in initial headers.
            assert!(response_bytes.len() >= 5, "complete trailer frame header");
            assert_eq!(response_bytes[0], 0x80, "uncompressed terminal frame");
            let length_bytes: [u8; 4] = response_bytes[1..5].try_into().expect("trailer length");
            let trailer_len = u32::from_be_bytes(length_bytes) as usize;
            assert_eq!(
                response_bytes.len(),
                5 + trailer_len,
                "exactly one complete terminal frame"
            );
            let trailers = std::str::from_utf8(&response_bytes[5..]).expect("ASCII trailers");
            assert!(trailers.ends_with("\r\n"), "terminated trailer lines");
            assert_eq!(
                trailers
                    .lines()
                    .filter(|line| *line == "grpc-status: 0")
                    .count(),
                1,
                "exactly one successful terminal status"
            );
            let mut connection_ids = trailers
                .lines()
                .filter_map(|line| line.strip_prefix("x-backend-connection: "));
            let connection_id = connection_ids.next().expect("terminal connection ID");
            assert!(
                connection_ids.next().is_none(),
                "exactly one terminal connection ID"
            );
            backend_ids.push(
                http::HeaderValue::from_bytes(connection_id.as_bytes()).expect("connection ID"),
            );
        } else {
            assert!(response_bytes.is_empty());
        }
        drop(body);
        let blocked = tokio::time::timeout(Duration::from_secs(5), blocked_rx.recv())
            .await
            .expect("withheld-credit timeout")
            .expect("withheld-credit report");
        assert_eq!(blocked, index, "every response leaves its upload blocked");
    }
    assert!(
        backend_ids.iter().all(|id| *id == preferred),
        "affinity releases a call when its response ends, not when h2 drains its upload"
    );
    assert!(
        ended_rx.try_recv().is_err(),
        "no upload has drained or reset"
    );
    assert!(
        accepted.load(Ordering::Relaxed) >= 1,
        "the uploads reached the backend"
    );
    if matches!(mode, QueuedGrpcUpload::RetryBuffered) {
        let at_least = warm_up_retries + 1;
        let retries = harness
            .wait_for_stable_log_count(&count_retries, at_least, Duration::from_secs(5))
            .await;
        assert!(
            retries > warm_up_retries,
            "real native retry required: {retries} retry lines, {warm_up_retries} from warm-up"
        );
    }

    release_tx.send(true).expect("drain/reset all uploads");
    let mut seen = [false; UPLOADS];
    for _ in 0..UPLOADS {
        let (index, reset) = tokio::time::timeout(Duration::from_secs(5), ended_rx.recv())
            .await
            .expect("upload termination timeout")
            .expect("upload termination report");
        assert!(!seen[index], "upload terminates exactly once");
        seen[index] = true;
        assert_eq!(reset, index % 2 != 0);
    }
    // Allow the backend driver to deliver its last RST/WINDOW_UPDATE. Every
    // subsequent probe must regain the original preferred shard.
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..16 {
        client = client.ready().await.expect("probe ready");
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost:{port}/api/affinity"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("probe");
        let (response, _) = client.send_request(request, true).expect("empty probe");
        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("probe timeout")
            .expect("probe response");
        assert_eq!(response.headers()["x-backend-connection"], preferred);
        assert_eq!(response.headers()["grpc-status"], "0");
        let mut body = response.into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("probe body timeout")
                .is_none()
        );
    }
    assert!(
        ended_rx.try_recv().is_err(),
        "no duplicate termination report"
    );
    for driver in drivers {
        driver.abort();
        let _ = driver.await;
    }
    drop(harness);
    backend.abort();
    let _ = backend.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_streaming_final_data_queued_after_source_eof() {
    grpc_affinity_with_queued_final_data(QueuedGrpcUpload::Streaming).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_retry_buffered_native_final_data() {
    grpc_affinity_with_queued_final_data(QueuedGrpcUpload::RetryBuffered).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_translated_web_data_and_trailers() {
    grpc_affinity_with_queued_final_data(QueuedGrpcUpload::WebTrailers).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_affinity_releases_pumped_translated_web_data_and_trailers() {
    grpc_affinity_with_queued_final_data(QueuedGrpcUpload::WebPumped).await;
}

/// Issue #6022 (#6139 review): a client that resets its upload while a
/// retry-enabled native-gRPC route is buffering it is the client's own
/// cancellation. The gateway logs `CANCELLED` with the `client_disconnect`
/// error class, never a gateway `INTERNAL` charged through the dispatch
/// pipeline, and never dials the backend. Covers the client's `CANCEL` and the
/// `NO_ERROR` reset the END_STREAM gate refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn grpc_buffered_upload_client_reset_is_logged_as_a_client_disconnect() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;

    const RPC_PATH: &str = "/echo.Echo/Upload";
    const PHASE: &str = "client_disconnect_buffered_grpc_upload";

    let reservation = reserve_port().await.expect("backend port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    // Counts only the RPC, so a capability probe is never mistaken for a
    // dispatched upload.
    let rpcs = Arc::new(AtomicUsize::new(0));
    let task_rpcs = Arc::clone(&rpcs);
    let backend = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let rpcs = Arc::clone(&task_rpcs);
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(socket).await else {
                    return;
                };
                while let Some(Ok((request, _respond))) = connection.accept().await {
                    if request.uri().path().ends_with(RPC_PATH) {
                        rpcs.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });

    // A retry policy makes the RPC replayable, so the gateway buffers the
    // upload before dispatch instead of streaming it.
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_read_timeout_ms": 30_000,
            "retry": {"max_retries": 1, "retry_on_connect_failure": true},
        }),
    );
    let mut config: Value = serde_yaml::from_str(&yaml).expect("client-reset config");
    config["plugin_configs"] = json!([{
        "id": "client-reset-access-log",
        "plugin_name": "stdout_logging",
        "scope": "global",
        "enabled": true,
        "config": {},
    }]);
    let harness = GatewayHarness::builder()
        .file_config(to_file_mode_yaml(&config))
        .log_level("info")
        .capture_output()
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .spawn()
        .await
        .expect("gateway");
    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let socket = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("h2c socket");
    let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
    let driver = tokio::spawn(connection);

    let reasons = [h2::Reason::CANCEL, h2::Reason::NO_ERROR];
    for reason in reasons {
        let mut client = client.clone().ready().await.expect("client ready");
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost:{port}/api{RPC_PATH}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("request");
        let (_response, mut upload) = client.send_request(request, false).expect("open upload");
        // Part of one gRPC message: the prefix declares 64 bytes, 3 follow.
        upload
            .send_data(Bytes::from_static(&[0, 0, 0, 0, 64, 1, 2, 3]), false)
            .expect("partial DATA");
        // Give the gateway time to start the buffered collect, as a client
        // that gives up mid-upload does. A reset that lands earlier fails the
        // same read, so the outcome does not depend on this delay.
        tokio::time::sleep(Duration::from_millis(200)).await;
        upload.send_reset(reason);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let entries = loop {
        let logs = harness.captured_combined().unwrap_or_default();
        let entries: Vec<Value> = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
            .filter(|entry| entry["proxy_id"] == "scripted")
            .collect();
        let refused = entries
            .iter()
            .filter(|entry| entry.pointer("/metadata/rejection_phase") == Some(&json!(PHASE)))
            .count();
        if refused >= reasons.len() {
            break entries;
        }
        assert!(
            Instant::now() < deadline,
            "both resets must be logged under rejection_phase {PHASE:?}; logs:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for entry in &entries {
        assert_eq!(
            entry.pointer("/metadata/rejection_phase"),
            Some(&json!(PHASE)),
            "every logged transaction is a client-disconnect refusal: {entry}"
        );
        assert_eq!(entry["grpc_status"], 1, "CANCELLED: {entry}");
        assert_eq!(entry["error_class"], "client_disconnect", "{entry}");
        assert_eq!(entry["client_disconnected"], true, "{entry}");
        assert_eq!(entry["response_status_code"], 200, "{entry}");
    }
    assert_eq!(
        rpcs.load(Ordering::SeqCst),
        0,
        "a reset upload must never be dispatched to the backend"
    );

    driver.abort();
    let _ = driver.await;
    drop(harness);
    backend.abort();
    let _ = backend.await;
}

// ────────────────────────────────────────────────────────────────────────────
// A client that stalls its own streamed upload is not charged to the backend.
//
// The backend below is healthy: it reads the stalled stream's first DATA frame
// and then waits for the rest of the request, as a server that answers only
// after the complete request does. The response-header bound that fires is the
// client's timeout (`408`, gRPC: client-deadline `DEADLINE_EXCEEDED`) and
// settles health-neutral, so a `failure_threshold: 1` breaker stays closed and
// the next request still reaches the backend. `AwaitTestSignal` is the barrier
// that holds the stalled stream open; releasing it lets the fixture's script
// move on to the follow-up stream.
// ────────────────────────────────────────────────────────────────────────────

/// A breaker that one charged `504` (or connection failure) would open.
fn one_failure_circuit_breaker() -> Value {
    json!({
        "failure_threshold": 1,
        "success_threshold": 1,
        "timeout_seconds": 60,
        "failure_status_codes": [500, 502, 503, 504],
        "trip_on_connection_errors": true,
    })
}

/// A breaker one charged failure leaves closed with a streak of one, and a
/// second would open: a neutral outcome leaves that streak as it was, a
/// success resets it to zero.
fn two_failure_circuit_breaker() -> Value {
    json!({
        "failure_threshold": 2,
        "success_threshold": 1,
        "timeout_seconds": 60,
        "failure_status_codes": [500, 502, 503, 504],
        "trip_on_connection_errors": true,
    })
}

/// [`stalled_or_answer_script`] plus a `/fail` path the backend answers `503`
/// after draining its body, used to seed one charged breaker failure.
fn stalled_failing_or_answer_script(stall_path: &'static str, answer: Vec<H2Step>) -> Vec<H2Step> {
    vec![
        H2Step::ExpectHeaders(MatchHeaders::any()),
        H2Step::SelectStreamScript(vec![
            (
                MatchHeaders::path(stall_path),
                vec![H2Step::ReadRequestData, H2Step::AwaitTestSignal],
            ),
            (
                MatchHeaders::path("/fail"),
                vec![
                    H2Step::DrainRequestBody,
                    H2Step::RespondHeaders(vec![
                        (":status", "503".into()),
                        ("content-type", "text/plain".into()),
                    ]),
                    H2Step::RespondData {
                        data: Bytes::from_static(b"failing"),
                        end_stream: true,
                    },
                ],
            ),
            (
                MatchHeaders::custom(move |stream| {
                    stream.path != stall_path && stream.path != "/fail"
                }),
                answer,
            ),
        ]),
    ]
}

/// One stream per pass: the stalled path reads one DATA frame and holds the
/// stream until the test releases it; every other path (the follow-up, and any
/// probe the gateway sends) gets `answer`.
fn stalled_or_answer_script(stall_path: &'static str, answer: Vec<H2Step>) -> Vec<H2Step> {
    vec![
        H2Step::ExpectHeaders(MatchHeaders::any()),
        H2Step::SelectStreamScript(vec![
            (
                MatchHeaders::path(stall_path),
                vec![H2Step::ReadRequestData, H2Step::AwaitTestSignal],
            ),
            (
                MatchHeaders::custom(move |stream| stream.path != stall_path),
                answer,
            ),
        ]),
    ]
}

/// Barrier: the backend has read the stalled stream's DATA and is holding it.
async fn wait_for_backend_holding_stalled_stream(backend: &ScriptedH2Backend) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while backend.awaiting_test_signal() == 0 {
        assert!(
            Instant::now() < deadline,
            "the backend never received the stalled upload's first DATA frame"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A `/admin/metrics` snapshot built after this call started.
///
/// The gateway serves one cached metrics body for five seconds
/// (`METRICS_CACHE_TTL` in `src/admin/mod.rs`, answered with `X-Cache: hit`),
/// so a read shortly after an earlier one shows the breaker as it was at that
/// earlier read: a "state unchanged" assertion would pass whatever the gateway
/// did, and a "state changed" one would fail. Poll until the gateway builds a
/// fresh snapshot (`X-Cache: miss`).
async fn fresh_admin_metrics(harness: &GatewayHarness) -> Value {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("admin client");
    let url = harness.admin_url("/admin/metrics");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let response = client
            .get(&url)
            .header("Authorization", harness.admin_auth_header())
            .send()
            .await
            .expect("admin metrics");
        assert!(
            response.status().is_success(),
            "GET /admin/metrics answered {}",
            response.status()
        );
        let fresh = response
            .headers()
            .get("x-cache")
            .is_some_and(|value| value == "miss");
        let metrics: Value = response.json().await.expect("admin metrics JSON");
        if fresh {
            return metrics;
        }
        assert!(
            Instant::now() < deadline,
            "/admin/metrics never served a fresh snapshot"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The named proxy's breaker entry, from a fresh metrics snapshot (see
/// [`fresh_admin_metrics`]). Fails the test when the admin metrics list no
/// breaker for the proxy: every caller has already sent a request through it,
/// which creates the breaker.
async fn proxy_breaker_entry(harness: &GatewayHarness, proxy_id: &str) -> Value {
    let metrics = fresh_admin_metrics(harness).await;
    metrics["circuit_breakers"]
        .as_array()
        .expect("admin metrics must carry a circuit_breakers array")
        .iter()
        .find(|breaker| breaker["proxy_id"] == proxy_id)
        .unwrap_or_else(|| panic!("no circuit-breaker entry for {proxy_id}: {metrics}"))
        .clone()
}

/// The named proxy's breaker state (see [`proxy_breaker_entry`]).
async fn proxy_breaker_state(harness: &GatewayHarness, proxy_id: &str) -> String {
    proxy_breaker_entry(harness, proxy_id).await["state"]
        .as_str()
        .expect("circuit-breaker state must be a string")
        .to_owned()
}

/// The named proxy's breaker state and closed-state failure streak.
async fn proxy_breaker_streak(harness: &GatewayHarness, proxy_id: &str) -> (String, u64) {
    let entry = proxy_breaker_entry(harness, proxy_id).await;
    (
        entry["state"]
            .as_str()
            .expect("circuit-breaker state must be a string")
            .to_owned(),
        entry["failure_count"]
            .as_u64()
            .expect("circuit-breaker failure_count must be a number"),
    )
}

fn grpc_message_frame(message: &[u8]) -> Bytes {
    let mut framed = Vec::with_capacity(message.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    Bytes::from(framed)
}

async fn direct_h2_client_stalled_upload_is_not_charged_to_the_backend(
    size_limited: bool,
    write_timeout_ms: u64,
) {
    let case = format!("size_limited={size_limited} write_timeout_ms={write_timeout_ms}");
    let ca = TestCa::new("h2-upload-client-stall").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .steps(stalled_failing_or_answer_script(
            "/stall",
            vec![
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "text/plain".into()),
                ]),
                H2Step::RespondData {
                    data: Bytes::from_static(b"ok"),
                    end_stream: true,
                },
            ],
        ))
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
            "backend_read_timeout_ms": 1000,
            "backend_write_timeout_ms": write_timeout_ms,
            "circuit_breaker": two_failure_circuit_breaker(),
        }),
    );
    let max_request_body_bytes = if size_limited { "1048576" } else { "0" };
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", max_request_body_bytes)
        .spawn()
        .await
        .expect("spawn gateway");
    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    // One charged failure: the breaker stays closed with a streak of one.
    let seeded = Http2Client::h2c_prior_knowledge()
        .expect("h2c client")
        .as_reqwest()
        .post(format!("{}/api/fail", harness.proxy_base_url()))
        .body("0123456789")
        .send()
        .await
        .unwrap_or_else(|error| panic!("{case}: seeded failing request: {error}"));
    assert_eq!(
        seeded.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{case}: seeded failure"
    );
    assert_eq!(
        proxy_breaker_streak(&harness, "scripted").await,
        ("closed".to_owned(), 1),
        "{case}: the seeded 503 is one charged failure"
    );

    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("h2c socket");
    let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.expect("client ready");
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://localhost:{port}/api/stall"))
        .header("content-type", "application/octet-stream")
        .body(())
        .expect("request");
    let (response, mut upload) = client.send_request(request, false).expect("open upload");
    upload
        .send_data(Bytes::from_static(b"partial upload"), false)
        .expect("initial DATA");
    wait_for_backend_holding_stalled_stream(&backend).await;

    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .unwrap_or_else(|_| panic!("{case}: the stalled upload must get a bounded response"))
        .unwrap_or_else(|error| panic!("{case}: response head: {error}"));
    assert_eq!(
        response.status(),
        408,
        "{case}: a client-stalled upload is the client's timeout, not a backend 504"
    );
    upload.send_reset(h2::Reason::CANCEL);
    drop(response);

    // Neutral: neither a failure (which would open the breaker) nor a success
    // (which would reset the streak).
    assert_eq!(
        proxy_breaker_streak(&harness, "scripted").await,
        ("closed".to_owned(), 1),
        "{case}: a client-stalled upload must neither open the breaker nor count as a backend success"
    );
    backend.release_test_signal();

    let follow_up = Http2Client::h2c_prior_knowledge()
        .expect("h2c client")
        .as_reqwest()
        .post(format!("{}/api/ok", harness.proxy_base_url()))
        .body("0123456789")
        .send()
        .await
        .unwrap_or_else(|error| panic!("{case}: follow-up request: {error}"));
    assert_eq!(
        follow_up.status(),
        StatusCode::OK,
        "{case}: the healthy backend must keep serving after a client-stalled upload"
    );
    assert!(
        backend
            .received_streams()
            .await
            .iter()
            .any(|stream| stream.path == "/ok" && stream.body == b"0123456789"),
        "{case}: the follow-up request must reach the backend"
    );
    drop(client);
    driver.abort();
}

/// Direct HTTP/2 passthrough arm (no request-size limit): no pump; the
/// evidence rides the arm's per-request bytes latch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_passthrough_client_stalled_upload_is_not_charged_to_the_backend() {
    direct_h2_client_stalled_upload_is_not_charged_to_the_backend(false, 0).await;
}

/// Direct HTTP/2 size-limited arm with a live write timeout: the gateway-owned
/// upload pump carries the upload and its evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_pumped_client_stalled_upload_is_not_charged_to_the_backend() {
    direct_h2_client_stalled_upload_is_not_charged_to_the_backend(true, 5_000).await;
}

/// Direct HTTP/2 size-limited arm with `backend_write_timeout_ms: 0`: no pump;
/// the size-limit adapter carries the evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_unpumped_client_stalled_upload_is_not_charged_to_the_backend() {
    direct_h2_client_stalled_upload_is_not_charged_to_the_backend(true, 0).await;
}

/// Issue #8096: a backend that allows one stream, with that stream held by
/// another request, leaves an upload queued in hyper's HTTP/2 client: never
/// polled, and not dropped until a stream frees up. The gateway's `504` must
/// still release the client body, so the HTTP/1.1 client connection closes
/// after the response instead of waiting for backend capacity.
///
/// The two requests use two proxies so only the queued one times out. Proxies
/// with the same backend share the pool's one connection.
async fn direct_h2_upload_queued_for_a_stream_releases_the_client_connection(
    size_limited: bool,
    write_timeout_ms: u64,
) {
    let case = format!("size_limited={size_limited} write_timeout_ms={write_timeout_ms}");
    let ca = TestCa::new("h2-upload-stream-capacity").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .with_settings(ConnectionSettings {
            max_concurrent_streams: Some(1),
            ..ConnectionSettings::default()
        })
        .repeat_script(true)
        .steps(vec![
            H2Step::ExpectHeaders(MatchHeaders::any()),
            H2Step::AwaitTestSignal,
            H2Step::RespondHeaders(vec![
                (":status", "200".into()),
                ("content-type", "text/plain".into()),
            ]),
            H2Step::RespondData {
                data: Bytes::from_static(b"held"),
                end_stream: true,
            },
        ])
        .spawn()
        .expect("spawn backend");

    let proxy = |id: &str, listen_path: &str, read_timeout_ms: u64| {
        json!({
            "id": id,
            "listen_path": listen_path,
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_port": backend_port,
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": read_timeout_ms,
            "backend_write_timeout_ms": write_timeout_ms,
        })
    };
    let yaml = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [proxy("holder", "/holder", 60_000), proxy("queued", "/api", 1_000)],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    }));
    let max_request_body_bytes = if size_limited { "1048576" } else { "0" };
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", max_request_body_bytes)
        .env("FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST", "1")
        .spawn()
        .await
        .expect("spawn gateway");
    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    // Take the backend's only stream and keep it.
    let holder_url = harness.proxy_url("/holder/first");
    let holder = tokio::spawn(async move { reqwest::Client::new().get(holder_url).send().await });
    wait_for_backend_holding_stalled_stream(&backend).await;

    let proxy_addr = harness.proxy_base_url().trim_start_matches("http://");
    let (response, closed_after) = super::scripted_backend_tests::stalled_upload_exchange(
        proxy_addr,
        false,
        Duration::from_secs(15),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(
        text.starts_with("http/1.1 504 "),
        "{case}: an upload the backend had no stream for is the backend's timeout: {text}"
    );
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    assert!(
        head.lines().any(|line| line == "connection: close"),
        "{case}: the response must announce the close: {head}"
    );
    let closed_after = closed_after.unwrap_or_else(|| {
        panic!("{case}: the client connection stayed open, waiting for a backend stream")
    });
    assert!(
        closed_after <= Duration::from_secs(5),
        "{case}: the client connection must close promptly after the response, took {closed_after:?}"
    );
    // It closed while the backend still had no capacity for the request.
    assert_eq!(
        (
            backend.received_stream_count(),
            backend.awaiting_test_signal()
        ),
        (1, 1),
        "{case}: the first request must have held the backend's only stream throughout"
    );

    backend.release_test_signal();
    let held = tokio::time::timeout(Duration::from_secs(10), holder)
        .await
        .unwrap_or_else(|_| panic!("{case}: the first request must finish once released"))
        .expect("holder task")
        .unwrap_or_else(|error| panic!("{case}: first request: {error}"));
    assert_eq!(held.status(), StatusCode::OK, "{case}");
}

/// The passthrough arm has no gateway-owned pump whatever the write timeout
/// is, so this one runs with the timeout on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_passthrough_upload_queued_for_a_stream_releases_the_client_connection() {
    direct_h2_upload_queued_for_a_stream_releases_the_client_connection(false, 5_000).await;
}

/// The size-limited arm is unpumped only with `backend_write_timeout_ms: 0`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_unpumped_upload_queued_for_a_stream_releases_the_client_connection() {
    direct_h2_upload_queued_for_a_stream_releases_the_client_connection(true, 0).await;
}

/// Native gRPC RPC whose request stream is still OPEN when the response-header
/// bound fires: the client sends one complete message without END_STREAM and
/// waits, the backend reads it and never answers. The gateway cannot tell a
/// client that stopped mid-stream from a client correctly waiting on a backend
/// that hung (a bidirectional or client-streaming RPC), and it treats the
/// timeout as the client's: client-deadline `DEADLINE_EXCEEDED`, not charged.
/// `native_grpc_unary_header_timeout_is_charged_to_the_backend` pins the other
/// side of that line. Unauthenticated, so hyper's HTTP/2 pipe bounds the write
/// and no pump exists: the streaming body's own evidence decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn native_grpc_client_stalled_stream_is_not_charged_to_the_backend() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .steps(stalled_or_answer_script(
            "/ferrum.Echo/Stall",
            vec![
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "application/grpc".into()),
                ]),
                H2Step::RespondData {
                    data: grpc_message_frame(b"pong"),
                    end_stream: false,
                },
                H2Step::RespondTrailers(vec![("grpc-status", "0".into())]),
            ],
        ))
        .spawn()
        .expect("spawn backend");
    let harness = spawn_grpc_harness(grpc_file_config(
        backend_port,
        json!({
            "backend_read_timeout_ms": 1000,
            "circuit_breaker": one_failure_circuit_breaker(),
        }),
    ))
    .await;
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");

    let socket = tokio::net::TcpStream::connect(("127.0.0.1", gw_port))
        .await
        .expect("h2c socket");
    let (client, connection) = h2::client::handshake(socket).await.expect("frontend h2");
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.expect("client ready");
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{gw_port}/grpc/ferrum.Echo/Stall"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("request");
    let (response, mut upload) = client
        .send_request(request, false)
        .expect("open client-streaming RPC");
    upload
        .send_data(grpc_message_frame(b"first"), false)
        .expect("first message");
    wait_for_backend_holding_stalled_stream(&backend).await;

    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("the stalled RPC must get a bounded response")
        .expect("response head");
    let (head, mut body) = response.into_parts();
    let mut grpc_status = head
        .headers
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if grpc_status.is_none() {
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("response body")
        {
            if chunk.is_err() {
                break;
            }
        }
        grpc_status = tokio::time::timeout(Duration::from_secs(5), body.trailers())
            .await
            .expect("response trailers")
            .ok()
            .flatten()
            .and_then(|trailers| {
                trailers
                    .get("grpc-status")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            });
    }
    assert_eq!(
        grpc_status.as_deref(),
        Some("4"),
        "a header timeout on an open request stream ends as the client's DEADLINE_EXCEEDED"
    );
    upload.send_reset(h2::Reason::CANCEL);

    assert_eq!(
        proxy_breaker_state(&harness, "grpc-scripted").await,
        "closed",
        "a header timeout on an open request stream must not open the breaker"
    );
    backend.release_test_signal();

    let follow_up = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"))
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"ping"))
        .await
        .expect("follow-up RPC");
    assert_eq!(
        follow_up.grpc_status(),
        Some(0),
        "the healthy backend must keep serving after a client-stalled stream: {follow_up:?}"
    );
    assert!(
        backend
            .received_streams()
            .await
            .iter()
            .any(|stream| stream.path == "/ferrum.Echo/Ping"),
        "the follow-up RPC must reach the backend"
    );
    drop(client);
    driver.abort();
}

/// The other side of the line the open-stream test above draws: a unary RPC
/// (the client half-closes its request) against the same silent backend IS
/// the backend's timeout. The request body has ended, so the gateway has no
/// evidence of a client still sending; the backend `DEADLINE_EXCEEDED` is
/// charged and a `failure_threshold: 1` breaker opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn native_grpc_unary_header_timeout_is_charged_to_the_backend() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .steps(stalled_or_answer_script(
            "/ferrum.Echo/Stall",
            vec![
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "application/grpc".into()),
                ]),
                H2Step::RespondData {
                    data: grpc_message_frame(b"pong"),
                    end_stream: false,
                },
                H2Step::RespondTrailers(vec![("grpc-status", "0".into())]),
            ],
        ))
        .spawn()
        .expect("spawn backend");
    let harness = spawn_grpc_harness(grpc_file_config(
        backend_port,
        json!({
            "backend_read_timeout_ms": 1000,
            "circuit_breaker": one_failure_circuit_breaker(),
        }),
    ))
    .await;
    let gw_port = harness
        .proxy_base_url()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .expect("gateway port");
    let grpc = GrpcClient::h2c(format!("127.0.0.1:{gw_port}"));

    // A served RPC first: it creates the breaker and proves the route is live.
    let ready = grpc
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"ping"))
        .await
        .expect("readiness RPC");
    assert_eq!(ready.grpc_status(), Some(0), "readiness RPC: {ready:?}");
    assert_eq!(
        proxy_breaker_state(&harness, "grpc-scripted").await,
        "closed"
    );

    // One complete message with END_STREAM; the backend reads it and holds.
    let hung = grpc
        .unary("/grpc/ferrum.Echo/Stall", Bytes::from_static(b"first"))
        .await
        .expect("hung unary RPC must get a bounded response");
    assert_eq!(
        hung.grpc_status(),
        Some(4),
        "a backend that never answers a unary RPC times out as DEADLINE_EXCEEDED: {hung:?}"
    );
    assert!(
        backend.awaiting_test_signal() > 0,
        "the backend must have read the unary request and be holding it"
    );
    assert_eq!(
        proxy_breaker_state(&harness, "grpc-scripted").await,
        "open",
        "a header timeout after the client half-closed is the backend's and must open the breaker"
    );
    backend.release_test_signal();
}

// ────────────────────────────────────────────────────────────────────────────
// HTTP/1.1 uploads onto an HTTP/2 backend.
//
// An HTTP/1.1 chunked body reports neither END_STREAM after its trailer
// section nor a stream reset when its client goes away, so the direct-HTTP/2
// dispatcher must settle both from what the client body itself yielded: a
// trailer section completes the upload, and a client that ends its upload
// early is the client's failure, never the backend's.
// ────────────────────────────────────────────────────────────────────────────

/// Open a raw HTTP/1.1 chunked upload and send its first complete chunk.
async fn start_h1_chunked_upload(
    harness: &GatewayHarness,
    path: &str,
    content_type: &str,
    first_chunk: &[u8],
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;

    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("H1 socket");
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: {content_type}\r\n\
         Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        first_chunk.len()
    )
    .into_bytes();
    request.extend_from_slice(first_chunk);
    request.extend_from_slice(b"\r\n");
    socket
        .write_all(&request)
        .await
        .expect("request head and first chunk");
    socket
}

/// The lower-cased response head on a raw HTTP/1.1 connection.
async fn read_h1_response_head(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 16 * 1024, "bounded response head");
            head.push(socket.read_u8().await.expect("response head byte"));
        }
        String::from_utf8(head)
            .expect("response head text")
            .to_ascii_lowercase()
    })
    .await
    .expect("H1 response head timeout")
}

async fn direct_h2_settles_http1_uploads_from_the_client_body(
    size_limited: bool,
    write_timeout_ms: u64,
) {
    use tokio::io::AsyncWriteExt;

    let case = format!("size_limited={size_limited} write_timeout_ms={write_timeout_ms}");
    let ca = TestCa::new("h2-http1-upload").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_tls(reservation.into_listener(), &cert, &key)
        .expect("h2 tls backend")
        .repeat_script(true)
        .steps(stalled_failing_or_answer_script(
            "/abort",
            vec![
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "text/plain".into()),
                ]),
                H2Step::RespondData {
                    data: Bytes::from_static(b"ok"),
                    end_stream: true,
                },
            ],
        ))
        .spawn()
        .expect("spawn backend");
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": true,
            "backend_read_timeout_ms": 20_000,
            "backend_write_timeout_ms": write_timeout_ms,
            "circuit_breaker": two_failure_circuit_breaker(),
        }),
    );
    let max_request_body_bytes = if size_limited { "1048576" } else { "0" };
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("warn")
        .capture_output()
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", max_request_body_bytes)
        .spawn()
        .await
        .expect("spawn gateway");
    let _ = wait_for_h2_tls_supported(&harness, Duration::from_secs(15))
        .await
        .expect("backend must be classified h2_tls=supported for the direct-H2 arm");

    // A complete upload whose trailer section ends it is an ordinary success.
    let mut complete = start_h1_chunked_upload(
        &harness,
        "/api/ok",
        "application/octet-stream",
        b"0123456789",
    )
    .await;
    complete
        .write_all(b"0\r\nx-upload-digest: abc\r\n\r\n")
        .await
        .expect("last chunk and trailer section");
    let head = read_h1_response_head(&mut complete).await;
    assert!(
        head.starts_with("http/1.1 200 "),
        "{case}: a complete chunked upload with trailers must reach the backend whole: {head}"
    );
    assert!(
        backend.received_streams().await.iter().any(|stream| {
            stream.path == "/ok"
                && stream.body == b"0123456789"
                && stream
                    .trailers
                    .iter()
                    .any(|(name, value)| name == "x-upload-digest" && value == "abc")
        }),
        "{case}: the backend must receive the body and its trailers"
    );
    drop(complete);

    // One charged failure: the breaker stays closed with a streak of one, so a
    // neutral outcome can be told from a failure and from a success.
    let seeded = Http2Client::h2c_prior_knowledge()
        .expect("h2c client")
        .as_reqwest()
        .post(format!("{}/api/fail", harness.proxy_base_url()))
        .body("0123456789")
        .send()
        .await
        .unwrap_or_else(|error| panic!("{case}: seeded failing request: {error}"));
    assert_eq!(seeded.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
    assert_eq!(
        proxy_breaker_streak(&harness, "scripted").await,
        ("closed".to_owned(), 1),
        "{case}: the seeded 503 is one charged failure"
    );

    // The client ends its upload mid-body and keeps reading: an incomplete
    // request (`400`), while the backend is still correctly waiting for it.
    let mut aborted = start_h1_chunked_upload(
        &harness,
        "/api/abort",
        "application/octet-stream",
        b"partial",
    )
    .await;
    wait_for_backend_holding_stalled_stream(&backend).await;
    aborted.shutdown().await.expect("half-close the upload");
    let head = read_h1_response_head(&mut aborted).await;
    assert!(
        head.starts_with("http/1.1 400 "),
        "{case}: an upload the client cut short is the client's failure, not a 502: {head}"
    );
    drop(aborted);
    assert_eq!(
        proxy_breaker_streak(&harness, "scripted").await,
        ("closed".to_owned(), 1),
        "{case}: a client that cut its upload short is neither a backend failure nor a success"
    );
    backend.release_test_signal();
}

/// Direct HTTP/2 passthrough arm: no request-size limit and no pump.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_passthrough_settles_http1_uploads_from_the_client_body() {
    direct_h2_settles_http1_uploads_from_the_client_body(false, 0).await;
}

/// Direct HTTP/2 size-limited arm behind the gateway-owned upload pump.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_pumped_settles_http1_uploads_from_the_client_body() {
    direct_h2_settles_http1_uploads_from_the_client_body(true, 5_000).await;
}

/// Direct HTTP/2 size-limited arm with `backend_write_timeout_ms: 0`: no pump.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn direct_h2_unpumped_settles_http1_uploads_from_the_client_body() {
    direct_h2_settles_http1_uploads_from_the_client_body(true, 0).await;
}

/// Native gRPC is chosen by content type alone, so an HTTP/1.1 client reaches
/// the same dispatcher. One that ends its request stream mid-upload is
/// answered `INVALID_ARGUMENT`, not the backend's `UNAVAILABLE`, and a
/// `failure_threshold: 1` breaker stays closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn native_grpc_http1_client_cut_upload_is_not_charged_to_the_backend() {
    use tokio::io::AsyncWriteExt;

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedH2Backend::builder_plain(reservation.into_listener())
        .repeat_script(true)
        .steps(stalled_or_answer_script(
            "/ferrum.Echo/Stall",
            vec![
                H2Step::DrainRequestBody,
                H2Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "application/grpc".into()),
                ]),
                H2Step::RespondData {
                    data: grpc_message_frame(b"pong"),
                    end_stream: false,
                },
                H2Step::RespondTrailers(vec![("grpc-status", "0".into())]),
            ],
        ))
        .spawn()
        .expect("spawn backend");
    let harness = spawn_grpc_harness(grpc_file_config(
        backend_port,
        json!({
            "backend_read_timeout_ms": 20_000,
            "circuit_breaker": one_failure_circuit_breaker(),
        }),
    ))
    .await;

    let mut aborted = start_h1_chunked_upload(
        &harness,
        "/grpc/ferrum.Echo/Stall",
        "application/grpc",
        &grpc_message_frame(b"first"),
    )
    .await;
    wait_for_backend_holding_stalled_stream(&backend).await;
    aborted.shutdown().await.expect("half-close the upload");
    let head = read_h1_response_head(&mut aborted).await;
    assert!(
        head.starts_with("http/1.1 200 ") && head.contains("\r\ngrpc-status: 3\r\n"),
        "a request stream the client cut short is INVALID_ARGUMENT, not UNAVAILABLE: {head}"
    );
    drop(aborted);
    assert_eq!(
        proxy_breaker_state(&harness, "grpc-scripted").await,
        "closed",
        "a client that cut its upload short must not open the breaker"
    );
    backend.release_test_signal();

    let port = reqwest::Url::parse(harness.proxy_base_url())
        .expect("frontend URL")
        .port()
        .expect("frontend port");
    let follow_up = GrpcClient::h2c(format!("127.0.0.1:{port}"))
        .unary("/grpc/ferrum.Echo/Ping", Bytes::from_static(b"ping"))
        .await
        .expect("follow-up RPC");
    assert_eq!(
        follow_up.grpc_status(),
        Some(0),
        "the healthy backend must keep serving: {follow_up:?}"
    );
}
