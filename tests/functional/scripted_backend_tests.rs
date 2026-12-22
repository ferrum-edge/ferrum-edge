//! Phase-1 acceptance tests for the scripted-backend framework.
//!
//! Each test ties a scripted backend (TCP / TLS / HTTP-1.1) to a ferrum-edge
//! gateway running in binary mode and asserts an observable failure mode.
//!
//! Run with: `cargo build --bin ferrum-edge && cargo test --test
//! functional_tests scripted_backend -- --ignored --nocapture`
//!
//! The tests live here so they can `#[ignore]` (per CLAUDE.md functional-test
//! rules) and share the binary-mode [`crate::scaffolding::harness::GatewayHarness`].

#![allow(clippy::bool_assert_comparison)]

use crate::common::TestGateway;
use crate::scaffolding::backends::{
    HttpStep, RequestMatcher, ScriptedHttp1Backend, ScriptedTcpBackend, ScriptedTlsBackend,
    TcpStep, TlsConfig,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::Http3Client;
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{reserve_port, reserve_refused_tcp_port};
use crate::scaffolding::{
    file_mode_yaml_for_backend, file_mode_yaml_for_backend_with, to_file_mode_yaml,
};
use ferrum_edge::time_compat::UtcTimestamp;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// Fetch captured gateway logs and fail the test if they are empty — the
/// harness silently returns an empty string when `capture_output()` was not
/// called on the builder, and downstream `logs.contains(..)` asserts would
/// then pass for the wrong reason.
fn require_logs(harness: &GatewayHarness) -> String {
    let logs = harness
        .captured_combined()
        .expect("read captured gateway logs");
    assert!(
        !logs.trim().is_empty(),
        "gateway logs were empty — did you forget .capture_output() on the builder?"
    );
    logs
}

fn has_json_error_class(logs: &str, class: &str) -> bool {
    let error_class = format!("\"error_class\":\"{class}\"");
    let body_error_class = format!("\"body_error_class\":\"{class}\"");
    logs.contains(&error_class) || logs.contains(&body_error_class)
}

fn file_mode_yaml_with_stdout_logging(port: u16, overrides: serde_json::Value) -> String {
    let mut proxy = json!({
        "id": "scripted",
        "listen_path": "/api",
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
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "stdout-access",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {},
        }],
    });
    to_file_mode_yaml(&config)
}

fn ws_proxy_url(harness: &GatewayHarness, path: &str) -> String {
    harness.proxy_url(path).replacen("http://", "ws://", 1)
}

// ────────────────────────────────────────────────────────────────────────────
// Test 1 — backend port with nothing listening → 502 + ConnectionRefused class.
// ────────────────────────────────────────────────────────────────────────────
//
// Hold a bound-but-not-listening socket throughout the request. The kernel
// returns ECONNREFUSED and a parallel fixture cannot reuse the endpoint.
// This differs from accepting and dropping, which produces FIN/RST.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_refuses_connect_maps_to_502_with_connection_refused() {
    let unavailable = reserve_refused_tcp_port().expect("reserve refused backend port");
    let yaml = file_mode_yaml_for_backend(unavailable.port);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/anything"))
        .await
        .expect("gateway returns a response");
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        resp.headers
            .get("x-gateway-error")
            .and_then(|v| v.to_str().ok()),
        Some("connection_failure")
    );
    assert_eq!(resp.body_text(), r#"{"error":"Backend unavailable"}"#);

    // Wait for the existing non-blocking log writer to flush this one
    // request; do not retry the request or the scenario to obtain a pass.
    let refused_class = |logs: &str| {
        logs.contains("connect_failure")
            || logs.contains("ConnectionRefused")
            || logs.contains("Connection refused")
    };
    let logs = harness
        .wait_for_log_contains(refused_class, Duration::from_secs(3))
        .await;
    assert!(
        refused_class(&logs),
        "expected refused-class signal in logs:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 2 — backend accepts then resets → 502 + ConnectionReset.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_accepts_then_resets_maps_to_connection_reset() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .step(TcpStep::Reset)
        .repeat_each_connection()
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend(backend_port);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let result = client.get(&harness.proxy_url("/api/x")).await;
    // The exact transport message varies across platforms and error phases.
    let reset_signal = |logs: &str| {
        logs.contains("reset")
            || logs.contains("Reset")
            || logs.contains("connection closed")
            || logs.contains("request_error")
            || logs.contains("Backend request failed")
    };
    // Wait for the non-blocking log writer to flush this one request; a
    // single snapshot right after the response can miss the error line.
    harness
        .wait_for_log_contains(reset_signal, Duration::from_secs(3))
        .await;
    let logs = require_logs(&harness);
    eprintln!(
        "RST fixture: port={backend_port} accepted={} resets={} step_errors={:?}\n{logs}",
        backend.accepted_connections(),
        backend.reset_connections(),
        backend.step_errors().await,
    );
    // Do not retry a 504 from a healthy gateway: that concealed the same
    // failure tracked by #5575, discarding the attempt's diagnostic evidence.
    let resp = result.expect("response");
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
    backend.assert_no_step_errors().await;
    assert!(
        backend.reset_connections() > 0,
        "fixture never executed Reset"
    );

    assert!(
        reset_signal(&logs),
        "expected reset/error signal in gateway logs:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 3 — `backend_read_timeout_ms` fires within tolerance.
// ────────────────────────────────────────────────────────────────────────────
//
// Scripted HTTP/1.1 backend sleeps ≫ the configured read timeout before
// writing anything, forcing the gateway to give up. We measure the elapsed
// wall-clock time and assert it's within ±500ms of `backend_read_timeout_ms`.
//
// Tolerance: ~500ms. Loaded CI machines may jitter a bit but the watchdog
// granularity is 1s per CLAUDE.md §TCP timeout docs — we're measuring
// HTTP-level timeouts here, which are tighter. See `docs/error_classification`.
//
// Migrated to `HarnessMode::InProcess` — the test asserts on response
// status + timing only, no log capture, so it benefits from the ~10× faster
// in-process startup without losing coverage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_read_timeout_fires_after_backend_read_timeout_ms() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        // Hold the connection open far beyond the gateway's read timeout.
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let overrides = json!({ "backend_read_timeout_ms": read_timeout_ms });
    let yaml = file_mode_yaml_for_backend_with(backend_port, overrides);

    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .log_level("info")
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let resp = client
        .get(&harness.proxy_url("/api/slow"))
        .await
        .expect("response");
    let elapsed = started.elapsed();
    // #3922: a live `backend_read_timeout_ms` expiry on the streaming
    // reqwest path must be 504 with the timeout-specific public
    // classification, not the same 502 / backend_error pair a refused
    // backend uses.
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "expected 504 for a live backend read timeout, got {} body={}",
        resp.status,
        resp.body_text()
    );
    assert_eq!(
        resp.headers
            .get("x-gateway-error")
            .and_then(|v| v.to_str().ok()),
        Some("backend_timeout"),
        "timeout must not share X-Gateway-Error=backend_error with a 5xx backend"
    );
    assert_eq!(
        resp.body_text(),
        r#"{"error":"Backend timeout"}"#,
        "timeout body must be timeout-specific, not Backend unavailable"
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
// Test 3b — `backend_read_timeout_ms = 0` disables the read timeout.
// ────────────────────────────────────────────────────────────────────────────
//
// The gateway treats zero timeout values as explicit opt-out. This exercises
// the live HTTP proxy path with a backend that waits longer than the default
// 5s helper timeout before sending a valid response. If the zero value were
// accidentally normalized back to the default, this would return a gateway
// timeout instead of the backend's 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_read_timeout_zero_disables_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::Sleep(Duration::from_millis(5_600)))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "2".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"ok".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    let yaml =
        file_mode_yaml_for_backend_with(backend_port, json!({ "backend_read_timeout_ms": 0 }));
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .log_level("info")
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let resp = client
        .get(&harness.proxy_url("/api/slow-but-allowed"))
        .await
        .expect("response");
    let elapsed = started.elapsed();

    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body_text(), "ok");
    assert!(
        elapsed >= Duration::from_millis(5_300),
        "backend response arrived before the scripted sleep elapsed: {elapsed:?}"
    );
    backend.assert_no_step_errors().await;
}

// ────────────────────────────────────────────────────────────────────────────
// Test 4 — backend closes mid-body → client observes truncated body;
// gateway logs a body_error_class.
// ────────────────────────────────────────────────────────────────────────────
//
// The backend announces Content-Length: 100 then FINs after 10 bytes. The
// client's buffered `response.body_bytes` ends up shorter than the content-
// length (reqwest surfaces this as a read error mid-stream; we assert by
// either status != 200 OR body shorter than advertised).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_close_mid_body_populates_body_error_class() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::CloseMidBody {
            status: 200,
            reason: "OK".into(),
            headers: vec![
                ("Content-Length".into(), "100".into()),
                ("Content-Type".into(), "application/octet-stream".into()),
            ],
            body_prefix: vec![b'x'; 10],
            reset: false,
        })
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_with_stdout_logging(backend_port, json!({}));
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    // Either the body reads short (advertised 100 bytes, got 10) or reqwest
    // surfaces an error. Either observable proves the gateway noticed.
    let result = client.get(&harness.proxy_url("/api/truncated")).await;
    match result {
        Ok(resp) => {
            // Some code paths let the status through before the body gap.
            assert!(
                resp.body_bytes.len() < 100,
                "expected truncated body, got {} bytes",
                resp.body_bytes.len()
            );
        }
        Err(_e) => {
            // Body error surfaced as a reqwest::Error — also acceptable.
        }
    }

    let logs = harness
        .wait_for_log_contains(
            |logs| has_json_error_class(logs, "connection_closed"),
            Duration::from_secs(8),
        )
        .await;
    assert!(
        has_json_error_class(&logs, "connection_closed"),
        "truncated body must classify as connection_closed, not request_error; got:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 5 — TLS backend with an expired cert → gateway refuses to connect.
// ────────────────────────────────────────────────────────────────────────────
//
// Configures a TLS backend with a cert that's already `notAfter` in the
// past. The gateway, configured to *verify* the backend cert, refuses the
// handshake and returns 502. We assert status + the typed TLS error counter
// rather than scraping asynchronous subprocess logs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tls_expired_cert_produces_tls_error_not_generic_502() {
    let ca = TestCa::new("scripted-test-root").expect("ca");
    let (expired_cert, expired_key) = ca.expired().expect("expired leaf");

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTlsBackend::builder(
        reservation.into_listener(),
        TlsConfig::new(expired_cert, expired_key),
    )
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn backend");

    // Write the CA to a persistent temp dir (not inside the harness temp dir,
    // which only exists after spawn). The CA must outlive the harness.
    let ca_dir = tempfile::tempdir().expect("tempdir");
    let ca_path = ca_dir.path().join("backend-ca.pem");
    std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

    // Configure the proxy to trust our CA and verify the server cert.
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": true,
            "backend_tls_server_ca_cert_path": ca_path.to_string_lossy(),
        }),
    );

    let harness = GatewayHarness::builder()
        // This test exercises backend TLS classification, not binary-process
        // startup. Adopt pre-bound listeners so parallel shards cannot expose
        // the bind/drop/rebind window between ephemeral-port discovery and the
        // child process binding its proxy socket.
        .mode_in_process()
        .file_config(yaml)
        .log_level("info")
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/expired"))
        .await
        .expect("response");
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY, "expected 502");

    // Runtime metrics are the production classification surface and avoid the
    // old test's async log-flush race. Poll because `/metrics/runtime` is
    // cached and the request can complete just before the new sample appears.
    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics = loop {
        let snapshot = harness
            .get_admin_json("/metrics/runtime")
            .await
            .expect("runtime metrics");
        if snapshot["errors"]["by_class"]["tls_error"]["http"]
            .as_u64()
            .unwrap_or(0)
            >= 1
            || Instant::now() >= deadline
        {
            break snapshot;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        metrics["errors"]["by_class"]["tls_error"]["http"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expired backend certificate must be classified as tls_error: {metrics}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 6 — H2 ALPN fallback downgrades the capability cache.
// ────────────────────────────────────────────────────────────────────────────
//
// The TLS backend's server-side ALPN list is exactly `[http/1.1]`. When the
// gateway's H2 direct pool probes the backend (either at warmup or on first
// request), rustls negotiates `http/1.1`, the pool raises
// `BackendSelectedHttp1`, and the dispatcher invokes
// `BackendCapabilityRegistry::mark_h2_tls_unsupported(...)` so subsequent
// requests skip the direct H2 pool. Pool warmup must be enabled so the
// probe actually happens.
//
// Observables:
//   1. The backend records `last_alpn = "http/1.1"` on the probe
//      handshake (before any request reaches it).
//   2. The capability registry, exposed via `GET /backend-capabilities`,
//      records `plain_http.h2_tls = "unsupported"` AND
//      `plain_http.h1 = "supported"` for this backend after the
//      ALPN-driven downgrade.
//   3. Subsequent client requests succeed (served via reqwest's
//      http/1.1 path).
//
// The previous incarnation of this test scraped the gateway log for
// `BackendSelectedHttp1`, which was flaky: the registry warmup path can
// classify the backend silently without emitting that exact substring,
// and capturing stdout/stderr races with hyper / tokio buffering. Querying
// the admin endpoint instead is deterministic — the registry is the source
// of truth that the hot path actually consults.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_alpn_fallback_downgrades_capability() {
    let ca = TestCa::new("scripted-alpn-root").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // Respond to *any* request (the H2 pool probe sends none, but reqwest
    // user requests do). The 3-step script runs per connection — adequate
    // for a pool probe handshake that terminates on receiving close_notify.
    let bytes_received: Vec<u8> =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let backend = ScriptedTlsBackend::builder(
        reservation.into_listener(),
        TlsConfig::new(cert, key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(bytes_received))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_tls_verify_server_cert": false,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .env("FERRUM_TLS_NO_VERIFY", "true")
        // Pool warmup is disabled by default in the shared harness to keep
        // unrelated tests fast — we need it ON for the H2 probe to run.
        .env("FERRUM_POOL_WARMUP_ENABLED", "true")
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let r1 = client
        .get(&harness.proxy_url("/api/one"))
        .await
        .expect("r1");
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r1.body_text(), "ok");

    // Backend assertion: the H2 pool probe (warmup OR first request)
    // negotiated http/1.1 on a TLS handshake. reqwest's h1 follow-on
    // request may also advertise ALPN, so we only assert that *at least
    // one* ALPN negotiation across the full handshake history resolved to
    // http/1.1.
    let history = backend.all_alpn().await;
    let saw_http1 = history
        .iter()
        .any(|alpn| alpn.as_deref() == Some(&b"http/1.1"[..]));
    assert!(
        saw_http1,
        "expected at least one handshake to negotiate http/1.1; \
         accepted={}, handshakes={}, history={:?}",
        backend.accepted_connections(),
        backend.handshakes_completed(),
        history
    );

    // Capability-registry assertion: after the ALPN-driven classification,
    // the single-proxy registry MUST contain exactly one entry with
    // `h2_tls = "unsupported"` AND `h1 = "supported"`. This is the
    // operator-facing source of truth — what `GET /backend-capabilities`
    // returns drives the gateway's hot-path routing decision.
    //
    // Two paths can land us here, both with identical observable state:
    //   • Warmup path: `probe_h2_tls` sees `BackendSelectedHttp1` and
    //     classifies cleanly — `last_probe_error` is `null`.
    //   • Request path: warmup didn't run / didn't observe ALPN, request
    //     hits the H2 pool, `mark_h2_tls_unsupported` fires and stamps
    //     `last_probe_error` with the "ALPN-negotiated HTTP/1.1" message.
    // The hot-path semantics are identical for the two endpoints' `h2_tls`,
    // `h1`, and `grpc_transport.h2_tls` fields, so we only assert on those.
    let entry = wait_for_h2_downgraded_entry(&harness, Duration::from_secs(10))
        .await
        .expect("registry should record h2_tls=unsupported within timeout");
    assert_eq!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("unsupported"),
        "expected plain_http.h2_tls=unsupported after ALPN-driven downgrade; entry: {entry:#?}"
    );
    assert_eq!(
        entry["plain_http"]["h1"].as_str(),
        Some("supported"),
        "expected plain_http.h1=supported (HTTPS still works over h1); entry: {entry:#?}"
    );
    assert_eq!(
        entry["grpc_transport"]["h2_tls"].as_str(),
        Some("unsupported"),
        "ALPN-driven downgrade marks both plain_http.h2_tls and grpc_transport.h2_tls; entry: {entry:#?}"
    );

    // Second request must still succeed via the reqwest http/1.1 fallback
    // path now that the registry has steered the dispatcher away from the
    // direct H2 pool.
    let r2 = client
        .get(&harness.proxy_url("/api/two"))
        .await
        .expect("r2");
    assert_eq!(r2.status, StatusCode::OK);
    assert_eq!(r2.body_text(), "ok");
}

// ────────────────────────────────────────────────────────────────────────────
// AWS-LC record-layer cipher suites, selected explicitly
// ────────────────────────────────────────────────────────────────────────────
//
// `FERRUM_TLS_AEAD_BACKEND=auto` selects AWS-LC's cipher suites only on
// AVX-512 CPUs, which most hosted runners are not, so without an explicit
// selection the real binary would rarely run on them here. Forcing the backend
// makes every run cover the bootstrap selection, its startup record, and a
// backend TLS leg built on those suites carrying a body that spans many
// records. The scripted backend negotiates with its own (ring) provider, so
// this is also AWS-LC interoperating with another implementation.
//
// The ordinary build only: on a FIPS build there is no selection to make.
#[cfg(not(feature = "fips"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn forced_aws_lc_record_layer_serves_backend_tls() {
    let ca = TestCa::new("scripted-aead-root").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    // 256 KiB: sixteen full TLS records, and not a repeating block.
    let body: String = (0..256 * 1024usize)
        .map(|index| char::from(b'a' + ((index * 7 + index / 26) % 26) as u8))
        .collect();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body.as_bytes());
    let backend = ScriptedTlsBackend::builder(
        reservation.into_listener(),
        TlsConfig::new(cert, key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(response))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_tls_verify_server_cert": false,
        }),
    );
    let harness = GatewayHarness::builder()
        .mode_binary()
        .file_config(yaml)
        .log_level("info")
        .env("FERRUM_TLS_NO_VERIFY", "true")
        .env("FERRUM_POOL_WARMUP_ENABLED", "true")
        .env("FERRUM_TLS_AEAD_BACKEND", "aws-lc")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    // The selection is fixed at bootstrap and recorded once tracing exists.
    let logs = harness
        .wait_for_log_contains(
            |logs| logs.contains("TLS record-layer cipher suites"),
            Duration::from_secs(10),
        )
        .await;
    assert!(
        logs.contains("backend=aws-lc, requested=aws-lc, reason=operator-override"),
        "the startup record must name the forced backend and why; logs:\n{logs}"
    );
    // Forcing AWS-LC moves TLS over TCP only: QUIC packets stay on ring.
    assert!(
        logs.contains("quic_packet_protection=ring"),
        "the startup record must say QUIC packet protection stayed on ring; logs:\n{logs}"
    );

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/bulk"))
        .await
        .expect("response");
    assert_eq!(resp.status, StatusCode::OK);
    assert!(
        resp.body_text() == body,
        "the proxied body must match what the TLS backend sent ({} bytes received, {} expected)",
        resp.body_bytes.len(),
        body.len()
    );
    assert!(
        backend.handshakes_completed() >= 1,
        "the gateway must have completed a TLS handshake with the backend"
    );
}

/// Poll `GET /backend-capabilities` until exactly one entry exists AND its
/// `plain_http.h2_tls` field is `"unsupported"`. Returns the entry on
/// success, `None` on timeout. Mirrors the helper in
/// `scripted_backend_h3_tests.rs` but waits for the post-downgrade state
/// rather than just any populated entry.
async fn wait_for_h2_downgraded_entry(
    harness: &GatewayHarness,
    timeout: Duration,
) -> Option<serde_json::Value> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(body) = harness.get_admin_json("/backend-capabilities").await
            && let Some(entries) = body["entries"].as_array()
            && let Some(entry) = entries.first()
            && entry["plain_http"]["h2_tls"].as_str() == Some("unsupported")
        {
            return Some(entry.clone());
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// response_transformer — client SSE intent cannot bypass JSON body policy.
// ────────────────────────────────────────────────────────────────────────────

fn response_transformer_sse_policy_file_config(backend_port: u16, retries_enabled: bool) -> String {
    let mut proxy = json!({
        "id": "response-transformer-sse-policy",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "response_body_mode": "stream",
        "backend_connect_timeout_ms": 2000,
        // The SSE fixture deliberately holds the response open between
        // events. Zero disables the backend read timeout for this test.
        "backend_read_timeout_ms": 0,
        "backend_write_timeout_ms": 5000,
        "plugins": [{"plugin_config_id": "redact-secret"}],
    });
    if retries_enabled {
        // Exercise the retry-marked response decision even though each
        // successful fixture completes on its first attempt.
        proxy["retry"] = json!({
            "max_retries": 1,
            "retry_on_connect_failure": true,
        });
    }
    let config = json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "redact-secret",
            "proxy_id": "response-transformer-sse-policy",
            "plugin_name": "response_transformer",
            "scope": "proxy",
            "enabled": true,
            "config": {
                "rules": [{
                    "operation": "remove",
                    "target": "body",
                    "key": "secret",
                }],
            },
        }],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn response_transformer_buffers_json_when_client_accepts_sse() {
    const JSON_BODY: &str = r#"{"secret":"hunter2","keep":"visible"}"#;

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let json_script = vec![
        HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/json")),
        HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        },
        HttpStep::RespondHeader {
            name: "Content-Type".into(),
            // The parameter deliberately contains `event-stream`: release must
            // key on the exact media-type essence, not a permissive substring.
            value: "application/json; profile=event-stream".into(),
        },
        HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: JSON_BODY.len().to_string(),
        },
        HttpStep::RespondHeader {
            name: "Connection".into(),
            value: "close".into(),
        },
        HttpStep::RespondBodyChunk(JSON_BODY.as_bytes().to_vec()),
        HttpStep::RespondBodyEnd,
    ];
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        // Repeat the same contract if an unexpected connection arrives. The
        // request-count assertion below still exposes that transport bug, while
        // avoiding a misleading JSON-decode failure against an SSE fixture.
        .steps(json_script)
        .spawn()
        .expect("spawn backend");

    let harness = GatewayHarness::builder()
        // Keep the scripted backend cold: binary-mode startup performs an
        // independent capability probe that would be counted as a request.
        .mode_in_process()
        .file_config(response_transformer_sse_policy_file_config(
            backend_port,
            true,
        ))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let client = harness.http_client().expect("client");

    // The exploit shape: client asks for SSE, backend selects ordinary JSON.
    // The response must still be buffered and redacted before any byte crosses.
    let json_response = client
        .request(reqwest::Method::GET, &harness.proxy_url("/api/json"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("gateway returns JSON response");
    assert_eq!(json_response.status(), StatusCode::OK);
    let json_bytes = json_response
        .bytes()
        .await
        .expect("read transformed JSON response");
    let json_body: serde_json::Value =
        serde_json::from_slice(&json_bytes).unwrap_or_else(|error| {
            panic!(
                "transformed response is valid JSON: {error}; body={:?}",
                String::from_utf8_lossy(&json_bytes)
            )
        });
    assert!(
        json_body.get("secret").is_none(),
        "client SSE intent must not bypass the configured redaction"
    );
    assert_eq!(json_body["keep"], "visible");

    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "a successful JSON response must not trigger another backend attempt"
    );
    assert_eq!(
        backend.accepted_connections(),
        1,
        "a successful JSON response must use one backend connection"
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

async fn assert_response_transformer_releases_backend_sse_incrementally(retries_enabled: bool) {
    const EVENT_ONE: &str = "data: {\"part\":1}\n\n";
    const EVENT_TWO: &str = "data: {\"part\":2}\n\n";
    const MID_STREAM_PAUSE: Duration = Duration::from_secs(5);
    const FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(2500);

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let sse_script = vec![
        HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/events")),
        HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        },
        HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "text/event-stream".into(),
        },
        HttpStep::RespondHeader {
            name: "Connection".into(),
            value: "close".into(),
        },
        HttpStep::RespondBodyChunk(EVENT_ONE.as_bytes().to_vec()),
        HttpStep::Sleep(MID_STREAM_PAUSE),
        HttpStep::RespondBodyChunk(EVENT_TWO.as_bytes().to_vec()),
        HttpStep::RespondBodyEnd,
    ];
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps(sse_script)
        .spawn()
        .expect("spawn backend");

    let harness = GatewayHarness::builder()
        // Keep the scripted backend cold: binary-mode startup performs an
        // independent capability probe that would be counted as a request.
        .mode_in_process()
        .file_config(response_transformer_sse_policy_file_config(
            backend_port,
            retries_enabled,
        ))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let client = harness.http_client().expect("client");

    // A real backend event stream remains incremental. Requiring the first
    // event before the backend's pause elapses proves the response was released
    // after headers rather than collected to EOF by the document transformer.
    let started = Instant::now();
    let (mut sse_response, first_chunk) = tokio::time::timeout(FIRST_EVENT_DEADLINE, async {
        let mut response = client
            .request(reqwest::Method::GET, &harness.proxy_url("/api/events"))
            .header("accept", "text/event-stream")
            .send()
            .await
            .expect("gateway returns SSE response headers");
        let first_chunk = response
            .chunk()
            .await
            .expect("read first SSE chunk")
            .expect("stream must not end before the first event");
        (response, first_chunk)
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "first SSE event did not arrive within {FIRST_EVENT_DEADLINE:?} \
                 (elapsed {:?}) — response_transformer buffered the event stream",
            started.elapsed()
        )
    });
    assert_eq!(sse_response.status(), StatusCode::OK);
    assert_eq!(
        sse_response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream")
    );
    let mut sse_body = String::from_utf8_lossy(&first_chunk).into_owned();
    assert!(sse_body.contains("\"part\":1"));
    assert!(
        !sse_body.contains("\"part\":2"),
        "terminal event arrived with the first chunk, indicating buffering"
    );
    tokio::time::timeout(MID_STREAM_PAUSE + Duration::from_secs(5), async {
        while let Some(chunk) = sse_response.chunk().await.expect("read SSE chunk") {
            sse_body.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .expect("SSE stream finishes after backend closes");
    assert!(sse_body.contains("\"part\":2"));

    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "a successful SSE response must not trigger another backend attempt"
    );
    assert_eq!(
        backend.accepted_connections(),
        1,
        "a successful SSE response must use one backend connection"
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn response_transformer_releases_backend_sse_incrementally() {
    assert_response_transformer_releases_backend_sse_incrementally(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn response_transformer_releases_backend_sse_incrementally_without_retries() {
    assert_response_transformer_releases_backend_sse_incrementally(false).await;
}

// ────────────────────────────────────────────────────────────────────────────
// Outbound response policies — client SSE intent cannot waive enforcement.
// ────────────────────────────────────────────────────────────────────────────

fn composed_response_policy_file_config(backend_port: u16) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "composed-response-policy",
            "listen_path": "/api",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "response_body_mode": "stream",
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "plugins": [
                {"plugin_config_id": "validate-response"},
                {"plugin_config_id": "guard-response"}
            ]
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "validate-response",
                "proxy_id": "composed-response-policy",
                "plugin_name": "body_validator",
                "scope": "proxy",
                "enabled": true,
                "config": {"response_required_fields": ["id"]}
            },
            {
                "id": "guard-response",
                "proxy_id": "composed-response-policy",
                "plugin_name": "ai_response_guard",
                "scope": "proxy",
                "enabled": true,
                "config": {"pii_patterns": ["email"], "action": "reject"}
            }
        ]
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

fn strict_response_size_file_config(backend_port: u16) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "strict-response-size",
            "listen_path": "/api",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "response_body_mode": "stream",
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "plugins": [{"plugin_config_id": "strict-response-limit"}]
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "strict-response-limit",
            "proxy_id": "strict-response-size",
            "plugin_name": "response_size_limiting",
            "scope": "proxy",
            "enabled": true,
            "config": {"max_bytes": 32, "require_buffered_check": true}
        }]
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn composed_response_policies_reject_guarded_json_despite_sse_accept() {
    const JSON_BODY: &str =
        r#"{"id":"ok","choices":[{"message":{"content":"alice@example.com"}}]}"#;

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps(vec![
            HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/ordinary")),
            HttpStep::RespondStatus {
                status: 200,
                reason: "OK".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Type".into(),
                value: "application/json; profile=event-stream".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Length".into(),
                value: JSON_BODY.len().to_string(),
            },
            HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            },
            HttpStep::RespondBodyChunk(JSON_BODY.as_bytes().to_vec()),
            HttpStep::RespondBodyEnd,
        ])
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(composed_response_policy_file_config(backend_port))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let response = harness
        .http_client()
        .expect("client")
        .request(reqwest::Method::GET, &harness.proxy_url("/api/ordinary"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("gateway response");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = response.text().await.expect("read rejection body");
    assert!(
        body.contains("AI response blocked by content guard"),
        "the body validator must not mask the active AI guard, body={body:?}"
    );

    assert_eq!(backend.received_requests().await.len(), 1);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn composed_response_policies_reject_genuine_sse_before_commit() {
    const SSE_BODY: &str = "data: {\"id\":\"ok\"}\n\n";

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps(vec![
            HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/events")),
            HttpStep::RespondStatus {
                status: 200,
                reason: "OK".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Type".into(),
                value: "text/event-stream".into(),
            },
            HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            },
            HttpStep::RespondBodyChunk(SSE_BODY.as_bytes().to_vec()),
            HttpStep::RespondBodyEnd,
        ])
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(composed_response_policy_file_config(backend_port))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let response = harness
        .http_client()
        .expect("client")
        .request(reqwest::Method::GET, &harness.proxy_url("/api/events"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("gateway response");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = response.text().await.expect("read rejection body");
    assert!(
        body.contains("event-stream responses require a bounded streaming validator"),
        "genuine SSE must fail before either complete-body policy is waived, body={body:?}"
    );

    assert_eq!(backend.received_requests().await.len(), 1);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn composed_response_policies_do_not_leak_truncated_json_on_backend_disconnect() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps(vec![
            HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/truncated")),
            HttpStep::CloseMidBody {
                status: 200,
                reason: "OK".into(),
                headers: vec![
                    ("Content-Length".into(), "256".into()),
                    (
                        "Content-Type".into(),
                        "application/json; profile=event-stream".into(),
                    ),
                ],
                body_prefix: br#"{"id":"ok","choices":[{"message":{"content":"alice@example.com""#
                    .to_vec(),
                reset: false,
            },
        ])
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(composed_response_policy_file_config(backend_port))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let response = harness
        .http_client()
        .expect("client")
        .request(reqwest::Method::GET, &harness.proxy_url("/api/truncated"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("gateway response");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = response.text().await.expect("read gateway error body");
    assert!(
        !body.contains("alice@example.com"),
        "a buffered backend disconnect must not expose the partial governed body: {body:?}"
    );

    assert_eq!(backend.received_requests().await.len(), 1);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn strict_route_response_limit_rejects_unknown_length_json_despite_sse_accept() {
    const JSON_BODY: &str =
        r#"{"payload":"this body is deliberately larger than thirty-two bytes"}"#;

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .steps(vec![
            HttpStep::ExpectRequest(RequestMatcher::method_path("GET", "/large")),
            HttpStep::RespondStatus {
                status: 200,
                reason: "OK".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Type".into(),
                value: "application/json; profile=event-stream".into(),
            },
            // Deliberately omit Content-Length so only whole-body enforcement
            // can distinguish the strict 32-byte route ceiling from the much
            // larger global streaming response limit.
            HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            },
            HttpStep::RespondBodyChunk(JSON_BODY.as_bytes().to_vec()),
            HttpStep::RespondBodyEnd,
        ])
        .spawn()
        .expect("spawn backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(strict_response_size_file_config(backend_port))
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let response = harness
        .http_client()
        .expect("client")
        .request(reqwest::Method::GET, &harness.proxy_url("/api/large"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("gateway response");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = response.text().await.expect("read rejection body");
    assert!(body.contains("Response body too large"), "body={body:?}");
    assert!(
        body.contains("32"),
        "route limit must be reported: {body:?}"
    );

    assert_eq!(backend.received_requests().await.len(), 1);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

// ai_token_metrics releases origin SSE under retries unless buffering is opted in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ai_token_metrics_retry_sse_release_honors_origin_headers_and_opt_in() {
    const EVENT_ONE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n";
    const EVENT_TWO: &str = concat!(
        "data: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}\n\n",
        "data: [DONE]\n\n"
    );
    const MID_STREAM_PAUSE: Duration = Duration::from_secs(5);
    const FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(2500);

    for retry_first in [false, true] {
        for accept_sse in [false, true] {
            for opt_in in [false, true] {
                let reservation = reserve_port().await.expect("reserve backend port");
                let backend_port = reservation.port;
                let mut scripts = Vec::new();
                if retry_first {
                    scripts.push(vec![
                        HttpStep::ExpectRequest(RequestMatcher::method_path("POST", "/chat")),
                        HttpStep::RespondStatus {
                            status: 503,
                            reason: "Service Unavailable".into(),
                        },
                        HttpStep::RespondHeader {
                            name: "Content-Type".into(),
                            value: "text/event-stream".into(),
                        },
                        HttpStep::RespondHeader {
                            name: "Connection".into(),
                            value: "close".into(),
                        },
                        HttpStep::RespondBodyChunk(b"data: discarded attempt\n\n".to_vec()),
                        HttpStep::RespondBodyEnd,
                    ]);
                }
                scripts.push(vec![
                    HttpStep::ExpectRequest(RequestMatcher::method_path("POST", "/chat")),
                    HttpStep::RespondStatus {
                        status: 200,
                        reason: "OK".into(),
                    },
                    HttpStep::RespondHeader {
                        name: "Content-Type".into(),
                        value: "text/event-stream".into(),
                    },
                    HttpStep::RespondHeader {
                        name: "Connection".into(),
                        value: "close".into(),
                    },
                    HttpStep::RespondBodyChunk(EVENT_ONE.as_bytes().to_vec()),
                    HttpStep::Sleep(MID_STREAM_PAUSE),
                    HttpStep::RespondBodyChunk(EVENT_TWO.as_bytes().to_vec()),
                    HttpStep::RespondBodyEnd,
                ]);
                let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
                    .connection_scripts(scripts)
                    .spawn()
                    .expect("spawn backend");
                let config = json!({
                    "version": "1",
                    "proxies": [{
                        "id": "token-retry",
                        "listen_path": "/chat",
                        "backend_scheme": "http",
                        "backend_host": "127.0.0.1",
                        "backend_port": backend_port,
                        "strip_listen_path": false,
                        "backend_read_timeout_ms": 0,
                        "retry": {
                            "max_retries": 2,
                            "retryable_status_codes": [503],
                            "retryable_methods": ["POST"],
                            "retry_on_connect_failure": false,
                        },
                        "plugins": [{"plugin_config_id": "tokens"}],
                    }],
                    "consumers": [],
                    "upstreams": [],
                    "plugin_configs": [{
                        "id": "tokens",
                        "proxy_id": "token-retry",
                        "plugin_name": "ai_token_metrics",
                        "scope": "proxy",
                        "enabled": true,
                        "config": {"buffer_streaming_responses": opt_in},
                    }],
                });
                // In-process startup keeps capability probes from consuming
                // a scripted attempt; only the test's POST reaches the fixture.
                let harness = GatewayHarness::builder()
                    .mode_in_process()
                    .file_config(to_file_mode_yaml(&config))
                    .pool_warmup_enabled(false)
                    .spawn()
                    .await
                    .expect("spawn gateway");
                let request_body = json!({
                    "stream": true,
                    "messages": [{"role": "user", "content": "hello"}]
                })
                .to_string();
                let client = harness.http_client().expect("client");
                let mut request = client
                    .request(reqwest::Method::POST, &harness.proxy_url("/chat"))
                    .header("content-type", "application/json")
                    .body(request_body.clone());
                if accept_sse {
                    request = request.header("accept", "text/event-stream");
                }
                let started = Instant::now();
                let deadline = if opt_in {
                    MID_STREAM_PAUSE + Duration::from_secs(5)
                } else {
                    FIRST_EVENT_DEADLINE
                };
                let (mut response, mut body) = tokio::time::timeout(deadline, async {
                    let mut response = request.send().await.expect("response headers");
                    assert_eq!(response.status(), StatusCode::OK);
                    let mut body = Vec::new();
                    while body.len() < EVENT_ONE.len() {
                        let chunk = response.chunk().await.expect("read event").expect("event");
                        body.extend_from_slice(&chunk);
                    }
                    (response, body)
                })
                .await
                .expect("first event arrives within the configured delivery deadline");
                if opt_in {
                    assert!(started.elapsed() >= MID_STREAM_PAUSE);
                } else {
                    assert_eq!(body, EVENT_ONE.as_bytes());
                }
                tokio::time::timeout(MID_STREAM_PAUSE + Duration::from_secs(5), async {
                    while let Some(chunk) = response.chunk().await.expect("drain SSE") {
                        body.extend_from_slice(&chunk);
                    }
                })
                .await
                .expect("stream finishes");
                assert_eq!(body, format!("{EVENT_ONE}{EVENT_TWO}").as_bytes());
                let requests = backend.received_requests().await;
                assert_eq!(requests.len(), if retry_first { 2 } else { 1 });
                for forwarded in requests {
                    assert_eq!(forwarded.complete_body(), Some(request_body.as_bytes()));
                    assert_eq!(
                        forwarded.header("accept") == Some("text/event-stream"),
                        accept_sse
                    );
                }
                backend.assert_no_matcher_mismatches().await;
                backend.assert_no_step_errors().await;
            }
        }
    }
}

// ai_token_metrics meters AWS event-stream (Bedrock InvokeModelWithResponseStream
// / ConverseStream) incrementally, so a retry-enabled route must release it to
// stream exactly like SSE (PR #6857 review MUSE-1). The AWS SDK sends neither
// `Accept: text/event-stream` nor `stream: true`, so only the post-header
// retry-release vote can keep the stream live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ai_token_metrics_retry_releases_aws_event_stream() {
    use base64::Engine;

    const MID_STREAM_PAUSE: Duration = Duration::from_secs(5);
    const FIRST_MESSAGE_DEADLINE: Duration = Duration::from_millis(2500);
    let bedrock_message = |inner: serde_json::Value| {
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&inner).expect("inner chunk"));
        let payload = serde_json::to_vec(&json!({"bytes": encoded})).expect("payload");
        ferrum_edge::_test_support::encode_aws_event_stream_message_for_test(b"", &payload)
    };
    let first = bedrock_message(json!({
        "type": "content_block_delta",
        "delta": {"type": "text_delta", "text": "hello"}
    }));
    let last = bedrock_message(json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 30, "outputTokenCount": 20}
    }));

    for retry_first in [false, true] {
        let reservation = reserve_port().await.expect("reserve backend port");
        let backend_port = reservation.port;
        let mut scripts = Vec::new();
        if retry_first {
            scripts.push(vec![
                HttpStep::ExpectRequest(RequestMatcher::method_path("POST", "/invoke")),
                HttpStep::RespondStatus {
                    status: 503,
                    reason: "Service Unavailable".into(),
                },
                HttpStep::RespondHeader {
                    name: "Connection".into(),
                    value: "close".into(),
                },
                HttpStep::RespondBodyChunk(b"{}".to_vec()),
                HttpStep::RespondBodyEnd,
            ]);
        }
        scripts.push(vec![
            HttpStep::ExpectRequest(RequestMatcher::method_path("POST", "/invoke")),
            HttpStep::RespondStatus {
                status: 200,
                reason: "OK".into(),
            },
            HttpStep::RespondHeader {
                name: "Content-Type".into(),
                value: "application/vnd.amazon.eventstream".into(),
            },
            HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            },
            HttpStep::RespondBodyChunk(first.clone()),
            HttpStep::Sleep(MID_STREAM_PAUSE),
            HttpStep::RespondBodyChunk(last.clone()),
            HttpStep::RespondBodyEnd,
        ]);
        let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
            .connection_scripts(scripts)
            .spawn()
            .expect("spawn backend");
        let config = json!({
            "version": "1",
            "proxies": [{
                "id": "token-retry-aws",
                "listen_path": "/invoke",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": false,
                "backend_read_timeout_ms": 0,
                "retry": {
                    "max_retries": 2,
                    "retryable_status_codes": [503],
                    "retryable_methods": ["POST"],
                    "retry_on_connect_failure": false,
                },
                "plugins": [{"plugin_config_id": "tokens"}],
            }],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": [{
                "id": "tokens",
                "proxy_id": "token-retry-aws",
                "plugin_name": "ai_token_metrics",
                "scope": "proxy",
                "enabled": true,
                "config": {},
            }],
        });
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(to_file_mode_yaml(&config))
            .pool_warmup_enabled(false)
            .spawn()
            .await
            .expect("spawn gateway");
        let request_body = json!({"inputText": "hello"}).to_string();
        let client = harness.http_client().expect("client");
        let request = client
            .request(reqwest::Method::POST, &harness.proxy_url("/invoke"))
            .header("content-type", "application/json")
            .body(request_body.clone());
        let (mut response, mut body) = tokio::time::timeout(FIRST_MESSAGE_DEADLINE, async {
            let mut response = request.send().await.expect("response headers");
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = Vec::new();
            while body.len() < first.len() {
                let chunk = response
                    .chunk()
                    .await
                    .expect("read message")
                    .expect("message");
                body.extend_from_slice(&chunk);
            }
            (response, body)
        })
        .await
        .expect("first event-stream message arrives before the backend's mid-stream pause ends");
        assert_eq!(body, first, "retry_first={retry_first}");
        tokio::time::timeout(MID_STREAM_PAUSE + Duration::from_secs(5), async {
            while let Some(chunk) = response.chunk().await.expect("drain event stream") {
                body.extend_from_slice(&chunk);
            }
        })
        .await
        .expect("stream finishes");
        let mut expected = first.clone();
        expected.extend_from_slice(&last);
        assert_eq!(body, expected, "every byte is forwarded unchanged");
        assert_eq!(
            backend.received_requests().await.len(),
            if retry_first { 2 } else { 1 }
        );
        backend.assert_no_matcher_mismatches().await;
        backend.assert_no_step_errors().await;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// a2a_gateway + retries — unexpected SSE must stream incrementally (#2169).
// ────────────────────────────────────────────────────────────────────────────
//
// `a2a_gateway` classifies `message/send` as non-streaming, making it an
// active response-buffering plugin for the request. With connection-failure
// retries configured, the proxy hands the buffer→stream downgrade a
// retry-marked decision context, and an inherently streaming response can be
// released only when every active buffering plugin implements the retry
// release hooks. Before the fix the plugin lacked them, so an unexpected
// `text/event-stream` response was collected to EOF: no incremental delivery,
// TTFB equal to the full stream duration, and a 502 once the response cap was
// hit.
//
// The scripted backend writes one SSE event, holds the connection open for
// several seconds, then writes the terminal event and closes. Incremental
// delivery is proven by requiring status + headers + the first event well
// before the backend's mid-stream pause elapses — a buffered response cannot
// yield any client bytes until the backend closes the stream.
//
// Fixture note (#3431): these two tests used to drive a raw `ScriptedTcpBackend`
// with `ReadUntil("\r\n\r\n")` followed by a fixed `ReadExact(body.len())`, and
// ran against a binary-mode gateway. Binary-mode startup performs a backend
// capability refresh whose h2c prior-knowledge probe opens a second connection
// to every plaintext HTTP backend; the HTTP/2 client preface
// (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) satisfies the `\r\n\r\n` needle, so the
// script then sat in `ReadExact` on the probe's SETTINGS bytes and short-read
// when the probe hung up ("short read: expected 98, got 62"). Whether that
// close landed before `assert_no_step_errors()` was pure timing, which is what
// made the failure intermittent. Both tests now use the request-aware
// `ScriptedHttp1Backend` (it decodes the real request framing and captures the
// body) on an in-process harness, which keeps the backend cold — matching the
// sibling SSE streaming tests above — and assert a single backend connection so
// a reintroduced stray dial fails loudly instead of corrupting the script.

fn a2a_retry_file_config(backend_port: u16, mut plugin_config: serde_json::Value) -> String {
    if plugin_config.get("discovery").is_none() {
        plugin_config["discovery"] = json!({"rewrite_agent_card_urls": false});
    }
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "a2a-retry",
            "listen_path": "/a2a",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": false,
            "backend_connect_timeout_ms": 2000,
            // Disabled: the SSE script intentionally pauses mid-stream for
            // longer than the scaffolding's usual 5s read timeout.
            "backend_read_timeout_ms": 0,
            "backend_write_timeout_ms": 5000,
            "retry": {
                "max_retries": 1,
                "retry_on_connect_failure": true,
            },
            "plugins": [{"plugin_config_id": "a2a"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "a2a",
            "proxy_id": "a2a-retry",
            "plugin_name": "a2a_gateway",
            "scope": "proxy",
            "enabled": true,
            "config": plugin_config,
        }],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn a2a_retry_configured_unexpected_sse_streams_incrementally() {
    const EVENT_ONE: &str = "data: {\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"kind\":\"status-update\",\"taskId\":\"task-1\"}}\n\n";
    const EVENT_TWO: &str = "data: {\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"kind\":\"status-update\",\"final\":true}}\n\n";
    // Long enough that a force-buffered response (which yields nothing until
    // backend close) cannot satisfy the first-event deadline below even on a
    // slow CI machine.
    const MID_STREAM_PAUSE: Duration = Duration::from_secs(5);
    const FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(2500);

    let request_body = json!({
        "jsonrpc": "2.0",
        "id": "1",
        "method": "message/send",
        "params": {"message": {"role": "user", "parts": []}}
    })
    .to_string();

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "POST", "/a2a",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "text/event-stream".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Connection".into(),
            value: "close".into(),
        })
        .step(HttpStep::RespondBodyChunk(EVENT_ONE.as_bytes().to_vec()))
        .step(HttpStep::Sleep(MID_STREAM_PAUSE))
        .step(HttpStep::RespondBodyChunk(EVENT_TWO.as_bytes().to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    let yaml = a2a_retry_file_config(backend_port, json!({}));
    let harness = GatewayHarness::builder()
        // Keep the scripted backend cold: binary-mode startup performs an
        // independent h2c capability probe that opens a second backend
        // connection (see the fixture note above).
        .mode_in_process()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let (mut response, first_chunk) = tokio::time::timeout(FIRST_EVENT_DEADLINE, async {
        let mut response = client
            .request(reqwest::Method::POST, &harness.proxy_url("/a2a"))
            .header("content-type", "application/json")
            .body(request_body.clone())
            .send()
            .await
            .expect("gateway returns response headers");
        let first_chunk = response
            .chunk()
            .await
            .expect("read first SSE chunk")
            .expect("stream must not end before the first event");
        (response, first_chunk)
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "first SSE event did not arrive within {FIRST_EVENT_DEADLINE:?} \
             (elapsed {:?}) — the retry-marked decision context force-buffered \
             the event-stream response instead of releasing it",
            started.elapsed()
        )
    });

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream"),
    );
    let mut body = String::from_utf8_lossy(&first_chunk).into_owned();
    assert!(
        body.contains("status-update"),
        "first chunk should carry the first SSE event, got: {body:?}"
    );
    assert!(
        !body.contains("\"final\":true"),
        "terminal event must not have been delivered yet — receiving both \
         events at once means the response was buffered, got: {body:?}"
    );

    // Drain the rest of the stream: the terminal event must arrive after the
    // backend's pause, completing the incremental delivery.
    let drained = tokio::time::timeout(MID_STREAM_PAUSE + Duration::from_secs(5), async {
        while let Some(chunk) = response.chunk().await.expect("read SSE chunk") {
            body.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "stream should end after the backend closes"
    );
    assert!(
        body.contains("\"final\":true"),
        "terminal SSE event should arrive after the pause, got: {body:?}"
    );

    // The fixture parsed real HTTP framing, so the forwarded request itself is
    // now assertable: exactly one backend connection carrying exactly one
    // `POST /a2a` whose body is the untouched JSON-RPC envelope. A stray
    // connection (the old flake) or a mangled body now fails here rather than
    // corrupting the script.
    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "a released SSE response must not trigger another backend attempt: {requests:?}"
    );
    assert_eq!(
        backend.accepted_connections(),
        1,
        "the a2a SSE flow must use exactly one backend connection"
    );
    let forwarded = &requests[0];
    assert_eq!(forwarded.method, "POST");
    assert_eq!(forwarded.path, "/a2a");
    assert!(
        !forwarded.body_truncated,
        "the fixture could not capture the forwarded body losslessly; \
         partial capture was {:?}",
        String::from_utf8_lossy(&forwarded.body)
    );
    assert_eq!(
        String::from_utf8_lossy(&forwarded.body),
        request_body,
        "the JSON-RPC request body must reach the backend byte-for-byte"
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

// Companion retention guard: with the same retry configuration, a JSON
// response must stay on the buffered path so Agent Card URL rewriting (and
// metadata extraction) keep working — the retry release is SSE-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn a2a_retry_configured_json_agent_card_is_still_rewritten() {
    let card_body = json!({
        "protocolVersion": "0.3.0",
        "name": "planner",
        "description": "planning agent",
        "url": "https://planner.internal/a2a"
    })
    .to_string();

    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET",
            "/a2a/.well-known/agent-card.json",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "application/json".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: card_body.len().to_string(),
        })
        .step(HttpStep::RespondHeader {
            name: "Connection".into(),
            value: "close".into(),
        })
        .step(HttpStep::RespondBodyChunk(card_body.as_bytes().to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    let yaml = a2a_retry_file_config(
        backend_port,
        json!({
            "discovery": {"public_base_url": "https://gateway.example.com"}
        }),
    );
    let harness = GatewayHarness::builder()
        // Same reason as the SSE sibling: keep the scripted backend cold so
        // the startup h2c capability probe cannot consume the script.
        .mode_in_process()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/a2a/.well-known/agent-card.json"))
        .await
        .expect("gateway returns agent card");
    assert_eq!(resp.status, StatusCode::OK);
    let card: serde_json::Value =
        serde_json::from_str(&resp.body_text()).expect("agent card should be JSON");
    assert_eq!(
        card["url"], "https://gateway.example.com/a2a",
        "agent card URL must be rewritten — the buffered JSON path must not \
         be released under retries"
    );

    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "the agent-card fetch must reach the backend exactly once: {requests:?}"
    );
    assert_eq!(
        backend.accepted_connections(),
        1,
        "the agent-card flow must use exactly one backend connection"
    );
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

// ────────────────────────────────────────────────────────────────────────────
// HTTPS backend against a plaintext origin → tls_error, not connection_refused.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn https_backend_plaintext_origin_classifies_as_tls_error() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .step(TcpStep::ReadExact(5))
        .step(TcpStep::Write(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ))
        .step(TcpStep::Drop)
        .spawn()
        .expect("spawn plaintext origin");

    let yaml = file_mode_yaml_with_stdout_logging(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_tls_verify_server_cert": false,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/tls"))
        .await
        .expect("gateway returns a response");
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY);

    let logs = harness
        .wait_for_log_contains(
            |logs| has_json_error_class(logs, "tls_error"),
            Duration::from_secs(8),
        )
        .await;
    assert!(
        has_json_error_class(&logs, "tls_error"),
        "HTTPS to a plaintext origin must classify as tls_error; got:\n{logs}"
    );
    assert!(
        !has_json_error_class(&logs, "connection_refused"),
        "TLS handshake after TCP connect must not be labeled connection_refused; got:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// WebSocket post-upgrade protocol junk → protocol_error on TransactionSummary.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn websocket_post_upgrade_junk_sets_protocol_error_class() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondWebSocketUpgrade)
        .step(HttpStep::HoldUntilPeerClose)
        .spawn()
        .expect("spawn websocket backend");

    let yaml = file_mode_yaml_with_stdout_logging(backend_port, json!({}));
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let url = ws_proxy_url(&harness, "/api/chat");
    let (ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("websocket upgrade through gateway");
    let mut raw = ws.into_inner();
    raw.write_all(b"\x00\xffJUNKJUNKNOTAFRAME")
        .await
        .expect("write protocol junk");
    let _ = raw.flush().await;
    drop(raw);

    let logs = harness
        .wait_for_log_contains(
            |logs| has_json_error_class(logs, "protocol_error"),
            Duration::from_secs(8),
        )
        .await;
    assert!(
        has_json_error_class(&logs, "protocol_error"),
        "post-upgrade WebSocket junk must set error_class=protocol_error; got:\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// WebSocket backend RST after upgrade → connection_reset on TransactionSummary.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn websocket_backend_rst_after_upgrade_sets_connection_reset_class() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondWebSocketUpgrade)
        .step(HttpStep::Reset)
        .spawn()
        .expect("spawn websocket backend");

    let yaml = file_mode_yaml_with_stdout_logging(backend_port, json!({}));
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let url = ws_proxy_url(&harness, "/api/chat");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("websocket upgrade through gateway");
    let _ = futures_util::StreamExt::next(&mut ws).await;
    drop(ws);

    let logs = harness
        .wait_for_log_contains(
            |logs| has_json_error_class(logs, "connection_reset"),
            Duration::from_secs(8),
        )
        .await;
    assert!(
        has_json_error_class(&logs, "connection_reset"),
        "backend RST after WebSocket upgrade must set error_class=connection_reset; got:\n{logs}"
    );
}

const UPLOAD_STALL_BYTES: usize = 8 * 1024 * 1024;

const SSE_FIRST_EVENT: &[u8] = b"data: hello\r\n\n";

// Pin the listener before accept so the backend cannot autotune a large receive
// window. The upload remains larger than ordinary sender buffers, guaranteeing
// that a backend which never reads eventually backpressures the upload pump.
const BACKEND_RECEIVE_BUFFER_BYTES: usize = 1024;

fn has_read_write_timeout_class(logs: &str) -> bool {
    logs.contains("\"body_error_class\":\"read_write_timeout\"")
        || logs.contains("\\\"body_error_class\\\":\\\"read_write_timeout\\\"")
        || logs.contains("\"error_class\":\"read_write_timeout\"")
        || logs.contains("\\\"error_class\\\":\\\"read_write_timeout\\\"")
}

async fn collect_read_write_timeout_logs(harness: &GatewayHarness) -> String {
    if let Ok(url) = harness.admin_url("/health").parse::<reqwest::Url>() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(500))
            .build()
            .expect("reqwest client");
        for _ in 0..2 {
            let _ = client.get(url.clone()).send().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let logs = require_logs(harness);
        if has_read_write_timeout_class(&logs) || Instant::now() >= deadline {
            return logs;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn file_mode_yaml_with_timeouts_and_access_log(
    port: u16,
    read_timeout_ms: u64,
    write_timeout_ms: u64,
) -> String {
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [{
            "id": "scripted",
            "listen_path": "/api",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": read_timeout_ms,
            "backend_write_timeout_ms": write_timeout_ms,
        }],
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

// #4055: HTTP/1.1 POST against a backend that accepts and never reads must
// 504 near `backend_write_timeout_ms`. `HttpStep::ExpectRequest` drains the
// body, so the fixture is raw TCP Sleep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_backend_write_timeout_maps_to_504_backend_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .receive_buffer_size(BACKEND_RECEIVE_BUFFER_BYTES)
        .step(TcpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let write_timeout_ms: u64 = 800;
    let yaml = file_mode_yaml_with_timeouts_and_access_log(backend_port, 8_000, write_timeout_ms);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(harness.proxy_url("/api/twrite"))
        .header("content-type", "application/octet-stream")
        .body(vec![b'x'; UPLOAD_STALL_BYTES])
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
        "expected 504 for a live backend write timeout, got {status} body={body}"
    );
    assert_eq!(
        gateway_error.as_deref(),
        Some("backend_timeout"),
        "timeout must carry X-Gateway-Error=backend_timeout, body={body}"
    );
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);

    let logs = collect_read_write_timeout_logs(&harness).await;
    assert!(
        has_read_write_timeout_class(&logs),
        "write timeout must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4411: the issue's own reproduction, on the bundled HTTP client's HTTP/1.1
// backend path. 2 MiB with no receive-window pin fits inside the loopback send
// buffer plus the never-reading peer's initial receive window, so the upload
// pump reaches a clean EOS with no bridge backpressure and the pre-EOS idle arm
// can never fire. Only the post-EOS send-queue drain bound produces the 504,
// and on this path only because vendored reqwest patch 004 reports the dialed
// socket (`docs/upstream-reqwest-patches/004-connection-established-fd/`).
const KERNEL_ABSORB_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_kernel_absorb_write_timeout_maps_to_504_backend_timeout() {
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
    let yaml = file_mode_yaml_with_timeouts_and_access_log(backend_port, 8_000, write_timeout_ms);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let resp = client
        .as_reqwest()
        .post(harness.proxy_url("/api/twrite"))
        .header("content-type", "application/octet-stream")
        .header("expect", "")
        .body(vec![b'x'; KERNEL_ABSORB_UPLOAD_BYTES])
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
        "kernel-absorbed never-read POST must be 504, got {status} body={body}"
    );
    assert_eq!(
        gateway_error.as_deref(),
        Some("backend_timeout"),
        "timeout must carry X-Gateway-Error=backend_timeout, body={body}"
    );
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);
    assert_timeout_envelope(elapsed, write_timeout_ms);

    let logs = collect_read_write_timeout_logs(&harness).await;
    assert!(
        has_read_write_timeout_class(&logs),
        "write timeout must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #8062: with `backend_write_timeout_ms: 0` and no authorization lifetime an
// HTTP/1.1 upload is unpumped: the backend transport's own connection task
// owns the client body. A client that stops sending mid-body gets the
// gateway's response at `backend_read_timeout_ms`, and the gateway will not
// read the rest of that body, so the client connection must close right after
// the response (RFC 9112 §9.6) and say so with `Connection: close`. Before the
// fix the transport task stayed parked on the client body after the
// dispatcher gave up, so both the client connection and the backend connection
// stayed open until the client hung up.
async fn serve_upload_holding_origin(
    listener: tokio::net::TcpListener,
    request_connection_closed: tokio::sync::mpsc::UnboundedSender<()>,
) {
    use tokio::io::AsyncReadExt;

    while let Ok((mut stream, _)) = listener.accept().await {
        let closed = request_connection_closed.clone();
        tokio::spawn(async move {
            // Read the head, then keep reading whatever body arrives and never
            // answer. Only a proxied request counts: file mode's capability
            // refresh also dials this port with the h2c preface.
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            if seen.starts_with(b"POST /upload ") {
                let _ = closed.send(());
            }
        });
    }
}

/// Read a response until the gateway closes the connection. Returns the
/// response bytes and how long after the first response byte the gateway closed
/// the connection (`None`: still open after `wait`).
async fn read_response_until_close<R>(reader: &mut R, wait: Duration) -> (Vec<u8>, Option<Duration>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut response = Vec::new();
    let mut first_byte_at = None;
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout_at(deadline, reader.read(&mut buf)).await {
            Err(_) => return (response, None),
            Ok(Ok(0)) | Ok(Err(_)) => {
                let closed_after = first_byte_at
                    .map(|at: Instant| at.elapsed())
                    .unwrap_or_default();
                return (response, Some(closed_after));
            }
            Ok(Ok(n)) => {
                first_byte_at.get_or_insert_with(Instant::now);
                response.extend_from_slice(&buf[..n]);
            }
        }
    }
}

/// Send an upload that declares far more body than it sends, then stall.
/// Returns what [`read_response_until_close`] saw.
pub(super) async fn stalled_upload_exchange(
    proxy_addr: &str,
    client_requests_close: bool,
    wait: Duration,
) -> (Vec<u8>, Option<Duration>) {
    let mut stream = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect to the gateway");
    let connection = if client_requests_close {
        "Connection: close\r\n"
    } else {
        ""
    };
    let head = format!(
        "POST /api/upload HTTP/1.1\r\nHost: upload.test\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: 1000000\r\n{connection}\r\n"
    );
    stream
        .write_all(head.as_bytes())
        .await
        .expect("write request head");
    stream
        .write_all(b"0123456789")
        .await
        .expect("write the first body bytes");
    // The client keeps its write side open and sends nothing more.
    read_response_until_close(&mut stream, wait).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_unpumped_stalled_upload_closes_the_client_connection_after_the_response() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let (closed_tx, mut closed_rx) = tokio::sync::mpsc::unbounded_channel();
    let _backend = tokio::spawn(serve_upload_holding_origin(
        reservation.into_listener(),
        closed_tx,
    ));

    let read_timeout_ms: u64 = 1_000;
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_read_timeout_ms": read_timeout_ms,
            "backend_write_timeout_ms": 0,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let proxy_addr = harness
        .proxy_base_url()
        .trim_start_matches("http://")
        .to_owned();

    // Both with and without the client's own `Connection: close`: the
    // issue's reproduction sent it, and a keep-alive client must not be left
    // holding a connection the gateway will never read again either.
    for client_requests_close in [true, false] {
        let (response, closed_after) =
            stalled_upload_exchange(&proxy_addr, client_requests_close, Duration::from_secs(15))
                .await;
        let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(
            text.starts_with("http/1.1 408 "),
            "a client that stalls its own upload gets the neutral 408 \
             (client_requests_close={client_requests_close}): {text}"
        );
        let head = text.split("\r\n\r\n").next().unwrap_or_default();
        assert!(
            head.lines().any(|line| line == "connection: close"),
            "the response must announce the close (client_requests_close={client_requests_close}): {head}"
        );
        let closed_after = closed_after.unwrap_or_else(|| {
            panic!(
                "the gateway kept the client connection open after its response \
                 (client_requests_close={client_requests_close})"
            )
        });
        assert!(
            closed_after <= Duration::from_secs(5),
            "the client connection must close promptly after the response, took {closed_after:?} \
             (client_requests_close={client_requests_close})"
        );
        // The backend request ends too: nothing keeps the released upload.
        tokio::time::timeout(Duration::from_secs(5), closed_rx.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "the backend connection carrying the released upload stayed open \
                     (client_requests_close={client_requests_close})"
                )
            })
            .expect("backend still running");
    }
}

/// Read one HTTP/1.1 response with a `Content-Length` body. Returns the
/// lower-cased head and body, or `None` if the connection closed or `wait`
/// passed first.
async fn read_one_content_length_response<R>(stream: &mut R, wait: Duration) -> Option<String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let deadline = tokio::time::Instant::now() + wait;
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&seen).to_ascii_lowercase();
        if let Some(head_end) = text.find("\r\n\r\n") {
            let body_len = text[..head_end]
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if seen.len() >= head_end + 4 + body_len {
                return Some(text);
            }
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Err(_) | Ok(Ok(0)) | Ok(Err(_)) => return None,
            Ok(Ok(n)) => seen.extend_from_slice(&buf[..n]),
        }
    }
}

// #8062 counterpart: an upload the client finished is not released. The
// backend timing out afterwards is the backend's fault, the gateway read the
// whole request, and the keep-alive connection must carry the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_unpumped_complete_upload_keeps_the_connection_after_a_backend_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let (closed_tx, _closed_rx) = tokio::sync::mpsc::unbounded_channel();
    let _backend = tokio::spawn(serve_upload_holding_origin(
        reservation.into_listener(),
        closed_tx,
    ));

    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_read_timeout_ms": 1_000,
            "backend_write_timeout_ms": 0,
        }),
    );
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let proxy_addr = harness
        .proxy_base_url()
        .trim_start_matches("http://")
        .to_owned();

    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect to the gateway");
    for attempt in 1..=2 {
        stream
            .write_all(
                b"POST /api/upload HTTP/1.1\r\nHost: upload.test\r\n\
                  Content-Type: application/octet-stream\r\nContent-Length: 10\r\n\r\n\
                  0123456789",
            )
            .await
            .unwrap_or_else(|err| {
                panic!("request {attempt}: the connection must still accept a request: {err}")
            });
        let text = read_one_content_length_response(&mut stream, Duration::from_secs(15))
            .await
            .unwrap_or_else(|| {
                panic!("request {attempt}: expected a complete response on the same connection")
            });
        assert!(
            text.starts_with("http/1.1 504 "),
            "request {attempt}: a backend that never answers a finished upload is the backend's \
             timeout: {text}"
        );
        let head = text.split("\r\n\r\n").next().unwrap_or_default();
        assert!(
            !head.lines().any(|line| line == "connection: close"),
            "request {attempt}: a fully read request keeps its connection: {head}"
        );
    }
}

// #8096: the same release with a TLS backend that stopped reading. The
// backend connection cannot finish closing (`close_notify` has nowhere to go),
// so its connection task keeps the request body for as long as the backend
// keeps the socket open. The client connection must not wait for that.

/// Far more than the socket buffers between the client and the backend hold.
const UNREAD_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// A TLS HTTP/1.1 backend that reads the request head, writes `answer`, and
/// then neither reads nor closes the connection.
fn tls_origin_that_stops_reading(
    listener: tokio::net::TcpListener,
    answer: Option<&[u8]>,
) -> ScriptedTlsBackend {
    // Accepted sockets inherit this, so the upload backs up right away.
    socket2::SockRef::from(&listener)
        .set_recv_buffer_size(16 * 1024)
        .expect("small backend receive buffer");
    let ca = TestCa::new("scripted-tls-stopped-reader").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let mut builder = ScriptedTlsBackend::builder(
        listener,
        TlsConfig::new(cert, key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()));
    if let Some(answer) = answer {
        builder = builder.step(TcpStep::Write(answer.to_vec()));
    }
    builder
        .step(TcpStep::Sleep(Duration::from_secs(120)))
        .spawn()
        .expect("spawn backend")
}

/// A gateway that forwards uploads to that backend without the upload pump.
/// `max_request_body_bytes` picks the adapter: `0` only counts the upload.
async fn spawn_unpumped_tls_upload_gateway(
    backend_port: u16,
    read_timeout_ms: u64,
    max_request_body_bytes: usize,
) -> GatewayHarness {
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_tls_verify_server_cert": false,
            "pool_enable_http2": false,
            "backend_read_timeout_ms": read_timeout_ms,
            "backend_write_timeout_ms": 0,
        }),
    );
    GatewayHarness::builder()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .env(
            "FERRUM_MAX_REQUEST_BODY_SIZE_BYTES",
            max_request_body_bytes.to_string(),
        )
        .spawn()
        .await
        .expect("spawn gateway")
}

/// Upload [`UNREAD_UPLOAD_BYTES`] on a new connection from a background task,
/// so the caller can read the response while the upload is still blocked.
async fn start_unread_upload(
    harness: &GatewayHarness,
) -> (
    tokio::net::tcp::OwnedReadHalf,
    tokio::task::JoinHandle<tokio::net::tcp::OwnedWriteHalf>,
) {
    let proxy_addr = harness.proxy_base_url().trim_start_matches("http://");
    let (reader, mut writer) = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect to the gateway")
        .into_split();
    let upload = tokio::spawn(async move {
        let head = format!(
            "POST /api/upload HTTP/1.1\r\nHost: upload.test\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: {UNREAD_UPLOAD_BYTES}\r\n\r\n"
        );
        let chunk = vec![b'x'; 64 * 1024];
        let mut open = writer.write_all(head.as_bytes()).await.is_ok();
        let mut sent = 0;
        while open && sent < UNREAD_UPLOAD_BYTES {
            open = writer.write_all(&chunk).await.is_ok();
            sent += chunk.len();
        }
        // Handed back rather than dropped, which would end the client's side.
        writer
    });
    (reader, upload)
}

async fn h1_tls_backend_that_stops_reading_does_not_hold_the_client(max_request_body_bytes: usize) {
    let case = format!("max_request_body_bytes={max_request_body_bytes}");
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = tls_origin_that_stops_reading(reservation.into_listener(), None);
    let harness =
        spawn_unpumped_tls_upload_gateway(backend_port, 2_000, max_request_body_bytes).await;

    let (mut reader, upload) = start_unread_upload(&harness).await;
    let (response, closed_after) =
        read_response_until_close(&mut reader, Duration::from_secs(20)).await;
    upload.abort();

    let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(
        text.starts_with("http/1.1 504 "),
        "{case}: a backend that stops reading the upload is the backend's timeout: {text}"
    );
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    assert!(
        head.lines().any(|line| line == "connection: close"),
        "{case}: the response must announce the close: {head}"
    );
    let closed_after = closed_after.unwrap_or_else(|| {
        panic!("{case}: the client connection stayed open behind the stuck backend connection")
    });
    assert!(
        closed_after <= Duration::from_secs(5),
        "{case}: the client connection must close promptly after the response, took {closed_after:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_tls_stopped_reader_releases_the_client_connection_of_a_counted_upload() {
    h1_tls_backend_that_stops_reading_does_not_hold_the_client(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_tls_stopped_reader_releases_the_client_connection_of_a_size_limited_upload() {
    h1_tls_backend_that_stops_reading_does_not_hold_the_client(4 * UNREAD_UPLOAD_BYTES).await;
}

// #8096 counterpart: releasing the upload must not cost the client a response
// the backend did send. This one answers in full from the request head alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_tls_stopped_reader_still_delivers_a_complete_early_response() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = tls_origin_that_stops_reading(
        reservation.into_listener(),
        Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\nearly",
        ),
    );
    let harness = spawn_unpumped_tls_upload_gateway(backend_port, 5_000, 0).await;

    let (mut reader, upload) = start_unread_upload(&harness).await;
    let response = read_one_content_length_response(&mut reader, Duration::from_secs(15)).await;
    upload.abort();

    let response = response.expect("the backend's early response must reach the client");
    assert!(response.starts_with("http/1.1 200 "), "{response}");
    assert!(response.ends_with("\r\n\r\nearly"), "{response}");
}

// #4057: SSE headers + one event + stall. Headers are already committed, so
// the client sees 200 then an abort near the idle read watermark. Access log
// must be `body_error_class=read_write_timeout`, not `request_error`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_sse_stall_after_first_event_classifies_read_write_timeout() {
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
        .step(HttpStep::RespondBodyChunk(SSE_FIRST_EVENT.to_vec()))
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let yaml = file_mode_yaml_with_timeouts_and_access_log(backend_port, read_timeout_ms, 5_000);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .as_reqwest()
        .get(harness.proxy_url("/api/ssestall"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("headers");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "committed SSE headers must be 200, not a 504"
    );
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
        Ok(Ok(())) => panic!(
            "SSE stall closed cleanly instead of aborting as a read timeout; \
             stall_elapsed={stall_elapsed:?}"
        ),
        Ok(Err(_)) | Err(_) => {
            assert_timeout_envelope(stall_elapsed, read_timeout_ms);
        }
    }

    let logs = collect_read_write_timeout_logs(&harness).await;
    assert!(
        has_read_write_timeout_class(&logs),
        "SSE stall after headers must classify as read_write_timeout, not \
         request_error; logs:\n{logs}"
    );
    assert!(
        !logs.contains("\"body_error_class\":\"request_error\"")
            && !logs.contains("\\\"body_error_class\\\":\\\"request_error\\\""),
        "must not keep the pre-fix request_error class; logs:\n{logs}"
    );
}

// Companion of the SSE stall: gaps under the idle watermark must complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_progressing_sse_survives_idle_read_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let body = b"data: a\n\ndata: b\n\ndata: c\n\n".to_vec();
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::TrickleBody {
            status: 200,
            reason: "OK".into(),
            headers: vec![("Content-Type".into(), "text/event-stream".into())],
            body,
            chunk_size: 8,
            pause: Duration::from_millis(200),
        })
        .spawn()
        .expect("spawn");

    let yaml = file_mode_yaml_with_timeouts_and_access_log(backend_port, 800, 5_000);
    let harness = GatewayHarness::builder()
        .file_config(yaml)
        .log_level("info")
        .capture_output()
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let resp = client
        .as_reqwest()
        .get(harness.proxy_url("/api/ssetrickle"))
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("headers");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.bytes().await.expect("progressing SSE must complete");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("data: a") && text.contains("data: c"),
        "progressing SSE body truncated: {text:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn a2a_policy_covers_request_shapes_before_any_upstream_connection() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "application/json".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"{\"id\":\"task-1\"}".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn recording backend");
    let yaml = a2a_retry_file_config(
        backend.port,
        json!({
            "policy": {"default_action": "deny", "methods": {"tasks/get": {"action": "allow"}}}
        }),
    );
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let client = harness.http_client().expect("client");
    for (method, path, content_type, body) in [
        (
            "POST",
            "/a2a/",
            "application/json",
            "{\"jsonrpc\":\"2.0\",\"method\":\"message/send\"}",
        ),
        ("POST", "/a2a/message:send/", "application/json", "{}"),
        (
            "POST",
            "/a2a/tasks/t1/pushNotificationConfigs/",
            "application/json",
            "{}",
        ),
        ("GET", "/a2a/tasks/", "application/json", ""),
        ("POST", "/a2a", "application/json", "not-json"),
        ("POST", "/a2a", "application/json", "{}"),
        (
            "POST",
            "/a2a",
            "text/plain",
            "{\"method\":\"message/send\"}",
        ),
    ] {
        let response = client
            .request(method.parse().expect("method"), &harness.proxy_url(path))
            .header("content-type", content_type)
            .body(body)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .expect("policy response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    // Empty-segment spellings are refused at the frontend boundary before the
    // policy runs (GHSA-fcqw-793q-wg5x), which is at least as strict.
    for path in [
        "/a2a//message:send",
        "/a2a/tasks/t1//pushNotificationConfigs",
    ] {
        let response = client
            .request(reqwest::Method::POST, &harness.proxy_url(path))
            .header("content-type", "application/json")
            .body("{}")
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .expect("empty-segment response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "POST {path}");
    }
    assert_eq!(
        backend.accepted_connections(),
        0,
        "denials must not dial upstream"
    );
    assert!(backend.received_requests().await.is_empty());

    // Positive controls prove the route, recorder, body decoding, and request
    // credential forwarding work with the same policy instance.
    for (method, path, body) in [
        ("GET", "/a2a/tasks/task-1", ""),
        (
            "POST",
            "/a2a",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tasks/get\"}",
        ),
    ] {
        let response = client
            .request(method.parse().expect("method"), &harness.proxy_url(path))
            .header("content-type", "application/json")
            .header("authorization", "Bearer fixture-only-caller")
            .body(body)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .expect("allowed response");
        assert_eq!(response.status(), StatusCode::OK);
        let decoded: serde_json::Value = response.json().await.expect("decode backend JSON");
        assert_eq!(decoded["id"], "task-1");
    }
    let requests = backend.received_requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(backend.accepted_connections(), 2);
    for request in &requests {
        assert!(!request.body_truncated);
        assert!(request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("authorization") && value == "Bearer fixture-only-caller"
        }));
    }
    let decoded: serde_json::Value =
        serde_json::from_slice(&requests[1].body).expect("decode recorded body");
    assert_eq!(decoded["method"], "tasks/get");
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn a2a_card_public_origin_admission_and_signed_jsonrpc_batch_on_the_wire() {
    let card = json!({
        "name": "fixture", "protocolVersion": "0.3.0",
        "url": "http://agent.internal/a2a", "signatures": [{"signature": "fixture"}]
    });
    let upstream = json!([
        {"jsonrpc": "2.0", "id": 1, "result": {"id": "task-1"}},
        {"jsonrpc": "2.0", "id": 2, "result": card}
    ])
    .to_string();
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "POST", "/a2a",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "application/json".into(),
        })
        .step(HttpStep::RespondBodyChunk(upstream.into_bytes()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn card backend");
    let yaml = a2a_retry_file_config(
        backend.port,
        json!({"discovery": {
            "trust_forwarded_headers": true,
            "allowed_public_origins": ["https://agents.example.com"]
        }}),
    );
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn gateway");
    let client = harness.http_client().expect("client");
    let request = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "tasks/get"},
        {"jsonrpc": "2.0", "id": 2, "method": "agent/getCard"}
    ]);
    for host in [None, Some("unapproved.example.com")] {
        let mut call = client
            .request(reqwest::Method::POST, &harness.proxy_url("/a2a"))
            .header("x-forwarded-proto", "https")
            .json(&request);
        if let Some(host) = host {
            call = call.header("x-forwarded-host", host);
        }
        let response = call
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .expect("origin refusal");
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !response
                .text()
                .await
                .expect("error body")
                .contains("agent.internal")
        );
    }
    assert_eq!(backend.accepted_connections(), 0);
    let response = client
        .request(reqwest::Method::POST, &harness.proxy_url("/a2a"))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "agents.example.com")
        .header("authorization", "Bearer fixture-only-caller")
        .json(&request)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("rewritten response");
    assert_eq!(response.status(), StatusCode::OK);
    let decoded: serde_json::Value = response.json().await.expect("decode rewritten card batch");
    assert_eq!(decoded[0]["result"]["id"], "task-1");
    assert_eq!(
        decoded[1]["result"]["url"],
        "https://agents.example.com/a2a"
    );
    assert!(decoded[1]["result"].get("signatures").is_none());
    assert_eq!(backend.received_requests().await.len(), 1);
    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

// ────────────────────────────────────────────────────────────────────────────
// Backend-forged gateway-owned diagnostics (#5759).
// ────────────────────────────────────────────────────────────────────────────
//
// `X-Gateway-Error`, `X-Gateway-Upstream-Status`, and `X-Ferrum-Diagnostic-Ref`
// (#5767) are authored only by the gateway. A backend that sends its own copies
// must not reach the client on a streaming 200 (no gateway token at all) or a
// buffered 503 (exactly the gateway's own `backend_error`, never a duplicate or
// the forged value). References are off here, so no reference at all may reach
// the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn backend_forged_gateway_diagnostic_headers_never_reach_the_client() {
    for (status, body_mode, expected_token) in [
        (200u16, "stream", None),
        (503u16, "buffer", Some("backend_error")),
    ] {
        let reason = if status == 200 {
            "OK"
        } else {
            "Service Unavailable"
        };
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
            .step(HttpStep::ExpectRequest(RequestMatcher::any()))
            .step(HttpStep::RespondStatus {
                status,
                reason: reason.into(),
            })
            .step(HttpStep::RespondHeader {
                name: "X-Gateway-Error".into(),
                value: "circuit_breaker_open".into(),
            })
            .step(HttpStep::RespondHeader {
                name: "X-Gateway-Upstream-Status".into(),
                value: "degraded".into(),
            })
            .step(HttpStep::RespondHeader {
                name: "X-Ferrum-Diagnostic-Ref".into(),
                value: FORGED_DIAGNOSTIC_REF.into(),
            })
            .step(HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            })
            .step(HttpStep::RespondHeader {
                name: "Content-Length".into(),
                value: "2".into(),
            })
            .step(HttpStep::RespondBodyChunk(b"ok".to_vec()))
            .step(HttpStep::RespondBodyEnd)
            .spawn()
            .expect("spawn");

        let yaml = file_mode_yaml_for_backend_with(
            backend_port,
            json!({ "response_body_mode": body_mode }),
        );
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(yaml)
            .log_level("info")
            .spawn()
            .await
            .expect("spawn gateway");

        let client = harness.http_client().expect("client");
        let resp = client
            .get(&harness.proxy_url("/api/forged"))
            .await
            .expect("response");
        assert_eq!(resp.status.as_u16(), status, "{body_mode}");
        let gateway_errors: Vec<_> = resp
            .headers
            .get_all("x-gateway-error")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(
            gateway_errors,
            expected_token.into_iter().collect::<Vec<_>>(),
            "{status}/{body_mode}: only the gateway may author X-Gateway-Error"
        );
        assert!(
            !resp.headers.contains_key("x-gateway-upstream-status"),
            "{status}/{body_mode}: a backend-forged X-Gateway-Upstream-Status reached the \
             client: {:?}",
            resp.headers
        );
        assert!(
            !resp.headers.contains_key("x-ferrum-diagnostic-ref"),
            "{status}/{body_mode}: a backend-forged X-Ferrum-Diagnostic-Ref reached the \
             client: {:?}",
            resp.headers
        );
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Gateway diagnostic references (#5767).
// ────────────────────────────────────────────────────────────────────────────

const FORGED_DIAGNOSTIC_REF: &str = "fd1_ffffffffffffffffffffffffffffffff";
const DIAGNOSTIC_JWT_SECRET: &str = "ferrum-edge-diagnostic-ref-functional-secret-00";
const DIAGNOSTIC_JWT_ISSUER: &str = "ferrum-edge-diagnostic-ref-functional";

/// An admin JWT for the diagnostics gateway with `extra` claims merged in.
fn diagnostic_token(extra: serde_json::Value) -> String {
    let now = UtcTimestamp::now();
    let mut claims = json!({
        "iss": DIAGNOSTIC_JWT_ISSUER,
        "sub": "diagnostics-reader",
        "role": "viewer",
        "iat": now.unix_timestamp(),
        "nbf": now.unix_timestamp(),
        "exp": (now.checked_add(::time::SignedDuration::seconds(600)).unwrap()).unix_timestamp(),
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    if let (Some(object), Some(extra)) = (claims.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    let key = jsonwebtoken::EncodingKey::from_secret(DIAGNOSTIC_JWT_SECRET.as_bytes()).unwrap();
    jsonwebtoken::encode(&header, &claims, &key).expect("encode diagnostics JWT")
}

/// The one gateway-minted reference on a `connection_failure` response.
fn gateway_error_reference(status: StatusCode, headers: &http::HeaderMap) -> String {
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let token = headers
        .get("x-gateway-error")
        .and_then(|value| value.to_str().ok());
    assert_eq!(token, Some("connection_failure"));
    let references: Vec<&str> = headers
        .get_all("x-ferrum-diagnostic-ref")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(references.len(), 1, "exactly one reference: {headers:?}");
    let reference = references[0];
    let hex = reference.strip_prefix("fd1_").expect("fd1_ prefix");
    let lowercase_hex = hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    assert!(hex.len() == 32 && lowercase_hex, "{reference}");
    reference.to_string()
}

async fn lookup_reference(
    admin: &reqwest::Client,
    url: &str,
    token: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = admin.get(url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("admin lookup response");
    let status = response.status();
    let body = response.json().await.unwrap_or(serde_json::Value::Null);
    (status, body)
}

/// Resolve `url` until the request's terminal record has been published to
/// its reference (a streamed or HTTP/3 response records it after the head
/// was sent), then return the final body.
async fn resolve_detail(admin: &reqwest::Client, url: &str, token: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = lookup_reference(admin, url, Some(token)).await;
        assert_eq!(status, StatusCode::OK, "{url}: {body}");
        if body["detail_available"] == true || Instant::now() >= deadline {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// Every protocol's gateway-authored `502 connection_failure` carries exactly
// one fresh reference, and only a namespace-bound `diagnostics:read` token can
// resolve it to the precise cause. The route has no plugins, so the detail must
// not depend on a logging plugin being configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_mark_gateway_errors_on_every_protocol_and_resolve_scoped() {
    let unavailable = reserve_refused_tcp_port().expect("reserve refused backend port");
    let gateway = TestGateway::builder()
        .mode_file(file_mode_yaml_for_backend(unavailable.port))
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "errors")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("spawn gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");
    let url = gateway.proxy_url("/api/diagnostic");

    let h1 = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h1 client");
    let h1_response = h1.get(&url).send().await.expect("h1 response");
    assert_eq!(h1_response.version(), reqwest::Version::HTTP_11);
    let h1_ref = gateway_error_reference(h1_response.status(), h1_response.headers());

    let h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("h2c client");
    let h2_response = h2.get(&url).send().await.expect("h2 response");
    assert_eq!(h2_response.version(), reqwest::Version::HTTP_2);
    let h2_ref = gateway_error_reference(h2_response.status(), h2_response.headers());

    // Retry only until the QUIC listener answers at all; the first response
    // is the one asserted.
    let h3 = Http3Client::insecure().expect("h3 client");
    let h3_url = format!("https://localhost:{https_port}/api/diagnostic");
    let deadline = Instant::now() + Duration::from_secs(10);
    let h3_response = loop {
        match h3.get(&h3_url).await {
            Ok(response) => break response,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("H3 GET did not complete: {err}"),
        }
    };
    let h3_ref = gateway_error_reference(h3_response.status, &h3_response.headers);

    let distinct: std::collections::HashSet<&String> = [&h1_ref, &h2_ref, &h3_ref].into();
    assert_eq!(distinct.len(), 3, "every response gets its own reference");

    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));
    let cases = [(&h1_ref, "http1"), (&h2_ref, "http2"), (&h3_ref, "http3")];
    for (reference, protocol) in cases {
        let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{reference}"));
        let body = resolve_detail(&admin, &lookup_url, &reader).await;
        assert_eq!(body["schema_version"], "ferrum.diagnostic_ref.v1");
        assert_eq!(body["ref"], reference.as_str(), "{body}");
        assert_eq!(body["namespace"], "ferrum", "{body}");
        assert_eq!(body["protocol"], protocol, "{body}");
        assert_eq!(body["status"], 502, "{body}");
        assert_eq!(body["gateway_error"], "connection_failure", "{body}");
        // Every protocol, HTTP/3 included, reaches the terminal transaction
        // log with the same slot; `resolve_detail` already waits for a record
        // written after the head was flushed.
        let detail = &body["detail"];
        assert_eq!(body["detail_available"], true, "{body}");
        assert_eq!(detail["proxy_id"], "scripted", "{body}");
        assert!(detail["error_class"].is_string(), "{body}");
        let target = detail["backend_target"].as_str().unwrap_or_default();
        assert!(!target.contains("/api"), "no request path: {body}");
    }

    // Credential-only gates answer before the reference is read; a reference
    // outside the token's namespaces is indistinguishable from an unknown one.
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{h1_ref}"));
    let unknown_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{FORGED_DIAGNOSTIC_REF}"));
    let malformed_url = gateway.admin_url("/diagnostics/v1/refs/not-a-reference");
    let no_scope = diagnostic_token(json!({"ns": ["ferrum"]}));
    let admin_no_scope = diagnostic_token(json!({"role": "admin", "ns": ["ferrum"]}));
    let unbound = diagnostic_token(json!({"scope": "diagnostics:read"}));
    let other_tenant = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["staging"]}));
    let gates = [
        (&lookup_url, None, StatusCode::UNAUTHORIZED),
        (&lookup_url, Some(&no_scope), StatusCode::FORBIDDEN),
        (&lookup_url, Some(&admin_no_scope), StatusCode::FORBIDDEN),
        (&lookup_url, Some(&unbound), StatusCode::FORBIDDEN),
        (&lookup_url, Some(&other_tenant), StatusCode::NOT_FOUND),
        (&unknown_url, Some(&reader), StatusCode::NOT_FOUND),
        (&malformed_url, Some(&reader), StatusCode::NOT_FOUND),
    ];
    for (target, token, expected) in gates {
        let (status, body) = lookup_reference(&admin, target, token.map(String::as_str)).await;
        assert_eq!(status, expected, "{target}: {body}");
    }
    let (status, other_tenant_body) =
        lookup_reference(&admin, &lookup_url, Some(other_tenant.as_str())).await;
    let (_, unknown_body) = lookup_reference(&admin, &unknown_url, Some(reader.as_str())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        other_tenant_body, unknown_body,
        "an out-of-namespace reference must answer exactly like an unknown one"
    );
}

/// A replica-tagged diagnostics gateway (issue #5846) in front of `port`.
async fn spawn_tagged_diagnostic_replica(port: u16) -> TestGateway {
    TestGateway::builder()
        .mode_file(file_mode_yaml_for_backend(port))
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "errors")
        .env("FERRUM_DIAGNOSTIC_REF_REPLICA_TAG", "true")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .spawn()
        .await
        .expect("spawn gateway")
}

/// Status, owner hint header, and body of one admin lookup.
async fn lookup_with_hint(
    admin: &reqwest::Client,
    url: &str,
    token: &str,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let response = admin
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .expect("admin lookup response");
    let status = response.status();
    let hint = response
        .headers()
        .get("x-ferrum-diagnostic-owner-replica")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.json().await.unwrap_or(serde_json::Value::Null);
    (status, hint, body)
}

// Two replica-tagged gateway processes: a reference resolves only on the
// replica that minted it; the other answers the plain miss, naming the owner
// in `X-Ferrum-Diagnostic-Owner-Replica` only for a caller authorized for its
// namespace, and never on a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_name_the_owning_replica_only_to_authorized_callers() {
    let unavailable = reserve_refused_tcp_port().expect("reserve refused backend port");
    let owner = spawn_tagged_diagnostic_replica(unavailable.port).await;
    let peer = spawn_tagged_diagnostic_replica(unavailable.port).await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let response = client
        .get(owner.proxy_url("/api/diagnostic"))
        .send()
        .await
        .expect("proxy response");
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let reference = response
        .headers()
        .get("x-ferrum-diagnostic-ref")
        .and_then(|value| value.to_str().ok())
        .expect("one gateway-minted reference")
        .to_string();
    let rest = reference.strip_prefix("fd2_").expect("fd2_ prefix");
    let (owner_replica, key) = rest.split_once('_').expect("replica separator");
    assert_eq!(owner_replica.len(), 8, "{reference}");
    assert_eq!(key.len(), 32, "{reference}");

    // The test relies on the two processes drawing different replica ids,
    // which fails only with probability 2^-32.
    let peer_reference = client
        .get(peer.proxy_url("/api/diagnostic"))
        .send()
        .await
        .expect("peer proxy response")
        .headers()
        .get("x-ferrum-diagnostic-ref")
        .and_then(|value| value.to_str().ok())
        .expect("one peer-minted reference")
        .to_string();
    let peer_replica = peer_reference
        .strip_prefix("fd2_")
        .and_then(|rest| rest.split_once('_'))
        .map(|(replica, _)| replica)
        .expect("peer fd2_ reference");
    assert_ne!(
        peer_replica, owner_replica,
        "the two processes drew one replica id"
    );

    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));
    let other_tenant = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["staging"]}));
    let no_scope = diagnostic_token(json!({"ns": ["ferrum"]}));
    let path = format!("/diagnostics/v1/refs/{reference}");

    // Owned lookup.
    let (status, hint, body) = lookup_with_hint(&admin, &owner.admin_url(&path), &reader).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(hint, None);
    assert_eq!(body["ref"], reference.as_str(), "{body}");
    assert_eq!(body["replica_id"], owner_replica, "{body}");

    // Non-owned lookup: the plain miss plus the owner hint.
    let peer_url = peer.admin_url(&path);
    let (status, hint, hinted_body) = lookup_with_hint(&admin, &peer_url, &reader).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{hinted_body}");
    assert_eq!(hint.as_deref(), Some(owner_replica));
    let unknown_url = peer.admin_url(&format!("/diagnostics/v1/refs/{FORGED_DIAGNOSTIC_REF}"));
    let (status, hint, unknown_body) = lookup_with_hint(&admin, &unknown_url, &reader).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(hint, None);
    assert_eq!(hinted_body, unknown_body, "same body as a miss");

    // No hint across namespaces or on a refusal.
    let (status, hint, body) = lookup_with_hint(&admin, &peer_url, &other_tenant).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(hint, None, "no cross-namespace hint");
    assert_eq!(body, unknown_body);
    let (status, hint, body) = lookup_with_hint(&admin, &peer_url, &no_scope).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(hint, None);
}

// With references on, a backend-forged reference on a backend 5xx is replaced
// by exactly one gateway-minted reference, and one on a backend 2xx is simply
// dropped: a backend can neither pre-seed a reference nor make a success look
// gateway-attributed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_replace_backend_forged_references() {
    let mut backends = Vec::new();
    let mut proxies = Vec::new();
    for (status, reason, path) in [
        (503u16, "Service Unavailable", "/forged-error"),
        (200u16, "OK", "/forged-ok"),
    ] {
        let reservation = reserve_port().await.expect("reserve port");
        let backend_port = reservation.port;
        let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
            .step(HttpStep::ExpectRequest(RequestMatcher::any()))
            .step(HttpStep::RespondStatus {
                status,
                reason: reason.into(),
            })
            .step(HttpStep::RespondHeader {
                name: "X-Ferrum-Diagnostic-Ref".into(),
                value: FORGED_DIAGNOSTIC_REF.into(),
            })
            .step(HttpStep::RespondHeader {
                name: "Connection".into(),
                value: "close".into(),
            })
            .step(HttpStep::RespondHeader {
                name: "Content-Length".into(),
                value: "2".into(),
            })
            .step(HttpStep::RespondBodyChunk(b"ok".to_vec()))
            .step(HttpStep::RespondBodyEnd)
            .spawn()
            .expect("spawn backend");
        backends.push(backend);
        let mut proxy = json!({
            "id": format!("forged{status}"),
            "listen_path": path,
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
        });
        if status >= 500 {
            proxy["response_body_mode"] = json!("buffer");
        }
        proxies.push(proxy);
    }
    let yaml = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    }));
    let gateway = TestGateway::builder()
        .mode_file(yaml)
        .log_level("warn")
        .env("FERRUM_DIAGNOSTIC_REFS", "errors")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    let error = client
        .get(gateway.proxy_url("/forged-error"))
        .send()
        .await
        .expect("forged-error response");
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    let token = error.headers().get("x-gateway-error");
    assert_eq!(token.and_then(|v| v.to_str().ok()), Some("backend_error"));
    let references: Vec<_> = error
        .headers()
        .get_all("x-ferrum-diagnostic-ref")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(references.len(), 1, "{:?}", error.headers());
    assert_ne!(references[0], FORGED_DIAGNOSTIC_REF);
    assert!(references[0].starts_with("fd1_"), "{references:?}");

    let ok = client
        .get(gateway.proxy_url("/forged-ok"))
        .send()
        .await
        .expect("forged-ok response");
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(!ok.headers().contains_key("x-gateway-error"));
    assert!(
        !ok.headers().contains_key("x-ferrum-diagnostic-ref"),
        "a backend success must never carry a reference: {:?}",
        ok.headers()
    );
    drop(backends);
}

// ────────────────────────────────────────────────────────────────────────────
// Gateway diagnostic references: `all` mode, rejection and attempt detail
// (#5846).
// ────────────────────────────────────────────────────────────────────────────

const DIAGNOSTIC_API_KEY: &str = "diagnostic-ref-invalid-api-key-value";

/// File-mode config for the `all`-mode tests: a `key_auth` route whose
/// backend is never reached, a route to a backend that answers its own `404`,
/// and a retrying route to a refused port.
fn diagnostic_all_mode_yaml(refused_port: u16, backend_404_port: u16) -> String {
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [
            {
                "id": "diag-secure",
                "listen_path": "/secure",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused_port,
                "strip_listen_path": true,
                "plugins": [{"plugin_config_id": "diag-key-auth"}],
            },
            {
                "id": "diag-backend-404",
                "listen_path": "/backend-404",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": backend_404_port,
                "strip_listen_path": true,
                "response_body_mode": "buffer",
            },
            {
                "id": "diag-retry",
                "listen_path": "/retry",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused_port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "retry": {
                    "max_retries": 2,
                    "retry_on_connect_failure": true,
                    "retryable_methods": ["GET"],
                    "backoff": {"fixed": {"delay_ms": 10}},
                },
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "diag-key-auth",
            "plugin_name": "key_auth",
            "scope": "proxy",
            "proxy_id": "diag-secure",
            "enabled": true,
            "config": {"key_location": "header:X-Api-Key"},
        }],
    }))
}

/// A backend that answers its own `404` to every request.
fn spawn_backend_404(listener: tokio::net::TcpListener) -> ScriptedHttp1Backend {
    ScriptedHttp1Backend::builder(listener)
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondStatus {
            status: 404,
            reason: "Not Found".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Connection".into(),
            value: "close".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "2".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"no".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend")
}

/// The single reference on a gateway rejection that carries no
/// `X-Gateway-Error` token.
fn rejection_reference(headers: &http::HeaderMap) -> String {
    assert!(
        !headers.contains_key("x-gateway-error"),
        "a plugin or routing rejection carries no X-Gateway-Error: {headers:?}"
    );
    let references: Vec<&str> = headers
        .get_all("x-ferrum-diagnostic-ref")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(references.len(), 1, "exactly one reference: {headers:?}");
    assert!(references[0].starts_with("fd1_"), "{references:?}");
    references[0].to_string()
}

// With `FERRUM_DIAGNOSTIC_REFS=all`, a plugin rejection (`key_auth` 401) and a
// routing miss (404) carry a reference that resolves to the rejecting phase
// and plugin; a backend's own 404 carries none; and a retried connection
// failure resolves to one entry per backend attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_all_mode_marks_plugin_and_routing_rejections() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_404_port = reservation.port;
    let backend = spawn_backend_404(reservation.into_listener());
    let gateway = TestGateway::builder()
        .mode_file(diagnostic_all_mode_yaml(refused.port, backend_404_port))
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));

    // Plugin rejection: `key_auth` refuses an unknown key with 401.
    let rejected = client
        .get(gateway.proxy_url("/secure/orders"))
        .header("X-Api-Key", DIAGNOSTIC_API_KEY)
        .send()
        .await
        .expect("key_auth response");
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let plugin_ref = rejection_reference(rejected.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{plugin_ref}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 401, "{body}");
    assert!(body["gateway_error"].is_null(), "{body}");
    assert_eq!(body["detail_available"], true, "{body}");
    let detail = &body["detail"];
    assert_eq!(detail["backend_dispatch"], "not_dispatched", "{body}");
    assert_eq!(detail["proxy_id"], "diag-secure", "{body}");
    assert_eq!(detail["rejection"]["source"], "plugin", "{body}");
    assert_eq!(detail["rejection"]["phase"], "authenticate", "{body}");
    assert_eq!(detail["rejection"]["plugin"], "key_auth", "{body}");
    assert!(detail.get("attempts").is_none(), "{body}");
    let rendered = body.to_string();
    for leaked in [DIAGNOSTIC_API_KEY, "/orders", "X-Api-Key"] {
        assert!(!rendered.contains(leaked), "leaked {leaked}: {rendered}");
    }

    // Routing miss: no proxy matches.
    let miss = client
        .get(gateway.proxy_url("/no-such-route"))
        .send()
        .await
        .expect("route miss response");
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    let route_ref = rejection_reference(miss.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{route_ref}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 404, "{body}");
    assert!(body["gateway_error"].is_null(), "{body}");
    let detail = &body["detail"];
    assert_eq!(detail["backend_dispatch"], "not_dispatched", "{body}");
    assert!(detail["proxy_id"].is_null(), "{body}");
    assert_eq!(detail["rejection"]["source"], "routing", "{body}");
    assert_eq!(detail["rejection"]["phase"], "route_not_found", "{body}");
    assert!(!body.to_string().contains("no-such-route"), "{body}");

    // A backend's own 404 is relayed, not authored: no reference.
    let relayed = client
        .get(gateway.proxy_url("/backend-404/thing"))
        .send()
        .await
        .expect("backend 404 response");
    assert_eq!(relayed.status(), StatusCode::NOT_FOUND);
    assert!(
        !relayed.headers().contains_key("x-ferrum-diagnostic-ref"),
        "a backend-authored error never carries a reference: {:?}",
        relayed.headers()
    );

    // Retried connection failure: one attempt entry per dispatch.
    let retried = client
        .get(gateway.proxy_url("/retry"))
        .send()
        .await
        .expect("retry response");
    let retry_ref = gateway_error_reference(retried.status(), retried.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{retry_ref}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["gateway_error"], "connection_failure", "{body}");
    let attempts = body["detail"]["attempts"]
        .as_array()
        .unwrap_or_else(|| panic!("per-attempt detail: {body}"));
    // The first dispatch plus two retries.
    assert_eq!(attempts.len(), 3, "{body}");
    for (index, attempt) in attempts.iter().enumerate() {
        assert_eq!(attempt["attempt"], index + 1, "{body}");
        assert_eq!(attempt["backend_dispatch"], "pre_wire_failure", "{body}");
        assert!(attempt["error_class"].is_string(), "{body}");
        assert!(attempt.get("status").is_none(), "{body}");
    }
    drop(backend);
}

/// gRPC-Web routes whose backend is never reached: one behind `key_auth`,
/// one whose `allowed_methods` admits only `GET`.
fn diagnostic_grpc_web_yaml(refused_port: u16) -> String {
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [
            {
                "id": "diag-grpc-web",
                "listen_path": "/grpcweb",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused_port,
                "strip_listen_path": true,
                "plugins": [
                    {"plugin_config_id": "diag-grpc-web"},
                    {"plugin_config_id": "diag-grpc-web-key-auth"},
                ],
            },
            {
                "id": "diag-grpc-web-get",
                "listen_path": "/grpcweb-get",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused_port,
                "strip_listen_path": true,
                "allowed_methods": ["GET"],
                "plugins": [{"plugin_config_id": "diag-grpc-web-get"}],
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "diag-grpc-web",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "diag-grpc-web",
                "enabled": true,
                "config": {},
            },
            {
                "id": "diag-grpc-web-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "diag-grpc-web",
                "enabled": true,
                "config": {"key_location": "header:X-Api-Key"},
            },
            {
                "id": "diag-grpc-web-get",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "diag-grpc-web-get",
                "enabled": true,
                "config": {},
            },
        ],
    }))
}

/// A gRPC message frame carrying `payload`.
fn grpc_message_frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(payload.len() + 5);
    framed.push(0x00);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// The `grpc-status` of a gRPC-Web trailer frame. The gateway's encoder
/// writes one `name: value` line per field (`grpc-status: 16\r\n`).
fn grpc_web_trailer_status(frame: &[u8]) -> u32 {
    assert_eq!(frame.first(), Some(&0x80), "a trailer frame: {frame:?}");
    assert!(frame.len() >= 5, "a complete frame header: {frame:?}");
    let declared = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    assert_eq!(
        frame.len(),
        5 + declared,
        "one whole trailer frame: {frame:?}"
    );
    let trailers = String::from_utf8_lossy(&frame[5..]).into_owned();
    let statuses: Vec<u32> = trailers
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("grpc-status"))
        .map(|(_, value)| value.trim().parse().expect("numeric grpc-status"))
        .collect();
    assert_eq!(statuses.len(), 1, "one grpc-status trailer: {trailers:?}");
    statuses[0]
}

/// Check a gateway gRPC-Web rejection head and body: HTTP `200`, a non-zero
/// `grpc-status` only in the body trailer frame, and the one reference
/// exposed to browser callers. Returns the reference and the gRPC status.
fn grpc_web_rejection_reference(
    status: u16,
    headers: &http::HeaderMap,
    body: &[u8],
    content_type: &str,
) -> (String, u32) {
    use base64::Engine;
    assert_eq!(status, 200, "gRPC-Web answers 200: {headers:?}");
    assert!(
        headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with(content_type)),
        "{headers:?}"
    );
    assert!(
        !headers.contains_key("grpc-status"),
        "terminal metadata rides only in the body: {headers:?}"
    );
    let frame = if content_type.ends_with("-text") {
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("base64 gRPC-Web-text body")
    } else {
        body.to_vec()
    };
    let grpc_status = grpc_web_trailer_status(&frame);
    assert_ne!(grpc_status, 0, "a rejection is not OK: {headers:?}");
    let reference = rejection_reference(headers);
    let exposed: Vec<String> = headers
        .get_all("access-control-expose-headers")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    for name in ["grpc-status", "grpc-message", "x-ferrum-diagnostic-ref"] {
        assert_eq!(
            exposed.iter().filter(|exposed| *exposed == name).count(),
            1,
            "{name} exposed once: {headers:?}"
        );
    }
    (reference, grpc_status)
}

/// One client-visible response.
struct ObservedResponse {
    protocol: &'static str,
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

const GRPC_WEB_BINARY: &str = "application/grpc-web+proto";
const GRPC_WEB_TEXT: &str = "application/grpc-web-text";
const NATIVE_GRPC: &str = "application/grpc";
const ALL_PROTOCOLS: &[&str] = &["http1", "http2", "http3"];

/// Send one gRPC (native or gRPC-Web, by `content_type`) request with
/// `method` to `path` on each of `protocols` (`http1`, `http2` h2c, `http3`).
async fn send_grpc_on_protocols(
    gateway: &TestGateway,
    https_port: u16,
    method: &http::Method,
    path: &str,
    content_type: &str,
    protocols: &[&str],
) -> Vec<ObservedResponse> {
    use base64::Engine;
    let body = if *method != http::Method::POST {
        Vec::new()
    } else if content_type.ends_with("-text") {
        base64::engine::general_purpose::STANDARD
            .encode(grpc_message_frame(b"ping"))
            .into_bytes()
    } else {
        grpc_message_frame(b"ping")
    };
    let mut request_headers = vec![
        ("content-type", content_type),
        ("x-api-key", DIAGNOSTIC_API_KEY),
    ];
    if content_type == NATIVE_GRPC {
        request_headers.push(("te", "trailers"));
    } else {
        request_headers.push(("x-grpc-web", "1"));
    }
    let mut observed = Vec::new();
    for &protocol in protocols {
        let context = format!("{method} {path} {content_type} {protocol}");
        if protocol == "http3" {
            // Retry only until the QUIC listener answers at all; the first
            // response is the one asserted.
            let h3 = Http3Client::insecure().expect("h3 client");
            let h3_url = format!("https://localhost:{https_port}{path}");
            let mut options =
                crate::scaffolding::clients::GetOptions::default().method(method.clone());
            for (name, value) in &request_headers {
                options = options.header(*name, *value);
            }
            let options = options.body(bytes::Bytes::from(body.clone()));
            let deadline = Instant::now() + Duration::from_secs(10);
            let response = loop {
                match h3.get_with_options(&h3_url, options.clone()).await {
                    Ok(response) => break response,
                    Err(_) if Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(err) => panic!("{context}: did not complete: {err}"),
                }
            };
            observed.push(ObservedResponse {
                protocol: "http3",
                status: response.status.as_u16(),
                headers: response.headers,
                body: response.body_bytes.to_vec(),
            });
            continue;
        }
        let (protocol, version) = if protocol == "http2" {
            ("http2", reqwest::Version::HTTP_2)
        } else {
            ("http1", reqwest::Version::HTTP_11)
        };
        let builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
        let client = if version == reqwest::Version::HTTP_2 {
            builder.http2_prior_knowledge()
        } else {
            builder.http1_only()
        }
        .build()
        .expect("client");
        let mut request = client.request(method.clone(), gateway.proxy_url(path));
        for (name, value) in &request_headers {
            request = request.header(*name, *value);
        }
        if !body.is_empty() {
            request = request.body(body.clone());
        }
        let response = request.send().await.expect(&context);
        assert_eq!(response.version(), version, "{context}");
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.bytes().await.expect("response body");
        observed.push(ObservedResponse {
            protocol,
            status,
            headers,
            body: bytes.to_vec(),
        });
    }
    observed
}

/// A gateway rejection the test drives, and what its reference must resolve
/// to.
struct ExpectedRejection {
    method: http::Method,
    path: &'static str,
    content_types: &'static [&'static str],
    protocols: &'static [&'static str],
    grpc_status: Option<u32>,
    proxy_id: Option<&'static str>,
    source: &'static str,
    phase: &'static str,
    plugin: Option<&'static str>,
}

// Issue #7407: with `FERRUM_DIAGNOSTIC_REFS=all`, every tokenless gateway
// rejection that reaches the client as a gRPC-Web trailer-frame error (HTTP
// `200`, `grpc-status` in the body) carries a reference on HTTP/1.1, HTTP/2
// and HTTP/3, binary and text, exposed to browser callers, that resolves to
// `status: 200` and the rejecting phase: a `key_auth` plugin rejection, a
// route miss, an `allowed_methods` refusal and the gRPC non-`POST` refusal.
// Native gRPC Trailers-Only rejections of the same kinds keep, or now get,
// theirs, bound to the `200` head rather than the admission status.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_all_mode_marks_grpc_web_rejections_on_every_protocol() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let gateway = TestGateway::builder()
        .mode_file(diagnostic_grpc_web_yaml(refused.port))
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("spawn gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");
    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));

    let cases = [
        ExpectedRejection {
            method: http::Method::POST,
            path: "/grpcweb/diag.Echo/Call",
            content_types: &[GRPC_WEB_BINARY, GRPC_WEB_TEXT],
            protocols: ALL_PROTOCOLS,
            grpc_status: Some(16),
            proxy_id: Some("diag-grpc-web"),
            source: "plugin",
            phase: "authenticate",
            plugin: Some("key_auth"),
        },
        ExpectedRejection {
            method: http::Method::POST,
            path: "/no-such-grpc-route/diag.Echo/Call",
            content_types: &[GRPC_WEB_BINARY, GRPC_WEB_TEXT],
            protocols: ALL_PROTOCOLS,
            grpc_status: None,
            proxy_id: None,
            source: "routing",
            phase: "route_not_found",
            plugin: None,
        },
        ExpectedRejection {
            method: http::Method::POST,
            path: "/grpcweb-get/diag.Echo/Call",
            content_types: &[GRPC_WEB_BINARY, GRPC_WEB_TEXT],
            protocols: ALL_PROTOCOLS,
            grpc_status: None,
            proxy_id: Some("diag-grpc-web-get"),
            source: "gateway",
            phase: "allowed_methods",
            plugin: None,
        },
        // Every frontend classifies a gRPC-Web request as gRPC before the
        // non-`POST` gate.
        ExpectedRejection {
            method: http::Method::GET,
            path: "/grpcweb/diag.Echo/Call",
            content_types: &[GRPC_WEB_BINARY, GRPC_WEB_TEXT],
            protocols: ALL_PROTOCOLS,
            grpc_status: Some(3),
            proxy_id: Some("diag-grpc-web"),
            source: "gateway",
            phase: "grpc_post_required",
            plugin: None,
        },
        // Native gRPC Trailers-Only: the plugin rejection, the `allowed_methods`
        // refusal (logged as `405`, referenced on its `200` head) and the
        // non-`POST` refusal.
        ExpectedRejection {
            method: http::Method::POST,
            path: "/grpcweb/diag.Echo/Call",
            content_types: &[NATIVE_GRPC],
            protocols: &["http2", "http3"],
            grpc_status: Some(16),
            proxy_id: Some("diag-grpc-web"),
            source: "plugin",
            phase: "authenticate",
            plugin: Some("key_auth"),
        },
        ExpectedRejection {
            method: http::Method::POST,
            path: "/grpcweb-get/diag.Echo/Call",
            content_types: &[NATIVE_GRPC],
            protocols: &["http2", "http3"],
            grpc_status: None,
            proxy_id: Some("diag-grpc-web-get"),
            source: "gateway",
            phase: "allowed_methods",
            plugin: None,
        },
        ExpectedRejection {
            method: http::Method::GET,
            path: "/grpcweb/diag.Echo/Call",
            content_types: &[NATIVE_GRPC],
            protocols: &["http2", "http3"],
            grpc_status: Some(3),
            proxy_id: Some("diag-grpc-web"),
            source: "gateway",
            phase: "grpc_post_required",
            plugin: None,
        },
    ];
    let mut seen = std::collections::HashSet::new();
    for case in &cases {
        for &content_type in case.content_types {
            let observed = send_grpc_on_protocols(
                &gateway,
                https_port,
                &case.method,
                case.path,
                content_type,
                case.protocols,
            )
            .await;
            assert_eq!(observed.len(), case.protocols.len());
            for response in observed {
                let context = format!(
                    "{} {} {content_type} {}",
                    case.method, case.path, response.protocol
                );
                let (reference, grpc_status) = if content_type == NATIVE_GRPC {
                    assert_eq!(response.status, 200, "{context}: {:?}", response.headers);
                    let grpc_status: u32 = response
                        .headers
                        .get("grpc-status")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or_else(|| {
                            panic!(
                                "{context}: Trailers-Only grpc-status: {:?}",
                                response.headers
                            )
                        });
                    assert_ne!(grpc_status, 0, "{context}");
                    (rejection_reference(&response.headers), grpc_status)
                } else {
                    grpc_web_rejection_reference(
                        response.status,
                        &response.headers,
                        &response.body,
                        content_type,
                    )
                };
                if let Some(expected) = case.grpc_status {
                    assert_eq!(grpc_status, expected, "{context}");
                }
                assert!(
                    seen.insert(reference.clone()),
                    "{context}: a fresh reference"
                );
                let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{reference}"));
                let body = resolve_detail(&admin, &lookup_url, &reader).await;
                assert_eq!(body["protocol"], response.protocol, "{context}: {body}");
                assert_eq!(
                    body["status"], 200,
                    "{context}: bound to the wire head: {body}"
                );
                assert!(body["gateway_error"].is_null(), "{context}: {body}");
                let detail = &body["detail"];
                match case.proxy_id {
                    Some(proxy_id) => assert_eq!(detail["proxy_id"], proxy_id, "{context}: {body}"),
                    None => assert!(detail["proxy_id"].is_null(), "{context}: {body}"),
                }
                assert_eq!(
                    detail["backend_dispatch"], "not_dispatched",
                    "{context}: {body}"
                );
                let rejection = &detail["rejection"];
                assert_eq!(rejection["source"], case.source, "{context}: {body}");
                assert_eq!(rejection["phase"], case.phase, "{context}: {body}");
                match case.plugin {
                    Some(plugin) => assert_eq!(rejection["plugin"], plugin, "{context}: {body}"),
                    None => assert!(rejection.get("plugin").is_none(), "{context}: {body}"),
                }
                assert!(
                    !body.to_string().contains(DIAGNOSTIC_API_KEY),
                    "{context}: {body}"
                );
            }
        }
    }
}

// `errors` keeps its #5767 contract: a plugin rejection and a routing miss
// carry no `X-Gateway-Error`, so they carry no reference either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_errors_mode_leaves_plugin_and_routing_rejections_unmarked() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_404_port = reservation.port;
    let backend = spawn_backend_404(reservation.into_listener());
    let gateway = TestGateway::builder()
        .mode_file(diagnostic_all_mode_yaml(refused.port, backend_404_port))
        .log_level("warn")
        .env("FERRUM_DIAGNOSTIC_REFS", "errors")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    let rejected = client
        .get(gateway.proxy_url("/secure/orders"))
        .header("X-Api-Key", DIAGNOSTIC_API_KEY)
        .send()
        .await
        .expect("key_auth response");
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let miss = client
        .get(gateway.proxy_url("/no-such-route"))
        .send()
        .await
        .expect("route miss response");
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    for (label, headers) in [
        ("plugin 401", rejected.headers()),
        ("route 404", miss.headers()),
    ] {
        assert!(
            !headers.contains_key("x-ferrum-diagnostic-ref"),
            "{label}: `errors` must not reference a response without X-Gateway-Error: \
             {headers:?}"
        );
    }

    // The gateway-authored connection failure is still referenced.
    let retried = client
        .get(gateway.proxy_url("/retry"))
        .send()
        .await
        .expect("retry response");
    let _ = gateway_error_reference(retried.status(), retried.headers());
    drop(backend);
}

// ────────────────────────────────────────────────────────────────────────────
// `all` mode: origin-authored replays and frontend admission fences (#5846).
// ────────────────────────────────────────────────────────────────────────────

/// Plain HTTP/1.1 origin that answers its own cacheable `status` error and
/// counts every request it serves. The gateway's h2c capability probe fails to
/// parse as HTTP/1.1, so it is never counted.
async fn serve_cacheable_error_origin(
    listener: tokio::net::TcpListener,
    hits: Arc<AtomicUsize>,
    status: u16,
) {
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;

    const BODY: &[u8] = br#"{"error":"no such order"}"#;
    while let Ok((stream, _)) = listener.accept().await {
        let hits = Arc::clone(&hits);
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_request: hyper::Request<Incoming>| {
                hits.fetch_add(1, Ordering::SeqCst);
                async move {
                    hyper::Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .header("cache-control", "max-age=60")
                        .header("content-length", BODY.len())
                        .body(Full::new(bytes::Bytes::from_static(BODY)))
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Plain HTTP/1.1 origin that counts every request and then holds it without
/// answering, so each one stays in flight at the gateway.
async fn serve_stalling_origin(listener: tokio::net::TcpListener, held: Arc<AtomicUsize>) {
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;

    while let Ok((stream, _)) = listener.accept().await {
        let held = Arc::clone(&held);
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_request: hyper::Request<Incoming>| {
                held.fetch_add(1, Ordering::SeqCst);
                async move {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    hyper::Response::builder().body(Full::new(bytes::Bytes::new()))
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

// A backend's own error replayed by `response_caching` is origin content, not
// a plugin rejection: in `all` mode neither the relayed MISS nor the cached
// HIT carries a reference.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_all_mode_leaves_cached_backend_errors_unmarked() {
    let reservation = reserve_port().await.expect("reserve origin port");
    let origin_port = reservation.port;
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = tokio::spawn(serve_cacheable_error_origin(
        reservation.into_listener(),
        Arc::clone(&hits),
        404,
    ));
    let config = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [{
            "id": "diag-cached",
            "listen_path": "/cached",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": origin_port,
            "strip_listen_path": true,
            "pool_enable_http2": false,
            "plugins": [{"plugin_config_id": "diag-cache"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "diag-cache",
            "plugin_name": "response_caching",
            "scope": "proxy",
            "proxy_id": "diag-cached",
            "enabled": true,
            "config": {},
        }],
    }));
    let gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    // The first request relays the origin's 404 (MISS) and stores it; the
    // second is served from the cache without reaching the origin (HIT).
    for (label, origin_hits) in [("relayed", 1usize), ("cached", 1)] {
        let response = client
            .get(gateway.proxy_url("/cached/orders/7"))
            .send()
            .await
            .expect("cached route response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{label}");
        assert_eq!(hits.load(Ordering::SeqCst), origin_hits, "{label}");
        assert!(
            !response.headers().contains_key("x-ferrum-diagnostic-ref"),
            "{label}: a backend-authored 404 carries no reference: {:?}",
            response.headers()
        );
    }
    origin.abort();
}

// In `all` mode a plugin `401`, a routing `404`, and the frontend overload
// fence each carry one reference, and each resolves to the rejection that
// authored it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn diagnostic_refs_all_mode_marks_plugin_routing_and_overload_rejections() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let reservation = reserve_port().await.expect("reserve stalling origin port");
    let stall_port = reservation.port;
    let held = Arc::new(AtomicUsize::new(0));
    let origin = tokio::spawn(serve_stalling_origin(
        reservation.into_listener(),
        Arc::clone(&held),
    ));
    let config = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [
            {
                "id": "diag-secure",
                "listen_path": "/secure",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused.port,
                "strip_listen_path": true,
                "plugins": [{"plugin_config_id": "diag-key-auth"}],
            },
            {
                "id": "diag-stall",
                "listen_path": "/stall",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": stall_port,
                "strip_listen_path": true,
                "pool_enable_http2": false,
                "backend_read_timeout_ms": 60_000,
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "diag-key-auth",
            "plugin_name": "key_auth",
            "scope": "proxy",
            "proxy_id": "diag-secure",
            "enabled": true,
            "config": {"key_location": "header:X-Api-Key"},
        }],
    }));
    // Three in-flight requests are critical pressure; one is below the
    // shedding threshold, so the plugin and routing checks are never shed.
    let gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("FERRUM_MAX_REQUESTS", "3")
        .env("FERRUM_OVERLOAD_CHECK_INTERVAL_MS", "100")
        .env("FERRUM_OVERLOAD_REQ_PRESSURE_THRESHOLD", "0.6")
        .env("FERRUM_OVERLOAD_REQ_CRITICAL_THRESHOLD", "0.9")
        .env("FERRUM_SHUTDOWN_DRAIN_SECONDS", "0")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));

    // Plugin rejection: `key_auth` refuses an unknown key with 401.
    let rejected = client
        .get(gateway.proxy_url("/secure/orders"))
        .header("X-Api-Key", DIAGNOSTIC_API_KEY)
        .send()
        .await
        .expect("key_auth response");
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let plugin_ref = rejection_reference(rejected.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{plugin_ref}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 401, "{body}");
    let rejection = &body["detail"]["rejection"];
    assert_eq!(rejection["source"], "plugin", "{body}");
    assert_eq!(rejection["phase"], "authenticate", "{body}");
    assert_eq!(rejection["plugin"], "key_auth", "{body}");

    // Routing miss: no proxy matches.
    let miss = client
        .get(gateway.proxy_url("/no-such-route"))
        .send()
        .await
        .expect("route miss response");
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    let route_ref = rejection_reference(miss.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{route_ref}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 404, "{body}");
    let rejection = &body["detail"]["rejection"];
    assert_eq!(rejection["source"], "routing", "{body}");
    assert_eq!(rejection["phase"], "route_not_found", "{body}");

    // Overload fence: hold three requests at the stalling origin, then wait
    // for the frontend admission fence to refuse new work.
    let mut stalled = Vec::new();
    for _ in 0..3 {
        let url = gateway.proxy_url("/stall/hold");
        stalled.push(tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .pool_max_idle_per_host(0)
                .http1_only()
                .build()
                .expect("stall client");
            client.get(url).send().await
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while held.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("three requests must be held at the origin");
    let fenced = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let response = client
                .get(gateway.proxy_url("/no-such-route"))
                .send()
                .await
                .expect("admission response");
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the overload fence must refuse new requests");
    let token = fenced
        .headers()
        .get("x-gateway-error")
        .and_then(|value| value.to_str().ok());
    assert_eq!(token, Some("overload"), "{:?}", fenced.headers());
    let references: Vec<&str> = fenced
        .headers()
        .get_all("x-ferrum-diagnostic-ref")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(references.len(), 1, "{:?}", fenced.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{}", references[0]));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 503, "{body}");
    assert_eq!(body["gateway_error"], "overload", "{body}");
    assert_eq!(body["detail_available"], true, "{body}");
    let detail = &body["detail"];
    assert_eq!(detail["backend_dispatch"], "not_dispatched", "{body}");
    assert!(detail["proxy_id"].is_null(), "{body}");
    assert_eq!(detail["rejection"]["source"], "gateway", "{body}");
    assert_eq!(detail["rejection"]["phase"], "overload", "{body}");
    assert!(detail["rejection"].get("plugin").is_none(), "{body}");

    for request in stalled {
        request.abort();
    }
    origin.abort();
}

// Only attempts actually sent are listed. The first connection failure opens
// the route's circuit breaker, so the retry loop stops before dispatching again:
// the detail lists that one attempt, not a second copy of it for the retry that
// never left the gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_list_only_attempts_actually_sent() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let config = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [{
            "id": "diag-breaker",
            "listen_path": "/breaker",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": refused.port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "retry": {
                "max_retries": 3,
                "retry_on_connect_failure": true,
                "retryable_methods": ["GET"],
                "backoff": {"fixed": {"delay_ms": 10}},
            },
            "circuit_breaker": {
                "failure_threshold": 1,
                "timeout_seconds": 60,
                "success_threshold": 1,
            },
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    }));
    let gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));

    let response = client
        .get(gateway.proxy_url("/breaker"))
        .send()
        .await
        .expect("breaker route response");
    let reference = gateway_error_reference(response.status(), response.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{reference}"));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    let attempts = body["detail"]["attempts"]
        .as_array()
        .unwrap_or_else(|| panic!("per-attempt detail: {body}"));
    assert_eq!(attempts.len(), 1, "{body}");
    let first = &attempts[0];
    assert_eq!(first["attempt"], 1, "{body}");
    assert_eq!(first["backend_dispatch"], "pre_wire_failure", "{body}");
    assert!(body["detail"].get("attempts_omitted").is_none(), "{body}");
}

// ────────────────────────────────────────────────────────────────────────────
// Origin-served replays in `errors` mode and the route-deadline backoff exit
// (#5860).
// ────────────────────────────────────────────────────────────────────────────

// In `errors` mode a backend `502` that `response_caching` stored (502 listed
// in `cacheable_status_codes`) and then replays is origin content: the relayed
// MISS keeps its #5767 reference, the cached HIT carries none. A
// gateway-generated `502` on a route with the same plugin is still referenced.
//
// This is a regression guard, not proof of the #5860 skip: on HTTP/1.1 the
// gateway adds `X-Gateway-Error` after the cache stores the entry, so the
// replayed 502 carries no token and gets no reference even without the skip.
// `diagnostic_ref_tests` proves the skip itself on a flagged, token-bearing
// response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_errors_mode_leaves_cached_replays_unmarked() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let reservation = reserve_port().await.expect("reserve origin port");
    let origin_port = reservation.port;
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = tokio::spawn(serve_cacheable_error_origin(
        reservation.into_listener(),
        Arc::clone(&hits),
        502,
    ));
    let cache_config = json!({"cacheable_status_codes": [200, 502]});
    let config = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [
            {
                "id": "diag-cached-502",
                "listen_path": "/cached",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": origin_port,
                "strip_listen_path": true,
                "pool_enable_http2": false,
                "plugins": [{"plugin_config_id": "diag-cache-502"}],
            },
            {
                "id": "diag-refused-502",
                "listen_path": "/refused",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": refused.port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "plugins": [{"plugin_config_id": "diag-cache-refused"}],
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "diag-cache-502",
                "plugin_name": "response_caching",
                "scope": "proxy",
                "proxy_id": "diag-cached-502",
                "enabled": true,
                "config": cache_config.clone(),
            },
            {
                "id": "diag-cache-refused",
                "plugin_name": "response_caching",
                "scope": "proxy",
                "proxy_id": "diag-refused-502",
                "enabled": true,
                "config": cache_config,
            },
        ],
    }));
    let gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .env("FERRUM_DIAGNOSTIC_REFS", "errors")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    // The first request relays the origin's 502 (MISS) and stores it.
    let relayed = client
        .get(gateway.proxy_url("/cached/orders/7"))
        .send()
        .await
        .expect("relayed response");
    assert_eq!(relayed.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let token = relayed
        .headers()
        .get("x-gateway-error")
        .and_then(|value| value.to_str().ok());
    assert_eq!(token, Some("backend_error"), "{:?}", relayed.headers());
    assert_eq!(
        relayed
            .headers()
            .get_all("x-ferrum-diagnostic-ref")
            .iter()
            .count(),
        1,
        "the relayed MISS keeps its `errors` reference: {:?}",
        relayed.headers()
    );

    // The second is served from the cache without reaching the origin (HIT).
    let cached = client
        .get(gateway.proxy_url("/cached/orders/7"))
        .send()
        .await
        .expect("cached response");
    assert_eq!(cached.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "served from the cache");
    assert!(
        !cached.headers().contains_key("x-ferrum-diagnostic-ref"),
        "a replayed 502 is origin content, not a gateway error: {:?}",
        cached.headers()
    );

    // A gateway-generated connection failure is still referenced.
    let generated = client
        .get(gateway.proxy_url("/refused"))
        .send()
        .await
        .expect("refused response");
    let _ = gateway_error_reference(generated.status(), generated.headers());
    origin.abort();
}

// A retry loop that ends because the route rule's total deadline expired
// during backoff sends no further attempt: the detail lists only the attempt
// that led into the backoff, not a second copy for the `504` the deadline
// produced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn diagnostic_refs_route_deadline_backoff_lists_only_attempts_sent() {
    let refused = reserve_refused_tcp_port().expect("reserve refused backend port");
    let config = to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [{
            "id": "diag-backoff",
            "listen_path": "/backoff",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": refused.port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "retry": {
                "max_retries": 3,
                "retry_on_connect_failure": true,
                "retryable_methods": ["GET"],
                "backoff": {"fixed": {"delay_ms": 10_000}},
            },
            "plugins": [{"plugin_config_id": "diag-backoff-deadline"}],
        }],
        "consumers": [],
        "upstreams": [],
        // The rule's destination is the proxy's own backend, so only its
        // total deadline applies.
        "plugin_configs": [{
            "id": "diag-backoff-deadline",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy",
            "proxy_id": "diag-backoff",
            "enabled": true,
            "config": {"rules": [{
                "match": {},
                "destination": {"backend_host": "127.0.0.1", "backend_port": refused.port},
                "request_timeout_ms": 1000,
            }]},
        }],
    }));
    let gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .jwt_secret(DIAGNOSTIC_JWT_SECRET)
        .jwt_issuer(DIAGNOSTIC_JWT_ISSUER)
        .env("FERRUM_DIAGNOSTIC_REFS", "all")
        .env("FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND", "1000")
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .spawn()
        .await
        .expect("spawn gateway");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let admin = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("admin client");
    let reader = diagnostic_token(json!({"scope": "diagnostics:read", "ns": ["ferrum"]}));

    let started = Instant::now();
    let response = client
        .get(gateway.proxy_url("/backoff"))
        .send()
        .await
        .expect("backoff route response");
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "the route deadline, not the 10s backoff, ends the loop"
    );
    let token = response
        .headers()
        .get("x-gateway-error")
        .and_then(|value| value.to_str().ok());
    assert_eq!(token, Some("request_timeout"), "{:?}", response.headers());
    let references: Vec<&str> = response
        .headers()
        .get_all("x-ferrum-diagnostic-ref")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(references.len(), 1, "{:?}", response.headers());
    let lookup_url = gateway.admin_url(&format!("/diagnostics/v1/refs/{}", references[0]));
    let body = resolve_detail(&admin, &lookup_url, &reader).await;
    assert_eq!(body["status"], 504, "{body}");
    assert_eq!(body["gateway_error"], "request_timeout", "{body}");
    assert_eq!(body["detail_available"], true, "{body}");
    let detail = &body["detail"];
    assert_eq!(detail["route_timeout_phase"], "retry_backoff", "{body}");
    let attempts = detail["attempts"]
        .as_array()
        .unwrap_or_else(|| panic!("per-attempt detail: {body}"));
    assert_eq!(attempts.len(), 1, "{body}");
    let first = &attempts[0];
    assert_eq!(first["attempt"], 1, "{body}");
    assert_eq!(first["backend_dispatch"], "pre_wire_failure", "{body}");
    assert!(first["error_class"].is_string(), "{body}");
    assert!(detail.get("attempts_omitted").is_none(), "{body}");
}
