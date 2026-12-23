//! Functional coverage for H3→HTTP bridge local dispatch-policy ordering and
//! for route rule timeouts over native HTTP/3 (#5646, #5734, #5738).
//!
//! Run: `cargo build --bin ferrum-edge && cargo test --test functional_tests functional_h3_local_policy -- --ignored --nocapture`

use crate::scaffolding::port_registry::TestSocket;

use crate::scaffolding::backends::{H2Step, MatchHeaders, ScriptedH2Backend};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{GetOptions, Http3Client, Http3Response, Http3ResponseStream};
use crate::scaffolding::{reserve_colocated_tcp_udp, reserve_port};

use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
use ferrum_edge::config::types::{GatewayConfig, PluginAssociation};
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::modes::file::ServeOptions;
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, prepare_gateway_config_via_mesh_slice_with_fixtures,
};
use http::StatusCode;
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;

#[ignore]
#[test]
fn functional_h3_local_policy_pending_cap_rejects_before_backend_admission_and_retry() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_local_policy_pending_cap_rejects_before_backend_admission_and_retry_inner,
    );
}

async fn functional_h3_local_policy_pending_cap_rejects_before_backend_admission_and_retry_inner() {
    let (backend_port, backend_hits, release_backend, backend_task) = spawn_holding_backend().await;
    let gateway = start_h3_policy_gateway(pending_cap_config(backend_port))
        .await
        .expect("start h3 pending-cap gateway");

    let first_client = Http3Client::insecure().expect("first h3 client");
    let first_url = format!(
        "https://localhost:{}/h3-local-policy/first",
        gateway.https_port
    );
    let first = tokio::spawn(async move { retry_h3_get(&first_client, &first_url).await });

    wait_for_hits(&backend_hits, 1, Duration::from_secs(10)).await;

    let second_client = Http3Client::insecure().expect("second h3 client");
    let second_url = format!(
        "https://localhost:{}/h3-local-policy/second",
        gateway.https_port
    );
    let second = retry_h3_get(&second_client, &second_url).await;
    assert_eq!(
        second.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "second request should be shed by the local pending cap, got {second:?}"
    );
    assert!(
        second
            .body_text()
            .contains("in-flight request limit reached"),
        "local in-flight-cap response must not be masked by backend admission or retry: {:?}",
        second.body_text()
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(250)).await;

    release_backend.release();
    let first = first.await.expect("first h3 task joined");
    assert_eq!(
        first.status,
        StatusCode::OK,
        "first held request should complete successfully"
    );

    let third_client = Http3Client::insecure().expect("third h3 client");
    let third_url = format!(
        "https://localhost:{}/h3-local-policy/third",
        gateway.https_port
    );
    let third = retry_h3_get(&third_client, &third_url).await;
    assert_eq!(
        third.status,
        StatusCode::OK,
        "pending permit must be released after the held request completes"
    );
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A backend TLS SNI override whose pinned dial cannot be built must fail
/// closed on the H3→HTTP plain bridge — **before** the backend is dialed.
///
/// `run_plain_attempt_local_policy_or_reject` resolves the dial as a local
/// dispatch-policy decision: it runs before backend admission, before the
/// least-connections connection-start record, and before
/// `get_cross_protocol_client`. When the selected target does not resolve there
/// is nothing to pin the socket to, so dialing `current_url` would present the
/// TARGET-derived TLS server name for a route that mandates an overridden one.
///
/// `gateway-error-reason: backend_tls_sni_requires_direct_h2` is what makes this
/// deterministic and is the evidence that no dial happened: a bridge that fell
/// through to the reqwest client and let the send fail on DNS answers 502 too,
/// but with no such header. This route sets `response_body_mode: buffer`, so it
/// takes the `prebuffered_body: Some(..)` (buffered) leg; the streaming leg is
/// covered below.
#[ignore]
#[test]
fn functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_buffered() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_buffered_inner,
    );
}

async fn functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_buffered_inner() {
    let (backend_port, backend_hits, release_backend, backend_task) = spawn_holding_backend().await;
    let gateway = start_h3_policy_gateway(backend_tls_sni_config(backend_port))
        .await
        .expect("start h3 backend-SNI gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/sni",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;

    assert_eq!(
        resp.status,
        StatusCode::BAD_GATEWAY,
        "an unpinnable backend TLS SNI override must fail closed, got {resp:?}"
    );
    assert_eq!(
        resp.headers
            .get("gateway-error-reason")
            .and_then(|value| value.to_str().ok()),
        Some("backend_tls_sni_requires_direct_h2"),
        "the terminal outcome must be the SNI dispatch-policy rejection taken \
         before the dial, not a generic dial failure"
    );
    assert_backend_hits_eq(&backend_hits, 0, Duration::from_millis(250)).await;

    release_backend.release();
    gateway.shutdown().await;
    backend_task.abort();
}

/// Same fail-closed contract on the STREAMING leg: no retry and no body plugin,
/// so the bridge takes the `prebuffered_body: None` branch and relays the H3
/// request body through the bounded channel. The rejection must still terminate
/// before the dial, and must halt the request body rather than leaving the H3
/// recv half dangling (the caller passes
/// `halt_request_body_before_reject = true` for exactly this leg).
#[ignore]
#[test]
fn functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_streaming() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_streaming_inner,
    );
}

async fn functional_h3_local_policy_backend_tls_sni_unpinnable_fails_closed_streaming_inner() {
    let (backend_port, backend_hits, release_backend, backend_task) = spawn_holding_backend().await;
    let gateway = start_h3_policy_gateway(backend_tls_sni_config(backend_port))
        .await
        .expect("start h3 backend-SNI gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://localhost:{}/h3-sni-stream/sni", gateway.https_port);
    let resp = client
        .post_bytes(&url, b"streamed-request-body".to_vec())
        .await
        .expect("gateway must answer the streaming request, not hang");

    assert_eq!(
        resp.status,
        StatusCode::BAD_GATEWAY,
        "an unpinnable backend TLS SNI override must fail closed on the \
         streaming leg too, got {resp:?}"
    );
    assert_eq!(
        resp.headers
            .get("gateway-error-reason")
            .and_then(|value| value.to_str().ok()),
        Some("backend_tls_sni_requires_direct_h2")
    );
    assert_backend_hits_eq(&backend_hits, 0, Duration::from_millis(250)).await;

    release_backend.release();
    gateway.shutdown().await;
    backend_task.abort();
}

/// A stray SNI override on a PLAINTEXT backend has no server name to override,
/// and the H1/H2 fork ignores it (it is read only under
/// `DispatchKind::HttpsPool`). H3 must ignore it identically rather than fail
/// closed, or the same config is a total outage for HTTP/3 clients only.
#[ignore]
#[test]
fn functional_h3_local_policy_backend_tls_sni_on_plaintext_backend_still_dispatches() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_local_policy_backend_tls_sni_on_plaintext_backend_still_dispatches_inner,
    );
}

async fn functional_h3_local_policy_backend_tls_sni_on_plaintext_backend_still_dispatches_inner() {
    let (backend_port, backend_hits, release_backend, backend_task) = spawn_holding_backend().await;
    release_backend.release();
    let gateway = start_h3_policy_gateway(plaintext_backend_tls_sni_config(backend_port))
        .await
        .expect("start h3 plaintext-SNI gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/sni",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;

    assert_eq!(
        resp.status,
        StatusCode::OK,
        "a plaintext backend must keep dispatching despite a stray TLS SNI \
         override, matching the H1/H2 fork, got {resp:?}"
    );
    assert!(
        resp.headers.get("gateway-error-reason").is_none(),
        "no dispatch-policy rejection is expected on a plaintext backend"
    );
    wait_for_hits(&backend_hits, 1, Duration::from_secs(10)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A matched route rule's total request deadline (`request_timeout_ms`,
/// Gateway API `timeouts.request`, #5646) is enforced over native HTTP/3 rather
/// than refused: a request the backend answers in time is served, and the
/// HTTP/1.1 and HTTP/2 frontends keep advertising HTTP/3 (`Alt-Svc`) on the
/// port that serves the timed rule.
#[ignore]
#[test]
fn functional_h3_route_request_timeout_serves_plain_http_and_keeps_alt_svc() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_request_timeout_serves_plain_http_and_keeps_alt_svc_inner,
    );
}

async fn functional_h3_route_request_timeout_serves_plain_http_and_keeps_alt_svc_inner() {
    let (backend_port, backend_hits, release_backend, backend_task) = spawn_holding_backend().await;
    release_backend.release();
    let config = route_timeout_config(
        plaintext_backend_tls_sni_config(backend_port),
        json!({"request_timeout_ms": 5000, "attempt_timeout_ms": 5000}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/timed",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "a plain H3 request under a route deadline must be served, got {resp:?}"
    );
    assert_eq!(resp.body_text(), "ok");
    assert!(resp.body_error.is_none(), "unexpected body error: {resp:?}");
    wait_for_hits(&backend_hits, 1, Duration::from_secs(10)).await;

    // The origin keeps its HTTP/3 advertisement on the TCP listener.
    let tls_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .build()
        .expect("build TLS client");
    let tcp_resp = tls_client
        .get(&url)
        .send()
        .await
        .expect("HTTPS request to the timed route");
    assert_eq!(tcp_resp.status().as_u16(), 200);
    let alt_svc = tcp_resp
        .headers()
        .get("alt-svc")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        alt_svc.contains(&format!("h3=\":{}\"", gateway.https_port)),
        "HTTP/3 must stay advertised where a timed rule is served, got {alt_svc:?}"
    );

    gateway.shutdown().await;
    backend_task.abort();
}

/// Before the response head, an expired total deadline is proxy core's route
/// timeout `504` over native HTTP/3 too: the fixed body, the `backend_timeout`
/// token, and no second attempt even though the retry policy lists `504`.
#[ignore]
#[test]
fn functional_h3_route_request_timeout_answers_504_before_the_response_head() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_request_timeout_answers_504_before_the_response_head_inner,
    );
}

async fn functional_h3_route_request_timeout_answers_504_before_the_response_head_inner() {
    let (backend_port, backend_hits, _hold_backend, backend_task) = spawn_holding_backend().await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [504],
                "retryable_methods": ["GET"],
                "retry_on_connect_failure": true
            })),
        ),
        json!({"request_timeout_ms": 400}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/stalled",
        gateway.https_port
    );
    let started = Instant::now();
    let resp = retry_h3_get(&client, &url).await;
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "a stalled backend under a route deadline must end in 504, got {resp:?}"
    );
    assert!(
        resp.body_text().contains("Request timeout"),
        "unexpected route timeout body: {:?}",
        resp.body_text()
    );
    assert_eq!(
        resp.headers
            .get("x-gateway-error")
            .and_then(|value| value.to_str().ok()),
        Some("backend_timeout")
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the 504 must arrive at the route deadline, not the operator's read timeout: {elapsed:?}"
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// After the response head, the total deadline cuts the body: the stream is
/// reset rather than finished, so a client can never mistake the truncated
/// body for a complete one.
#[ignore]
#[test]
fn functional_h3_route_request_timeout_resets_a_committed_body() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_request_timeout_resets_a_committed_body_inner,
    );
}

async fn functional_h3_route_request_timeout_resets_a_committed_body_inner() {
    let (backend_port, backend_task) = spawn_partial_body_backend().await;
    let config = route_timeout_config(
        plaintext_backend_tls_sni_config(backend_port),
        json!({"request_timeout_ms": 600}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/partial",
        gateway.https_port
    );
    let started = Instant::now();
    let resp = retry_h3_get(&client, &url).await;
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the backend head was committed before the deadline, got {resp:?}"
    );
    assert!(
        resp.body_error.is_some(),
        "the committed body must end in a stream reset, not a clean finish: {resp:?}"
    );
    assert!(
        resp.body_bytes.len() < PARTIAL_BODY_DECLARED_LEN,
        "the cut body must be short: {} bytes",
        resp.body_bytes.len()
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the body must be cut at the route deadline: {elapsed:?}"
    );

    gateway.shutdown().await;
    backend_task.abort();
}

/// A client that stops reading a streamed response parks the gateway's
/// response write in QUIC flow control, where the relay never reaches its own
/// route-deadline arm. The write races the route deadline itself (PR #5741):
/// at the deadline the stream is reset and the backend stream is released,
/// instead of both being held until the client reads again.
#[ignore]
#[test]
fn functional_h3_route_request_timeout_cuts_a_client_that_stops_reading() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_request_timeout_cuts_a_client_that_stops_reading_inner,
    );
}

async fn functional_h3_route_request_timeout_cuts_a_client_that_stops_reading_inner() {
    let (backend_port, backend_released, backend_task) = spawn_endless_body_backend().await;
    let config = route_timeout_config(
        plaintext_backend_tls_sni_config(backend_port),
        json!({"request_timeout_ms": 1500}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    // A tiny per-stream receive window makes the flow-control stall
    // deterministic instead of depending on Quinn's default.
    let client = Http3Client::insecure_with_stream_receive_window(4 * 1024).expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/stalled-reader",
        gateway.https_port
    );
    // `started` is taken just before the attempt that opened the stream, so
    // gateway-startup retries cannot pad the lower bound below.
    let (started, mut stream) = retry_open_response_stream(&client, &url).await;
    let (status, _) = stream.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    let first = stream
        .recv_data()
        .await
        .expect("the body must start before the deadline")
        .expect("the body must not end before the deadline");
    assert!(!first.is_empty());

    // From here the client never reads, so the relay's next write parks.
    let release_by = Instant::now() + Duration::from_secs(5);
    while !backend_released.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < release_by,
            "the backend stream outlived the route deadline while the client stalled"
        );
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        started.elapsed() >= Duration::from_millis(1_400),
        "the backend stream was released before the route deadline: {:?}",
        started.elapsed()
    );

    // The truncated body ends in the route cut's `H3_REQUEST_CANCELLED` reset,
    // never a clean finish or any other reset code.
    let reset_by = Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.recv_data()).await {
            Ok(Err(err)) => {
                let err = err.to_string();
                assert!(
                    err.contains("H3_REQUEST_CANCELLED"),
                    "the cut body must end in an H3_REQUEST_CANCELLED reset, got {err:?}"
                );
                break;
            }
            Ok(Ok(Some(_))) => assert!(
                Instant::now() < reset_by,
                "the stalled stream kept receiving past the route deadline"
            ),
            Ok(Ok(None)) => panic!("the cut body must be reset, not finished cleanly"),
            Err(_) => panic!("the stalled stream was not reset after the route deadline"),
        }
    }

    gateway.shutdown().await;
    backend_task.abort();
}

/// Without any route deadline, a client that stops reading a response is bounded
/// by `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`, as on HTTP/1.1 and HTTP/2: the
/// stream is reset and the backend connection behind it is released, although
/// the client keeps its QUIC connection alive. The stall is the client's, so a
/// breaker that opens on one failure still admits the next request.
#[ignore]
#[test]
fn functional_h3_client_write_timeout_releases_backend_of_a_client_that_stops_reading() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_client_write_timeout_releases_backend_of_a_client_that_stops_reading_inner,
    );
}

async fn functional_h3_client_write_timeout_releases_backend_of_a_client_that_stops_reading_inner()
{
    let (backend_port, backend_released, backend_task) = spawn_endless_body_backend().await;
    let mut config = plaintext_backend_tls_sni_config(backend_port);
    for proxy in &mut config.proxies {
        proxy.circuit_breaker = Some(
            serde_json::from_value(json!({"failure_threshold": 1, "timeout_seconds": 60}))
                .expect("circuit breaker config is valid"),
        );
    }
    let gateway = start_h3_policy_gateway_with_env(config, |env| {
        env.http_client_write_timeout_seconds = 1;
    })
    .await
    .expect("start h3 client-write-timeout gateway");

    let client = Http3Client::insecure_with_stream_receive_window(4 * 1024).expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/stalled-reader",
        gateway.https_port
    );
    let (started, mut stream) = retry_open_response_stream(&client, &url).await;
    let (status, _) = stream.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK);
    let first = stream
        .recv_data()
        .await
        .expect("the body must start")
        .expect("the body must not end");
    assert!(!first.is_empty());

    // From here the client never reads, so the relay's next write parks.
    let release_by = Instant::now() + Duration::from_secs(10);
    while !backend_released.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < release_by,
            "a client that never reads kept holding the backend connection"
        );
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the bound fired before a whole window: {:?}",
        started.elapsed()
    );

    // The truncated body ends in a reset, never in a clean finish.
    let reset_by = Instant::now() + Duration::from_secs(5);
    loop {
        match stream.recv_data().await {
            Ok(Some(_)) => assert!(
                Instant::now() < reset_by,
                "the stalled stream kept receiving after the bound"
            ),
            Ok(None) => panic!("the cut body must be reset, not finished cleanly"),
            Err(err) => {
                let err = err.to_string();
                assert!(
                    err.contains("H3_REQUEST_CANCELLED"),
                    "the cut body must end in an H3_REQUEST_CANCELLED reset, got {err:?}"
                );
                break;
            }
        }
    }

    let (_, mut next) = retry_open_response_stream(&client, &url).await;
    let (status, _) = next.recv_response().await.expect("next response head");
    assert_eq!(
        status,
        StatusCode::OK,
        "a client that stopped reading must not count against the backend"
    );
    next.cancel_response_download();

    gateway.shutdown().await;
    backend_task.abort();
}

/// The per-attempt budget (`attempt_timeout_ms`, Gateway API
/// `timeouts.backendRequest`) ends a stalled attempt with the ordinary,
/// retryable backend-timeout `504`; the retry replays the retained request
/// body to the next attempt, which answers.
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_retries_and_replays_the_body() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_attempt_budget_retries_and_replays_the_body_inner,
    );
}

async fn functional_h3_route_attempt_budget_retries_and_replays_the_body_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_echo_backend(1).await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [504],
                "retryable_methods": ["POST"],
                "retry_on_connect_failure": true
            })),
        ),
        json!({"attempt_timeout_ms": 400}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/replayed",
        gateway.https_port
    );
    let payload = "replayed-request-body";
    let resp = retry_h3_post(&client, &url, payload).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the retry after the attempt budget must be served, got {resp:?}"
    );
    assert_eq!(
        resp.body_text(),
        payload,
        "the retry must replay the retained request body"
    );
    wait_for_hits(&backend_hits, 2, Duration::from_secs(10)).await;
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// With every attempt stalled, each is ended by its own fresh budget and the
/// last one's ordinary backend-timeout `504` reaches the client.
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_bounds_every_attempt() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_attempt_budget_bounds_every_attempt_inner,
    );
}

async fn functional_h3_route_attempt_budget_bounds_every_attempt_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_echo_backend(usize::MAX).await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [504],
                "retryable_methods": ["POST"],
                "retry_on_connect_failure": true
            })),
        ),
        json!({"attempt_timeout_ms": 300}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/stalled",
        gateway.https_port
    );
    let started = Instant::now();
    let resp = retry_h3_post(&client, &url, "payload").await;
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "every stalled attempt must end on its budget, got {resp:?}"
    );
    assert!(
        resp.body_text().contains("Backend timeout"),
        "an attempt budget is the ordinary backend timeout: {:?}",
        resp.body_text()
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "each attempt must end on its own budget: {elapsed:?}"
    );
    wait_for_hits(&backend_hits, 2, Duration::from_secs(10)).await;
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A gRPC-Web pass-through call folds the rule's per-attempt budget
/// (`attempt_timeout_ms`, Gateway API `timeouts.backendRequest`) into its RPC
/// deadline. Over the HTTP/3 bridge each retry attempt runs under a fresh
/// budget, exactly as on HTTP/1.1 and HTTP/2: two attempts that each fit the
/// budget complete, although together they overrun a single budget.
#[ignore]
#[test]
fn functional_h3_grpc_web_route_attempt_budget_is_fresh_for_each_retry() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_route_attempt_budget_is_fresh_for_each_retry_inner,
    );
}

async fn functional_h3_grpc_web_route_attempt_budget_is_fresh_for_each_retry_inner() {
    let (backend_port, backend_hits, backend_task) =
        spawn_delayed_backend(Duration::from_millis(700), 503).await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [503],
                "retryable_methods": ["POST"],
                "retry_on_connect_failure": true
            })),
        ),
        json!({"attempt_timeout_ms": 1200}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Call",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"fresh-budget");
    let resp = retry_h3_post_as(&client, &url, "application/grpc-web+proto", &frame).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the retried gRPC-Web call must be served, got {resp:?}"
    );
    assert!(
        resp.body_bytes.starts_with(&frame),
        "the retry must run under a fresh budget and replay the request frame, got {resp:?}"
    );
    wait_for_hits(&backend_hits, 2, Duration::from_secs(10)).await;
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A buffered response body is part of its attempt on the HTTP/3 bridge too
/// (#5738). The first attempt's HTTP/1.1 backend sends a `200` head and then
/// stalls its body; nothing has reached the client yet, so the rule's
/// per-attempt budget ends that attempt with the retryable backend timeout,
/// and the retry, under a fresh budget and the same total deadline, is served.
///
/// `after_proxy` runs exactly once, for the served response and never for the
/// discarded attempt: the rule's one-shot response `add` appends to the
/// backend's `x-route-trace` value exactly once.
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_retries_a_stalled_buffered_body() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_attempt_budget_retries_a_stalled_buffered_body_inner,
    );
}

async fn functional_h3_route_attempt_budget_retries_a_stalled_buffered_body_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_stalled_body_backend(1).await;
    let mut config = buffered_route_timeout_config(
        backend_port,
        json!(["GET"]),
        json!({
            "request_timeout_ms": 3000,
            "attempt_timeout_ms": 300,
            "response_transform": [{
                "operation": "add",
                "target": "header",
                "key": "x-route-trace",
                "value": "route"
            }]
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "h3-route-response-transform",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "response_transformer",
            "scope": "global",
            "enabled": true,
            "config": {"apply_route_overrides": true}
        }))
        .expect("response transformer plugin config is valid"),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/buffered",
        gateway.https_port
    );
    let started = Instant::now();
    let resp = retry_h3_get(&client, &url).await;
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "a body stall before commit must be retried, got {resp:?}"
    );
    assert_eq!(resp.body_text(), STALLED_BODY_RETRY_PAYLOAD);
    assert!(resp.body_error.is_none(), "unexpected body error: {resp:?}");
    let traces: Vec<_> = resp.headers.get_all("x-route-trace").iter().collect();
    assert_eq!(
        traces,
        vec!["backend,route"],
        "after_proxy must run once, for the served response only: {resp:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the retry must run inside the total deadline: {elapsed:?}"
    );
    wait_for_hits(&backend_hits, 2, Duration::from_secs(10)).await;
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// The same in-attempt collection over an HTTP/2 backend (#5738): the stalled
/// first stream is cancelled at its budget, and the retry opens a new stream
/// on the pooled connection, which answers.
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_retries_a_stalled_buffered_body_from_h2() {
    crate::common::in_process_gateway_runtime(4).block_on(
        functional_h3_route_attempt_budget_retries_a_stalled_buffered_body_from_h2_inner(),
    );
}

async fn functional_h3_route_attempt_budget_retries_a_stalled_buffered_body_from_h2_inner() {
    let ca = TestCa::new("h3-buffered-body-retry").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind h2 backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let declared_len = STALLED_BODY_RETRY_PAYLOAD.len().to_string();
    let backend = ScriptedH2Backend::builder_tls(listener, &cert, &key)
        .expect("h2 tls backend builder")
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", declared_len.clone()),
        ]))
        .step(H2Step::ExpectReset(Duration::from_secs(10)))
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
            ("content-length", declared_len),
        ]))
        .step(H2Step::RespondData {
            data: bytes::Bytes::from_static(STALLED_BODY_RETRY_PAYLOAD.as_bytes()),
            end_stream: true,
        })
        .spawn()
        .expect("spawn h2 backend");
    let mut config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "https",
            None,
            json!({"connection_pool_http": {"http1_max_pending_requests": 1}}),
            Some(stalled_body_retry_policy(json!(["GET"]))),
        ),
        json!({"request_timeout_ms": 3000, "attempt_timeout_ms": 300}),
    );
    buffer_every_response(&mut config);
    // The route dials through its upstream, whose backend TLS settings govern
    // the dial (the proxy's `backend_tls_verify_server_cert` applies only to a
    // direct backend). Without this every attempt fails the handshake against
    // the test CA's leaf before a stream is opened.
    for upstream in &mut config.upstreams {
        upstream.backend_tls_verify_server_cert = false;
    }
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/buffered",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "a body stall before commit must be retried over HTTP/2, got {resp:?}; \
         backend accepted={} streams={} resets={} step_errors={:?}",
        backend.accepted_connections(),
        backend.received_stream_count(),
        backend.stream_reset_count(),
        backend.step_errors().await
    );
    assert_eq!(resp.body_text(), STALLED_BODY_RETRY_PAYLOAD);
    assert_eq!(
        backend.received_stream_count(),
        2,
        "one stalled attempt and its retry"
    );
    assert_eq!(
        backend.stream_reset_count(),
        1,
        "the discarded attempt's stream must be cancelled"
    );
    backend.assert_no_step_errors().await;

    gateway.shutdown().await;
}

/// Controls for #5738: the in-attempt collection adds no retry the policy does
/// not allow. With every body stalled, the last allowed attempt still ends in
/// the ordinary backend-timeout `504`; a method the policy does not retry is
/// answered after one attempt.
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_stalled_body_keeps_the_retry_policy() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_attempt_budget_stalled_body_keeps_the_retry_policy_inner,
    );
}

async fn functional_h3_route_attempt_budget_stalled_body_keeps_the_retry_policy_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_stalled_body_backend(usize::MAX).await;
    let config = buffered_route_timeout_config(
        backend_port,
        json!(["GET"]),
        json!({"request_timeout_ms": 3000, "attempt_timeout_ms": 300}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/buffered",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "the last allowed attempt must end on its budget, got {resp:?}"
    );
    assert!(
        resp.body_text().contains("Backend timeout"),
        "an attempt budget is the ordinary backend timeout: {:?}",
        resp.body_text()
    );
    wait_for_hits(&backend_hits, 2, Duration::from_secs(10)).await;
    assert_backend_hits_eq(&backend_hits, 2, Duration::from_millis(250)).await;

    let resp = retry_h3_post(&client, &url, "not-retried").await;
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "a method the policy does not retry must end on its budget, got {resp:?}"
    );
    assert_backend_hits_eq(&backend_hits, 3, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A total deadline that expires while a buffered body is collected is the
/// route timeout `504` and is never retried, even though the attempt budget
/// has time left and the policy lists `504` (#5738).
#[ignore]
#[test]
fn functional_h3_route_request_timeout_during_buffered_body_is_not_retried() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_request_timeout_during_buffered_body_is_not_retried_inner,
    );
}

async fn functional_h3_route_request_timeout_during_buffered_body_is_not_retried_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_stalled_body_backend(usize::MAX).await;
    let config = buffered_route_timeout_config(
        backend_port,
        json!(["GET"]),
        json!({"request_timeout_ms": 400, "attempt_timeout_ms": 2000}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/buffered",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;
    assert_eq!(
        resp.status,
        StatusCode::GATEWAY_TIMEOUT,
        "a spent total deadline must end the request, got {resp:?}"
    );
    assert!(
        resp.body_text().contains("Request timeout"),
        "unexpected route timeout body: {:?}",
        resp.body_text()
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(500)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A streamed response whose head already reached the client is never
/// retried: the rule's per-attempt budget cuts its body with a stream reset
/// (#5738 changes only buffered collection).
#[ignore]
#[test]
fn functional_h3_route_attempt_budget_cuts_a_committed_streamed_body() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_route_attempt_budget_cuts_a_committed_streamed_body_inner,
    );
}

async fn functional_h3_route_attempt_budget_cuts_a_committed_streamed_body_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_stalled_body_backend(usize::MAX).await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(stalled_body_retry_policy(json!(["GET"]))),
        ),
        json!({"attempt_timeout_ms": 300}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/streamed",
        gateway.https_port
    );
    let resp = retry_h3_get(&client, &url).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the streamed head was committed before the budget, got {resp:?}"
    );
    assert!(
        resp.body_error.is_some(),
        "the committed body must end in a stream reset: {resp:?}"
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(500)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// A gRPC-Web pass-through call whose rule budget expires after the request
/// was sent gets the charged backend terminal, `Backend deadline exceeded`, as
/// on HTTP/1.1 and HTTP/2, not the gateway's own deadline wording (#5734).
/// It is still a final reject that `after_proxy` decorates: a browser client
/// gets the CORS headers that let it read the gRPC status.
#[ignore]
#[test]
fn functional_h3_grpc_web_attempt_budget_expiry_answers_backend_deadline_exceeded() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_attempt_budget_expiry_answers_backend_deadline_exceeded_inner,
    );
}

async fn functional_h3_grpc_web_attempt_budget_expiry_answers_backend_deadline_exceeded_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_echo_backend(usize::MAX).await;
    let mut config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            None,
        ),
        json!({"attempt_timeout_ms": 300}),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "h3-grpc-web-cors",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "cors",
            "scope": "global",
            "enabled": true,
            "config": {
                "allowed_origins": [GRPC_WEB_CORS_ORIGIN],
                "exposed_headers": ["grpc-status", "grpc-message"]
            }
        }))
        .expect("cors plugin config is valid"),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Stall",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"stalled");
    let started = Instant::now();
    let resp = retry_h3_post_with_headers(
        &client,
        &url,
        "application/grpc-web+proto",
        &frame,
        &[("origin", GRPC_WEB_CORS_ORIGIN)],
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "gRPC-Web errors ride HTTP 200, got {resp:?}"
    );
    assert_eq!(
        resp.headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some(GRPC_WEB_CORS_ORIGIN),
        "after_proxy must decorate the charged terminal: {resp:?}"
    );
    let exposed = resp
        .headers
        .get("access-control-expose-headers")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        exposed.contains("grpc-status"),
        "the browser must be allowed to read the gRPC status: {resp:?}"
    );
    let body = resp.body_text();
    assert!(
        body.contains("grpc-status: 4"),
        "the budget expiry must be DEADLINE_EXCEEDED: {body:?}"
    );
    assert!(
        body.contains("Backend deadline exceeded"),
        "a charged budget expiry must use the backend terminal: {body:?}"
    );
    assert!(
        !body.contains("Deadline exceeded at gateway"),
        "a charged budget expiry is not the gateway's own deadline: {body:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the call must end at its budget: {elapsed:?}"
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// The same gRPC-Web budget expiry over HTTP/1.1 and HTTP/2 keeps the charged
/// `Backend deadline exceeded` terminal when an `after_proxy` plugin (CORS)
/// decorates it (#5744). Proxy core ends the spent attempt budget when it
/// charges the expiry; before, the first `after_proxy` hook read that expired
/// budget as the gateway's own deadline and the client got `Deadline exceeded
/// at gateway` instead.
///
/// Pass-through gRPC-Web over HTTP/1.1 and HTTP/2 rides proxy core's native
/// gRPC branch, which dials this plaintext backend over h2c. The backend is a
/// scripted h2c peer that accepts the call and never answers, so the budget
/// expires after the request was sent and proxy core charges it. An HTTP/1.1
/// backend never sends the h2c SETTINGS frame: the budget would expire during
/// connection acquisition instead, which is the gateway's own deadline.
#[ignore]
#[test]
fn functional_grpc_web_attempt_budget_expiry_keeps_backend_wording_over_tcp() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_grpc_web_attempt_budget_expiry_keeps_backend_wording_over_tcp_inner,
    );
}

async fn functional_grpc_web_attempt_budget_expiry_keeps_backend_wording_over_tcp_inner() {
    for http2 in [false, true] {
        assert_tcp_grpc_web_attempt_budget_expiry_wording(http2).await;
    }
}

async fn assert_tcp_grpc_web_attempt_budget_expiry_wording(http2: bool) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind h2c backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let mut backend = ScriptedH2Backend::builder_plain(listener)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::AwaitTestSignal)
        .spawn()
        .expect("spawn h2c backend");
    let mut config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            None,
        ),
        json!({"attempt_timeout_ms": 300}),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "tcp-grpc-web-cors",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "cors",
            "scope": "global",
            "enabled": true,
            "config": {
                "allowed_origins": [GRPC_WEB_CORS_ORIGIN],
                "exposed_headers": ["grpc-status", "grpc-message"]
            }
        }))
        .expect("cors plugin config is valid"),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start route-deadline gateway");

    let builder = reqwest::Client::builder().danger_accept_invalid_certs(true);
    let client = if http2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    }
    .build()
    .expect("build TLS client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Stall",
        gateway.https_port
    );
    let mut attempts = 0;
    let (resp, elapsed) = loop {
        attempts += 1;
        let started = Instant::now();
        let sent = client
            .post(&url)
            .header("content-type", "application/grpc-web+proto")
            .header("origin", GRPC_WEB_CORS_ORIGIN)
            .body(grpc_web_data_frame(b"stalled"))
            .send()
            .await;
        match sent {
            Ok(resp) => break (resp, started.elapsed()),
            Err(error) if attempts < 20 => {
                eprintln!("gRPC-Web call over TCP not answered yet: {error}");
                sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("gRPC-Web call over TCP failed: {error}"),
        }
    };
    let protocol = if http2 { "HTTP/2" } else { "HTTP/1.1" };
    assert_eq!(
        resp.status().as_u16(),
        200,
        "{protocol}: gRPC-Web errors ride HTTP 200"
    );
    let cors = resp
        .headers()
        .get("access-control-allow-origin")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    assert_eq!(
        cors.as_deref(),
        Some(GRPC_WEB_CORS_ORIGIN),
        "{protocol}: after_proxy must decorate the charged terminal"
    );
    let header_message = resp
        .headers()
        .get("grpc-message")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let body = resp.text().await.expect("gRPC-Web terminal body");
    let terminal = format!("{header_message}\n{body}");
    assert!(
        terminal.contains("Backend deadline exceeded"),
        "{protocol}: a charged budget expiry must use the backend terminal: {terminal:?}"
    );
    assert!(
        !terminal.contains("Deadline exceeded at gateway"),
        "{protocol}: a charged budget expiry is not the gateway's own deadline: {terminal:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "{protocol}: the call must end at its budget: {elapsed:?}"
    );
    sleep(Duration::from_millis(250)).await;
    assert_eq!(
        backend.received_stream_count(),
        1,
        "{protocol}: the stalled call must reach the backend exactly once"
    );

    gateway.shutdown().await;
    backend.shutdown();
}

/// Gateway-generated gRPC-Web error terminals on proxy core's native gRPC
/// branch are decorated by `after_proxy` (#5747), so a browser client gets the
/// CORS headers that let it read the gRPC status instead of an opaque CORS
/// failure. Covers backend unavailable (a refused dial) and the gateway's own
/// deadline (the client's `grpc-timeout` expiring while the backend holds the
/// call) over HTTP/1.1 and HTTP/2. Each terminal keeps its wording.
#[ignore]
#[test]
fn functional_grpc_web_gateway_error_terminals_carry_cors_over_tcp() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_grpc_web_gateway_error_terminals_carry_cors_over_tcp_inner,
    );
}

async fn functional_grpc_web_gateway_error_terminals_carry_cors_over_tcp_inner() {
    for http2 in [false, true] {
        assert_tcp_grpc_web_backend_unavailable_carries_cors(http2).await;
        assert_tcp_grpc_web_gateway_deadline_carries_cors(http2).await;
    }
}

async fn assert_tcp_grpc_web_backend_unavailable_carries_cors(http2: bool) {
    let protocol = if http2 { "HTTP/2" } else { "HTTP/1.1" };
    let backend_port = refused_backend_port().await;
    let gateway = start_h3_policy_gateway(grpc_web_cors_config(backend_port))
        .await
        .expect("start gRPC-Web CORS gateway");

    let terminal = send_tcp_grpc_web_call(gateway.https_port, http2, &[]).await;
    assert_grpc_web_terminal_carries_cors(protocol, &terminal);
    assert!(
        terminal.text.contains("Backend unavailable"),
        "{protocol}: a refused dial is the backend-unavailable terminal: {:?}",
        terminal.text
    );

    gateway.shutdown().await;
}

async fn assert_tcp_grpc_web_gateway_deadline_carries_cors(http2: bool) {
    let protocol = if http2 { "HTTP/2" } else { "HTTP/1.1" };
    // A scripted h2c backend that accepts the call and never answers, so the
    // client's deadline expires while the backend holds it.
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind h2c backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let mut backend = ScriptedH2Backend::builder_plain(listener)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::AwaitTestSignal)
        .spawn()
        .expect("spawn h2c backend");
    let gateway = start_h3_policy_gateway(grpc_web_cors_config(backend_port))
        .await
        .expect("start gRPC-Web CORS gateway");

    let terminal =
        send_tcp_grpc_web_call(gateway.https_port, http2, &[("grpc-timeout", "300m")]).await;
    assert_grpc_web_terminal_carries_cors(protocol, &terminal);
    assert!(
        terminal.text.contains("Deadline exceeded at gateway"),
        "{protocol}: the client deadline is the gateway deadline terminal: {:?}",
        terminal.text
    );
    assert!(
        terminal.elapsed < Duration::from_secs(5),
        "{protocol}: the call must end at its deadline: {:?}",
        terminal.elapsed
    );

    gateway.shutdown().await;
    backend.shutdown();
}

/// The HTTP/3 bridge decorates its gateway-generated gRPC-Web error terminals
/// too (#5747): a refused backend dial answers `UNAVAILABLE` with the CORS
/// headers a browser client needs to read it.
#[ignore]
#[test]
fn functional_h3_grpc_web_backend_unavailable_carries_cors() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_backend_unavailable_carries_cors_inner,
    );
}

async fn functional_h3_grpc_web_backend_unavailable_carries_cors_inner() {
    let backend_port = refused_backend_port().await;
    let gateway = start_h3_policy_gateway(grpc_web_cors_config(backend_port))
        .await
        .expect("start h3 gRPC-Web CORS gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Unavailable",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"unavailable");
    let resp = retry_h3_post_with_headers(
        &client,
        &url,
        "application/grpc-web+proto",
        &frame,
        &[("origin", GRPC_WEB_CORS_ORIGIN)],
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "gRPC-Web errors ride HTTP 200, got {resp:?}"
    );
    assert_eq!(
        resp.headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some(GRPC_WEB_CORS_ORIGIN),
        "after_proxy must decorate the gateway error terminal: {resp:?}"
    );
    let exposed = resp
        .headers
        .get("access-control-expose-headers")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        exposed.contains("grpc-status"),
        "the browser must be allowed to read the gRPC status: {resp:?}"
    );
    let body = resp.body_text();
    assert!(
        body.contains("grpc-status: 14"),
        "a refused dial must be UNAVAILABLE: {body:?}"
    );

    gateway.shutdown().await;
}

/// A gRPC-Web response too large for the gateway's response ceiling is a
/// gateway error terminal the HTTP/3 bridge decorates too (#5747), with no RPC
/// deadline and no body policy in force. A declared length is refused before
/// `after_proxy` runs, so the terminal runs the reject-path hooks. A chunked
/// body is refused while it is collected, after `after_proxy` decorated its
/// head, so the terminal carries that head's gateway decorations. Either way
/// the browser client gets the CORS headers it needs to read the gRPC status.
#[ignore]
#[test]
fn functional_h3_grpc_web_too_large_response_carries_cors() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_too_large_response_carries_cors_inner,
    );
}

async fn functional_h3_grpc_web_too_large_response_carries_cors_inner() {
    for chunked in [false, true] {
        assert_h3_grpc_web_too_large_response_carries_cors(chunked).await;
    }
}

async fn assert_h3_grpc_web_too_large_response_carries_cors(chunked: bool) {
    let leg = if chunked {
        "chunked, refused after the head"
    } else {
        "declared length, refused before the head"
    };
    let (backend_port, backend_task) = if chunked {
        spawn_grpc_web_chunked_bulk_backend().await
    } else {
        spawn_grpc_web_bulk_backend().await
    };
    let mut config = grpc_web_cors_config(backend_port);
    if chunked {
        // Buffered, so the collector finds the body too large only after
        // `after_proxy` decorated the response head.
        buffer_every_response(&mut config);
    }
    let gateway = start_h3_policy_gateway_with_env(config, |env| {
        env.max_response_body_size_bytes = GRPC_WEB_TOO_LARGE_RESPONSE_LIMIT;
    })
    .await
    .expect("start h3 gRPC-Web CORS gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Bulk",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"bulk");
    let resp = retry_h3_post_with_headers(
        &client,
        &url,
        "application/grpc-web+proto",
        &frame,
        &[("origin", GRPC_WEB_CORS_ORIGIN)],
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "{leg}: gRPC-Web errors ride HTTP 200, got {resp:?}"
    );
    assert_eq!(
        resp.headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some(GRPC_WEB_CORS_ORIGIN),
        "{leg}: the too-large terminal must carry the CORS decoration: {resp:?}"
    );
    let body = resp.body_text();
    assert!(
        body.contains("grpc-status:") && !body.contains("grpc-status: 0"),
        "{leg}: a too-large response must end in a gRPC error: {body:?}"
    );

    gateway.shutdown().await;
    backend_task.abort();
}

/// A backend port nothing listens on, so every dial to it is refused.
async fn refused_backend_port() -> u16 {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("reserve refused backend port");
    listener.local_addr().expect("backend addr").port()
}

/// The H3 policy route over the plaintext backend on `backend_port`, with a
/// global CORS policy that admits [`GRPC_WEB_CORS_ORIGIN`] and exposes the
/// gRPC status fields.
fn grpc_web_cors_config(backend_port: u16) -> GatewayConfig {
    let mut config = h3_policy_config(
        backend_port,
        "http",
        None,
        json!({"tls": {"sni": "backend-sni.example.com"}}),
        None,
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "gateway-terminal-grpc-web-cors",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "cors",
            "scope": "global",
            "enabled": true,
            "config": {
                "allowed_origins": [GRPC_WEB_CORS_ORIGIN],
                "exposed_headers": ["grpc-status", "grpc-message"]
            }
        }))
        .expect("cors plugin config is valid"),
    );
    config
}

/// The client-visible terminal of one gRPC-Web call over HTTP/1.1 or HTTP/2.
struct TcpGrpcWebTerminal {
    status: u16,
    allow_origin: Option<String>,
    expose_headers: String,
    /// The `grpc-message` header and the body, where a gRPC-Web terminal
    /// carries its trailer frame.
    text: String,
    elapsed: Duration,
}

/// One gRPC-Web call over HTTP/1.1 or HTTP/2 from [`GRPC_WEB_CORS_ORIGIN`],
/// retried while the gateway starts.
async fn send_tcp_grpc_web_call(
    https_port: u16,
    http2: bool,
    headers: &[(&str, &str)],
) -> TcpGrpcWebTerminal {
    let builder = reqwest::Client::builder().danger_accept_invalid_certs(true);
    let client = if http2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    }
    .build()
    .expect("build TLS client");
    let url = format!("https://localhost:{https_port}/h3-local-policy/echo.Echo/Call");
    let mut attempts = 0;
    let (resp, elapsed) = loop {
        attempts += 1;
        let started = Instant::now();
        let mut request = client
            .post(&url)
            .header("content-type", "application/grpc-web+proto")
            .header("origin", GRPC_WEB_CORS_ORIGIN)
            .body(grpc_web_data_frame(b"call"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        match request.send().await {
            Ok(resp) => break (resp, started.elapsed()),
            Err(error) if attempts < 20 => {
                eprintln!("gRPC-Web call over TCP not answered yet: {error}");
                sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("gRPC-Web call over TCP failed: {error}"),
        }
    };
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let status = resp.status().as_u16();
    let allow_origin = header("access-control-allow-origin");
    let expose_headers = header("access-control-expose-headers").unwrap_or_default();
    let header_message = header("grpc-message").unwrap_or_default();
    let body = resp.text().await.expect("gRPC-Web terminal body");
    TcpGrpcWebTerminal {
        status,
        allow_origin,
        expose_headers,
        text: format!("{header_message}\n{body}"),
        elapsed,
    }
}

/// A gRPC-Web terminal a browser client can read: HTTP 200 with the CORS
/// headers that admit its origin and expose the gRPC status.
fn assert_grpc_web_terminal_carries_cors(protocol: &str, terminal: &TcpGrpcWebTerminal) {
    assert_eq!(
        terminal.status, 200,
        "{protocol}: gRPC-Web errors ride HTTP 200"
    );
    assert_eq!(
        terminal.allow_origin.as_deref(),
        Some(GRPC_WEB_CORS_ORIGIN),
        "{protocol}: after_proxy must decorate the gateway error terminal"
    );
    assert!(
        terminal
            .expose_headers
            .to_ascii_lowercase()
            .contains("grpc-status"),
        "{protocol}: the browser must be allowed to read the gRPC status: {:?}",
        terminal.expose_headers
    );
}

/// A gRPC-Web client deadline that cuts a response body write parked in QUIC
/// flow control resets ONLY that stream (#5745). The bridge used to append its
/// `DEADLINE_EXCEEDED` trailer frame after the cut write: h3-quinn still held
/// the cut frame, failed that DATA write with a connection-level error, and h3
/// closed the whole QUIC connection with `H3_INTERNAL_ERROR`. The streamed and
/// the buffered response legs are both covered, and a follow-up request on the
/// same connection must still be answered.
#[ignore]
#[test]
fn functional_h3_grpc_web_deadline_after_a_stalled_body_write_resets_only_its_stream() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_deadline_after_a_stalled_body_write_resets_only_its_stream_inner,
    );
}

async fn functional_h3_grpc_web_deadline_after_a_stalled_body_write_resets_only_its_stream_inner() {
    for buffered in [false, true] {
        assert_grpc_web_deadline_after_a_stalled_body_write(buffered).await;
    }
}

async fn assert_grpc_web_deadline_after_a_stalled_body_write(buffered: bool) {
    let leg = if buffered { "buffered" } else { "streamed" };
    let (backend_port, backend_task) = spawn_grpc_web_bulk_backend().await;
    let mut config = plaintext_backend_tls_sni_config(backend_port);
    if buffered {
        buffer_every_response(&mut config);
    }
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 gRPC-Web gateway");

    // A tiny per-stream receive window parks the bridge's body write in QUIC
    // flow control once the client stops reading.
    let client = Http3Client::insecure_with_stream_receive_window(4 * 1024).expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Bulk",
        gateway.https_port
    );
    let connect_by = Instant::now() + Duration::from_secs(10);
    let mut connection = loop {
        match client.connect(&url).await {
            Ok(connection) => break connection,
            Err(_) if Instant::now() < connect_by => sleep(Duration::from_millis(100)).await,
            Err(error) => panic!("{leg}: QUIC connection to the gateway failed: {error}"),
        }
    };
    let frame = grpc_web_data_frame(b"bulk");
    let options = GetOptions::default()
        .method(http::Method::POST)
        .header("content-type", "application/grpc-web+proto")
        .header("content-length", frame.len().to_string())
        .header("grpc-timeout", "1500m")
        .body(bytes::Bytes::from(frame));
    let mut stalled = connection
        .open_stream(&url, options, true)
        .await
        .expect("open the gRPC-Web call");
    let (status, _) = stalled.recv_response().await.expect("response head");
    assert_eq!(status, StatusCode::OK, "{leg}: the head lands in time");

    // Never read the body: the bridge's body write parks until the client's
    // `grpc-timeout` cuts it.
    sleep(Duration::from_secs(3)).await;

    let miss = format!("https://localhost:{}/no-such-route", gateway.https_port);
    let follow_up = connection.get(&miss).await.unwrap_or_else(|error| {
        panic!("{leg}: the cut body write closed its whole QUIC connection: {error}")
    });
    assert_eq!(
        follow_up.status,
        StatusCode::NOT_FOUND,
        "{leg}: a follow-up request on the same connection must be answered"
    );

    // The cut stream itself ends in a reset, never a clean finish.
    let reset_by = Instant::now() + Duration::from_secs(5);
    loop {
        match stalled.recv_data().await {
            Ok(Some(_)) => assert!(
                Instant::now() < reset_by,
                "{leg}: the cut stream kept receiving past its deadline"
            ),
            Ok(None) => panic!("{leg}: the cut body must be reset, not finished cleanly"),
            Err(error) => {
                assert!(
                    !error.to_string().contains("timed out"),
                    "{leg}: the cut stream was never reset: {error}"
                );
                break;
            }
        }
    }

    gateway.shutdown().await;
    backend_task.abort();
}

/// A gRPC-Web pass-through call tells the backend its remaining budget in
/// `grpc-timeout` in place of the client's relative value, as proxy core does
/// (#5734): the rule's 5 s attempt budget binds over the client's 30 s.
#[ignore]
#[test]
fn functional_h3_grpc_web_forwards_the_remaining_budget_as_grpc_timeout() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_forwards_the_remaining_budget_as_grpc_timeout_inner,
    );
}

async fn functional_h3_grpc_web_forwards_the_remaining_budget_as_grpc_timeout_inner() {
    let (backend_port, backend_hits, backend_task) = spawn_grpc_timeout_echo_backend().await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            None,
        ),
        json!({"attempt_timeout_ms": 5000}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Call",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"remaining-budget");
    let resp = retry_h3_post_with_headers(
        &client,
        &url,
        "application/grpc-web+proto",
        &frame,
        &[("grpc-timeout", "30S")],
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the gRPC-Web call must be served, got {resp:?}"
    );
    let seen = resp
        .headers
        .get("x-seen-grpc-timeout")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let remaining_ms = seen
        .strip_suffix('m')
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("backend must see a millisecond grpc-timeout, got {seen:?}"));
    assert!(
        (1..=5000).contains(&remaining_ms),
        "the backend must be told the remaining attempt budget, got {seen:?}"
    );
    assert_backend_hits_eq(&backend_hits, 1, Duration::from_millis(250)).await;

    gateway.shutdown().await;
    backend_task.abort();
}

/// Each gRPC-Web retry attempt tells the backend its own fresh budget in
/// `grpc-timeout` (#5734): the first attempt spends 1.5 s of its 5 s budget
/// before failing with a retried `503`, and the retry is sent a value from a
/// fresh 5 s budget rather than the ~3.5 s the first attempt had left.
#[ignore]
#[test]
fn functional_h3_grpc_web_retry_forwards_a_fresh_grpc_timeout() {
    crate::common::run_in_process_gateway_current_thread_test(
        functional_h3_grpc_web_retry_forwards_a_fresh_grpc_timeout_inner,
    );
}

async fn functional_h3_grpc_web_retry_forwards_a_fresh_grpc_timeout_inner() {
    let (backend_port, seen, backend_task) =
        spawn_grpc_timeout_retry_backend(Duration::from_millis(1500)).await;
    let config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [503],
                "retryable_methods": ["POST"],
                "retry_on_connect_failure": true
            })),
        ),
        json!({"attempt_timeout_ms": 5000}),
    );
    let gateway = start_h3_policy_gateway(config)
        .await
        .expect("start h3 route-deadline gateway");

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!(
        "https://localhost:{}/h3-local-policy/echo.Echo/Call",
        gateway.https_port
    );
    let frame = grpc_web_data_frame(b"fresh-grpc-timeout");
    let resp = retry_h3_post_with_headers(
        &client,
        &url,
        "application/grpc-web+proto",
        &frame,
        &[("grpc-timeout", "30S")],
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "the retried gRPC-Web call must be served, got {resp:?}"
    );
    let seen = seen.lock().expect("seen grpc-timeout values").clone();
    assert_eq!(seen.len(), 2, "one failed attempt and its retry: {seen:?}");
    let remaining_ms: Vec<u64> = seen
        .iter()
        .map(|value| {
            value
                .strip_suffix('m')
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("expected a millisecond grpc-timeout, got {seen:?}"))
        })
        .collect();
    assert!(
        remaining_ms.iter().all(|ms| (1..=5000).contains(ms)),
        "every attempt must be told its attempt budget, not the client's 30S: {seen:?}"
    );
    assert!(
        remaining_ms[1] > 4000,
        "the retry must forward a fresh budget, not the first attempt's remainder: {seen:?}"
    );

    gateway.shutdown().await;
    backend_task.abort();
}

struct RunningH3Gateway {
    https_port: u16,
    shutdown_tx: ferrum_edge::overload::ShutdownSender,
    join: JoinHandle<()>,
}

impl RunningH3Gateway {
    async fn shutdown(self) {
        self.shutdown_tx.shutdown();
        tokio::time::timeout(Duration::from_secs(5), self.join)
            .await
            .expect("h3 gateway shutdown timed out")
            .expect("h3 gateway join task panicked");
    }
}

async fn start_h3_policy_gateway(
    config: GatewayConfig,
) -> Result<RunningH3Gateway, Box<dyn std::error::Error + Send + Sync>> {
    start_h3_policy_gateway_with_env(config, |_| {}).await
}

/// [`start_h3_policy_gateway`] with `configure` applied to the gateway's
/// environment before it starts.
async fn start_h3_policy_gateway_with_env(
    config: GatewayConfig,
    configure: impl FnOnce(&mut EnvConfig),
) -> Result<RunningH3Gateway, Box<dyn std::error::Error + Send + Sync>> {
    let (https_tcp, https_udp) = reserve_colocated_tcp_udp().await?;
    let admin = reserve_port().await?;
    let https_port = https_tcp.port;
    let admin_port = admin.port;
    assert_eq!(https_port, https_udp.port);

    let mut env_config = EnvConfig {
        mode: OperatingMode::File,
        log_level: "warn".to_string(),
        proxy_http_port: 0,
        proxy_https_port: https_port,
        admin_http_port: admin_port,
        admin_https_port: 0,
        admin_jwt_secret: Some(H3_POLICY_JWT_SECRET.to_string()),
        admin_jwt_issuer: H3_POLICY_JWT_ISSUER.to_string(),
        frontend_tls_cert_path: Some("tests/certs/server.crt".to_string()),
        frontend_tls_key_path: Some("tests/certs/server.key".to_string()),
        enable_http3: true,
        pool_warmup_enabled: false,
        shutdown_drain_seconds: 0,
        max_connections: 0,
        namespace: H3_POLICY_NAMESPACE.to_string(),
        ..EnvConfig::default()
    };
    configure(&mut env_config);
    let prepared =
        prepare_gateway_config_via_mesh_slice_with_fixtures(config, &mesh_runtime_config()?)
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                format!("mesh preparation failed: {e}").into()
            })?;
    // Subset-inheritable HTTP fields (`http1MaxPendingRequests`, and siblings)
    // land on `dispatch_port_override_fallback` so cold-path projection can keep
    // port > subset > top-level. TLS still projects onto upstream/port slots.
    // Checking both carriers keeps this setup gate aligned with production.
    let projected_dr_policy = prepared.upstreams.iter().any(|upstream| {
        upstream.backend_tls_sni.as_deref() == Some("backend-sni.example.com")
            || upstream
                .port_overrides
                .values()
                .any(|slot| slot.tls.is_some())
            || upstream
                .dispatch_port_override_fallback
                .as_ref()
                .is_some_and(|fallback| fallback.http1_max_pending_requests == Some(1))
    }) || prepared.proxies.iter().any(|proxy| {
        proxy
            .dispatch_port_override_fallback
            .as_ref()
            .is_some_and(|fallback| fallback.http1_max_pending_requests == Some(1))
    });
    assert!(
        projected_dr_policy,
        "mesh DestinationRule was not projected onto upstream TLS or dispatch fallback"
    );

    let jwt_manager = JwtManager::new(JwtConfig {
        secret: H3_POLICY_JWT_SECRET.to_string(),
        issuer: H3_POLICY_JWT_ISSUER.to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    });
    let opts = ServeOptions {
        proxy_https: Some(https_tcp.into_listener()),
        admin_http: Some(admin.into_listener()),
        admin_jwt_manager: Some(jwt_manager),
        skip_initial_capability_refresh: true,
        ..ServeOptions::default()
    };
    drop(https_udp);

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    let handles = ferrum_edge::modes::file::serve(env_config, prepared, opts, shutdown_tx.clone())
        .await
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
            format!("file::serve failed: {e}").into()
        })?;
    let join = tokio::spawn(async move {
        if let Err(err) = handles.join().await {
            eprintln!("in-process h3 policy gateway listener panicked: {err}");
        }
    });

    Ok(RunningH3Gateway {
        https_port,
        shutdown_tx,
        join,
    })
}

fn mesh_runtime_config() -> Result<MeshRuntimeConfig, String> {
    let env_config = EnvConfig {
        mode: OperatingMode::Mesh,
        namespace: H3_POLICY_NAMESPACE.to_string(),
        mesh_config_protocol: "file".to_string(),
        mesh_file_config_path: Some("tests/fixtures/h3-local-policy-mesh.yaml".to_string()),
        ..EnvConfig::default()
    };
    MeshRuntimeConfig::from_env_config(&env_config)
}

const H3_POLICY_NAMESPACE: &str = "ferrum";
const H3_POLICY_UPSTREAM_ID: &str = "h3-local-policy-upstream";
/// RFC 6761 reserves `.invalid`: it must never resolve, so the fail-closed
/// backend-TLS-SNI leg is deterministic on any resolver.
const SNI_UNRESOLVABLE_HOST: &str = "h3-local-policy-sni-target.invalid";
const H3_POLICY_JWT_SECRET: &str = "ferrum-edge-h3-local-policy-secret-0000";
const H3_POLICY_JWT_ISSUER: &str = "ferrum-edge-h3-local-policy";

fn pending_cap_config(backend_port: u16) -> GatewayConfig {
    h3_policy_config(
        backend_port,
        "http",
        None,
        json!({
            "connection_pool_http": {
                "http1_max_pending_requests": 1
            }
        }),
        Some(json!({
            "max_retries": 2,
            "retryable_status_codes": [503],
            "retryable_methods": ["GET"],
            "retry_on_connect_failure": true
        })),
    )
}

/// Backend-TLS-SNI routes whose selected target CANNOT be resolved, so the
/// pinned dial `backend_tls_sni_reqwest_dial` needs cannot be built.
///
/// `.invalid` is reserved by RFC 6761 and must never resolve, which is what
/// makes the fail-closed leg deterministic rather than dependent on a
/// particular resolver. `backend_port` is still the real backend's port so a
/// gateway that dialed anyway would have somewhere to land; it must not.
///
/// Two routes on one upstream, one per bridge leg:
/// * `/h3-local-policy` sets `response_body_mode: buffer`, which makes
///   `needs_response_buffering` true and sends the request down the
///   `prebuffered_body: Some(..)` (buffered) branch of `dispatch_plain`.
/// * `/h3-sni-stream` leaves the default streaming mode, so a POST
///   takes the `prebuffered_body: None` (streaming) branch.
fn backend_tls_sni_config(backend_port: u16) -> GatewayConfig {
    let mut config = h3_policy_config(
        backend_port,
        "https",
        Some(SNI_UNRESOLVABLE_HOST),
        json!({
            "tls": {
                "sni": "backend-sni.example.com"
            }
        }),
        None,
    );
    for proxy in &mut config.proxies {
        proxy.response_body_mode = ferrum_edge::config::types::ResponseBodyMode::Buffer;
    }
    config.proxies.push(
        serde_json::from_value(json!({
            "id": "h3-local-policy-stream",
            "namespace": H3_POLICY_NAMESPACE,
            "listen_path": "/h3-sni-stream",
            "backend_scheme": "https",
            "backend_host": SNI_UNRESOLVABLE_HOST,
            "backend_port": backend_port,
            "backend_tls_verify_server_cert": false,
            "strip_listen_path": true,
            "upstream_id": H3_POLICY_UPSTREAM_ID
        }))
        .expect("streaming SNI proxy config is valid"),
    );
    config
}

/// A stray SNI override on a PLAINTEXT backend. The H1/H2 fork reads the
/// override only under `DispatchKind::HttpsPool`, so H3 must ignore it too and
/// keep dispatching to the real backend.
fn plaintext_backend_tls_sni_config(backend_port: u16) -> GatewayConfig {
    h3_policy_config(
        backend_port,
        "http",
        None,
        json!({
            "tls": {
                "sni": "backend-sni.example.com"
            }
        }),
        None,
    )
}

fn h3_policy_config(
    backend_port: u16,
    backend_scheme: &str,
    backend_host_override: Option<&str>,
    traffic_policy: serde_json::Value,
    retry: Option<serde_json::Value>,
) -> GatewayConfig {
    let backend_host = backend_host_override.unwrap_or("127.0.0.1");
    let mut proxy = json!({
        "id": "h3-local-policy",
        "namespace": H3_POLICY_NAMESPACE,
        "listen_path": "/h3-local-policy",
        "backend_scheme": backend_scheme,
        "backend_host": backend_host,
        "backend_port": backend_port,
        "backend_tls_verify_server_cert": false,
        "strip_listen_path": true,
        "upstream_id": H3_POLICY_UPSTREAM_ID
    });
    if let Some(retry) = retry {
        proxy["retry"] = retry;
    }

    serde_json::from_value(json!({
        "version": "1",
        "proxies": [proxy],
        "upstreams": [{
            "id": H3_POLICY_UPSTREAM_ID,
            "namespace": H3_POLICY_NAMESPACE,
            "name": "H3 local policy upstream",
            "algorithm": "round_robin",
            "targets": [{
                "host": backend_host,
                "port": backend_port,
                "weight": 1
            }]
        }],
        "consumers": [],
        "plugin_configs": [{
            "id": "h3-local-policy-admission",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "adaptive_concurrency",
            "scope": "global",
            "enabled": true,
            "config": {
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1,
                "key_by": "backend_target"
            }
        }],
        "mesh": {
            "destination_rules": [{
                "name": "h3-local-policy-dr",
                "namespace": H3_POLICY_NAMESPACE,
                "host": H3_POLICY_UPSTREAM_ID,
                "traffic_policy": traffic_policy
            }]
        }
    }))
    .expect("h3 policy config is valid")
}

struct ReleaseGate {
    released: AtomicBool,
    notify: Notify,
}

impl ReleaseGate {
    fn new() -> Self {
        Self {
            released: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.released.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

async fn spawn_holding_backend() -> (u16, Arc<AtomicUsize>, Arc<ReleaseGate>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind holding backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(ReleaseGate::new());
    let task = tokio::spawn(run_holding_backend(
        listener,
        Arc::clone(&hits),
        Arc::clone(&release),
    ));
    (port, hits, release, task)
}

async fn run_holding_backend(
    listener: TcpListener,
    hits: Arc<AtomicUsize>,
    release: Arc<ReleaseGate>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let hits = Arc::clone(&hits);
        let release = Arc::clone(&release);
        tokio::spawn(async move {
            let _ = read_http_request(stream, &hits, Some(release)).await;
        });
    }
}

async fn read_http_request(
    mut stream: TcpStream,
    hits: &AtomicUsize,
    release: Option<Arc<ReleaseGate>>,
) -> std::io::Result<()> {
    let mut buf = vec![0; 8192];
    let mut read = 0;
    loop {
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            return Ok(());
        }
        read += n;
        if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if read == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
    }
    hits.fetch_add(1, Ordering::SeqCst);
    if let Some(release) = release {
        release.wait().await;
    }
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Attach a proxy-scoped `mesh_route_dispatch` rule carrying `timeouts` (the
/// rule's `request_timeout_ms` / `attempt_timeout_ms`) to the H3 policy route.
fn route_timeout_config(mut config: GatewayConfig, timeouts: serde_json::Value) -> GatewayConfig {
    let mut rule = json!({
        "match": {"methods": ["GET", "POST"]},
        "destination": {"upstream_id": H3_POLICY_UPSTREAM_ID}
    });
    if let (Some(rule), Some(timeouts)) = (rule.as_object_mut(), timeouts.as_object()) {
        for (field, value) in timeouts {
            rule.insert(field.clone(), value.clone());
        }
    }
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "h3-route-request-deadline",
            "namespace": H3_POLICY_NAMESPACE,
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy",
            "proxy_id": "h3-local-policy",
            "enabled": true,
            "config": {"rules": [rule]}
        }))
        .expect("route deadline plugin config is valid"),
    );
    // A proxy-scoped plugin runs only when its proxy lists it; without this
    // association the rule never matches and no deadline is ever published.
    config.proxies[0].plugins.push(PluginAssociation {
        plugin_config_id: "h3-route-request-deadline".to_string(),
    });
    config
}

/// The H3 policy route over the plaintext HTTP/1.1 backend on `backend_port`,
/// with a retry policy that retries `504` for `methods`, the rule `timeouts`,
/// and every response buffered (`response_body_mode: buffer`).
fn buffered_route_timeout_config(
    backend_port: u16,
    methods: serde_json::Value,
    timeouts: serde_json::Value,
) -> GatewayConfig {
    let mut config = route_timeout_config(
        h3_policy_config(
            backend_port,
            "http",
            None,
            json!({"tls": {"sni": "backend-sni.example.com"}}),
            Some(stalled_body_retry_policy(methods)),
        ),
        timeouts,
    );
    buffer_every_response(&mut config);
    config
}

/// One retry of a `504` for `methods`.
fn stalled_body_retry_policy(methods: serde_json::Value) -> serde_json::Value {
    json!({
        "max_retries": 1,
        "retryable_status_codes": [504],
        "retryable_methods": methods,
        "retry_on_connect_failure": true
    })
}

/// Buffer every response of every route (`response_body_mode: buffer`).
fn buffer_every_response(config: &mut GatewayConfig) {
    for proxy in &mut config.proxies {
        proxy.response_body_mode = ferrum_edge::config::types::ResponseBodyMode::Buffer;
    }
}

/// Origin the gRPC-Web CORS policy allows.
const GRPC_WEB_CORS_ORIGIN: &str = "https://app.example.com";

/// Body of [`spawn_stalled_body_backend`]'s answered responses.
const STALLED_BODY_RETRY_PAYLOAD: &str = "retried-body";

/// A backend that answers the first `stall_first` requests with a `200` head
/// declaring a body it never sends, holding the connection open, and every
/// later request in full. Every head carries `X-Route-Trace: backend`.
async fn spawn_stalled_body_backend(stall_first: usize) -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind stalled-body backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                if read_http_request_body(&mut stream).await.is_err() {
                    return;
                }
                let hit = hits.fetch_add(1, Ordering::SeqCst);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     X-Route-Trace: backend\r\nConnection: close\r\n\r\n",
                    STALLED_BODY_RETRY_PAYLOAD.len()
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                if hit < stall_first {
                    let _ = stream.flush().await;
                    // Never send the declared body.
                    std::future::pending::<()>().await;
                }
                let _ = stream
                    .write_all(STALLED_BODY_RETRY_PAYLOAD.as_bytes())
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

/// A backend that answers every gRPC-Web call `OK`, reporting the
/// `grpc-timeout` it received, or `absent`, in `x-seen-grpc-timeout`.
async fn spawn_grpc_timeout_echo_backend() -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind grpc-timeout echo backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let Ok((head, _)) = read_http_request_parts(&mut stream).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let seen = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.trim().eq_ignore_ascii_case("grpc-timeout") {
                            Some(value.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| "absent".to_string());
                let body = grpc_web_trailer_frame(b"grpc-status:0\r\n");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n\
                     X-Seen-Grpc-Timeout: {seen}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

/// A backend that records the `grpc-timeout` of every gRPC-Web call, or
/// `absent`, answers the first with a `503` after `first_delay`, and every
/// later one `OK`.
async fn spawn_grpc_timeout_retry_backend(
    first_delay: Duration,
) -> (u16, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind grpc-timeout retry backend");
    let port = listener.local_addr().expect("backend addr").port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task_seen = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let seen = Arc::clone(&task_seen);
            tokio::spawn(async move {
                let Ok((head, _)) = read_http_request_parts(&mut stream).await else {
                    return;
                };
                let timeout = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.trim().eq_ignore_ascii_case("grpc-timeout") {
                            Some(value.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| "absent".to_string());
                let first = {
                    let mut seen = seen.lock().expect("seen grpc-timeout values");
                    seen.push(timeout);
                    seen.len() == 1
                };
                if first {
                    sleep(first_delay).await;
                    let head = "HTTP/1.1 503 First\r\nContent-Length: 0\r\n\
                                Connection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                let body = grpc_web_trailer_frame(b"grpc-status:0\r\n");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen, task)
}

/// Declared length of [`spawn_partial_body_backend`]'s response body.
const PARTIAL_BODY_DECLARED_LEN: usize = 100_000;

/// A backend that commits a response head and the first bytes of a long body,
/// then stalls without ever finishing it.
async fn spawn_partial_body_backend() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind partial-body backend");
    let port = listener.local_addr().expect("backend addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                if read_http_request_body(&mut stream).await.is_err() {
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \
                     {PARTIAL_BODY_DECLARED_LEN}\r\n\r\n"
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[b'x'; 1024]).await;
                let _ = stream.flush().await;
                // Never finish the declared body.
                std::future::pending::<()>().await;
            });
        }
    });
    (port, task)
}

/// Declared length of [`spawn_endless_body_backend`]'s response body: inside
/// the default 10 MiB response ceiling, and far more than a stalled client's
/// receive window admits.
const ENDLESS_BODY_DECLARED_LEN: usize = 8 << 20;

/// A backend that commits a response head and then writes its body as fast as
/// the gateway accepts it. The flag is set once the gateway drops the
/// connection.
async fn spawn_endless_body_backend() -> (u16, Arc<AtomicBool>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind endless-body backend");
    let port = listener.local_addr().expect("backend addr").port();
    let released = Arc::new(AtomicBool::new(false));
    let task_released = Arc::clone(&released);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let released = Arc::clone(&task_released);
            tokio::spawn(async move {
                if read_http_request_body(&mut stream).await.is_err() {
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Length: {ENDLESS_BODY_DECLARED_LEN}\r\n\r\n"
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = [b'x'; 16 * 1024];
                let mut written = 0;
                while written < ENDLESS_BODY_DECLARED_LEN {
                    if stream.write_all(&chunk).await.is_err() {
                        released.store(true, Ordering::SeqCst);
                        return;
                    }
                    written += chunk.len();
                }
                // The whole body is queued: wait for the gateway to close.
                let mut probe = [0u8; 1];
                let _ = stream.read(&mut probe).await;
                released.store(true, Ordering::SeqCst);
            });
        }
    });
    (port, released, task)
}

/// Length of [`spawn_grpc_web_bulk_backend`]'s single response message: far
/// more than a stalled client's receive window admits, and inside the default
/// response ceiling, so the buffered leg can collect it.
const GRPC_WEB_BULK_MESSAGE_LEN: usize = 1 << 20;

/// A backend that answers every gRPC-Web call with one large message frame,
/// written as fast as the gateway accepts it, and then holds the connection.
async fn spawn_grpc_web_bulk_backend() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC-Web bulk backend");
    let port = listener.local_addr().expect("backend addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                if read_http_request_body(&mut stream).await.is_err() {
                    return;
                }
                let body = grpc_web_data_frame(&b"x".repeat(GRPC_WEB_BULK_MESSAGE_LEN));
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
                // Hold the connection until the gateway drops it.
                let mut probe = [0u8; 1];
                let _ = stream.read(&mut probe).await;
            });
        }
    });
    (port, task)
}

/// Response ceiling of the too-large gRPC-Web tests: far below the
/// [`GRPC_WEB_BULK_MESSAGE_LEN`] message the bulk backends answer with.
const GRPC_WEB_TOO_LARGE_RESPONSE_LIMIT: usize = 64 * 1024;

/// [`spawn_grpc_web_bulk_backend`] with its one large message sent chunked, so
/// no declared length refuses it before its body is collected.
async fn spawn_grpc_web_chunked_bulk_backend() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind chunked gRPC-Web bulk backend");
    let port = listener.local_addr().expect("backend addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                if read_http_request_body(&mut stream).await.is_err() {
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n\
                            Transfer-Encoding: chunked\r\n\r\n";
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let body = grpc_web_data_frame(&b"x".repeat(GRPC_WEB_BULK_MESSAGE_LEN));
                for chunk in body.chunks(16 * 1024) {
                    let size = format!("{:x}\r\n", chunk.len());
                    if stream.write_all(size.as_bytes()).await.is_err()
                        || stream.write_all(chunk).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        // The gateway refused the body and dropped the
                        // connection.
                        return;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
                // Hold the connection until the gateway drops it.
                let mut probe = [0u8; 1];
                let _ = stream.read(&mut probe).await;
            });
        }
    });
    (port, task)
}

/// A backend that stalls the first `hold_first` requests forever and answers
/// every later one by echoing its request body.
pub(super) async fn spawn_echo_backend(
    hold_first: usize,
) -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind echo backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let Ok(body) = read_http_request_body(&mut stream).await else {
                    return;
                };
                let hit = hits.fetch_add(1, Ordering::SeqCst);
                if hit < hold_first {
                    std::future::pending::<()>().await;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

/// A backend that answers every request after `delay`: the first with
/// `first_status` and no body, every later one with a `200` gRPC-Web response
/// echoing the request frame, followed by an `OK` trailer frame.
async fn spawn_delayed_backend(
    delay: Duration,
    first_status: u16,
) -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind delayed backend");
    let port = listener.local_addr().expect("backend addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&task_hits);
            tokio::spawn(async move {
                let Ok(body) = read_http_request_body(&mut stream).await else {
                    return;
                };
                let hit = hits.fetch_add(1, Ordering::SeqCst);
                sleep(delay).await;
                if hit == 0 {
                    let head = format!(
                        "HTTP/1.1 {first_status} First\r\nContent-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                let mut response_body = body;
                response_body.extend_from_slice(&grpc_web_trailer_frame(b"grpc-status:0\r\n"));
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    response_body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&response_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, hits, task)
}

/// One uncompressed gRPC-Web DATA frame carrying `message`.
fn grpc_web_data_frame(message: &[u8]) -> Vec<u8> {
    grpc_web_frame(0x00, message)
}

/// One gRPC-Web trailer frame carrying the encoded trailer block.
fn grpc_web_trailer_frame(trailers: &[u8]) -> Vec<u8> {
    grpc_web_frame(0x80, trailers)
}

fn grpc_web_frame(flags: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("test frame fits a gRPC length prefix");
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(flags);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Read one HTTP/1.1 request and return its body, framed by `Content-Length`
/// or chunked transfer coding.
async fn read_http_request_body(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    read_http_request_parts(stream).await.map(|(_, body)| body)
}

/// Read one HTTP/1.1 request and return its head, as sent, and its body,
/// framed by `Content-Length` or chunked transfer coding.
async fn read_http_request_parts(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        read_more(stream, &mut buf).await?;
    };
    let raw_head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let head = raw_head.to_ascii_lowercase();
    let mut rest = buf.split_off(head_end);
    let content_length = head.lines().find_map(|line| {
        line.strip_prefix("content-length:")
            .and_then(|value| value.trim().parse::<usize>().ok())
    });
    if let Some(len) = content_length {
        while rest.len() < len {
            read_more(stream, &mut rest).await?;
        }
        rest.truncate(len);
        return Ok((raw_head, rest));
    }
    if !head.contains("transfer-encoding: chunked") {
        return Ok((raw_head, Vec::new()));
    }
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            read_more(stream, &mut rest).await?;
        };
        let size_line = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size_field = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_field, 16)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        rest.drain(..line_end + 2);
        if size == 0 {
            return Ok((raw_head, body));
        }
        while rest.len() < size + 2 {
            read_more(stream, &mut rest).await?;
        }
        body.extend_from_slice(&rest[..size]);
        rest.drain(..size + 2);
    }
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "backend client closed mid-request",
        ));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

async fn retry_h3_post(client: &Http3Client, url: &str, body: &str) -> Http3Response {
    retry_h3_post_as(client, url, "text/plain", body.as_bytes()).await
}

async fn retry_h3_post_as(
    client: &Http3Client,
    url: &str,
    content_type: &str,
    body: &[u8],
) -> Http3Response {
    retry_h3_post_with_headers(client, url, content_type, body, &[]).await
}

async fn retry_h3_post_with_headers(
    client: &Http3Client,
    url: &str,
    content_type: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Http3Response {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_err = None;
    loop {
        let mut options = GetOptions::default()
            .method(http::Method::POST)
            .header("content-type", content_type)
            .header("content-length", body.len().to_string())
            .body(bytes::Bytes::copy_from_slice(body));
        for (name, value) in headers {
            options = options.header(*name, *value);
        }
        match client.get_with_options(url, options).await {
            Ok(resp) => return resp,
            Err(err) if Instant::now() < deadline => {
                last_err = Some(err.to_string());
                sleep(Duration::from_millis(100)).await;
            }
            Err(err) => {
                panic!(
                    "H3 request did not complete; last startup error={last_err:?}; final error={err}"
                );
            }
        }
    }
}

/// Open a response stream, retrying while the gateway starts. Returns the
/// instant taken immediately before the attempt that succeeded.
async fn retry_open_response_stream(
    client: &Http3Client,
    url: &str,
) -> (Instant, Http3ResponseStream) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let attempt_started = Instant::now();
        match client
            .open_response_stream(url, GetOptions::default())
            .await
        {
            Ok(stream) => return (attempt_started, stream),
            Err(_) if Instant::now() < deadline => sleep(Duration::from_millis(100)).await,
            Err(err) => panic!("H3 response stream did not open: {err}"),
        }
    }
}

async fn retry_h3_get(client: &Http3Client, url: &str) -> Http3Response {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_err = None;
    loop {
        match client.get(url).await {
            Ok(resp) => return resp,
            Err(err) if Instant::now() < deadline => {
                last_err = Some(err.to_string());
                sleep(Duration::from_millis(100)).await;
            }
            Err(err) => {
                panic!(
                    "H3 request did not complete; last startup error={last_err:?}; final error={err}"
                );
            }
        }
    }
}

async fn wait_for_hits(hits: &AtomicUsize, expected: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if hits.load(Ordering::SeqCst) >= expected {
            return;
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "backend saw {} hits, expected at least {expected}",
        hits.load(Ordering::SeqCst)
    );
}

async fn assert_backend_hits_eq(hits: &AtomicUsize, expected: usize, delay: Duration) {
    sleep(delay).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        expected,
        "unexpected backend admission count"
    );
}
