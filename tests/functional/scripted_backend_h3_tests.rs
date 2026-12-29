//! Phase-3 acceptance tests for the scripted-backend framework — HTTP/3 /
//! QUIC capability-registry behaviour under wire-level failure modes.
//!
//! Run with:
//!
//! ```bash
//! cargo build --bin ferrum-edge && \
//!   cargo test --test functional_tests scripted_backend_h3 -- --ignored --nocapture
//! ```
//!
//! Each test ties a scripted QUIC/H3 backend (or a fixture like
//! [`QuicRefuser`]) to a ferrum-edge gateway running in binary mode. The
//! gateway is configured with an H3 frontend (`FERRUM_ENABLE_HTTP3=true`)
//! pointing at the backend; tests assert on the capability registry's
//! protocol classification + subsequent dispatch path.
//!
//! The registry introspection endpoints (`GET /backend-capabilities` and
//! `POST /backend-capabilities/refresh`) are permanently exposed under
//! the standard admin JWT auth path — see `docs/admin_api.md` +
//! `openapi.yaml`. These tests exercise them over the same admin port
//! operators use in production.
//!
//! Step-vocabulary audit: every `H3Step` variant is exercised in this file.
//! The connection-phase test covers `RejectHandshake`, `DropInitialPacket`,
//! and explicit `AcceptHandshake`; the mid-body fault matrix covers
//! `SendStreamReset` and `SendGoaway` before the declared body completes;
//! `TerminateStream` and `StopRequestBody` end one request without a fault.

#![allow(clippy::bool_assert_comparison)]

use crate::scaffolding::port_registry::TestSocket;

use crate::scaffolding::backends::{
    H2Step, H3Step, H3TlsConfig, HttpStep, MatchHeaders, QuicRefuser, RequestMatcher,
    ScriptedH2Backend, ScriptedH3Backend, ScriptedHttp1Backend, ScriptedTcpBackend,
    ScriptedTlsBackend, TcpStep, TlsConfig,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{GetOptions, Http2Client, Http3Client, Http3Response};
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{
    BIND_DROP_SPAWN_ATTEMPTS, reserve_colocated_tcp_udp, reserve_port, reserve_refused_tcp_port,
    reserve_udp_port,
};
use crate::scaffolding::to_file_mode_yaml;
use bytes::Bytes;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

use super::functional_ai_semantic_firewall_streaming_test::{
    chat_event, unbounded_inspection_plugin,
};

/// The backend never FINs the first response: only STOP_SENDING releases its
/// script to serve the follow-up on the SAME upstream QUIC connection. This
/// detects an unbounded discard loop even with both read and byte limits off.
async fn assert_h3_forbidden_data_cancelled(body_mode: &str, waf: bool) {
    for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 205), ("GET", 304)] {
        let ca = TestCa::new("h3-forbidden-data").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        let backend_port = tcp.port;
        let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
        let mut headers = vec![
            (":status", status.to_string()),
            ("content-type", "text/plain".into()),
            ("x-native-h3", "forbidden-data".into()),
        ];
        if method == "HEAD" {
            // Representation metadata may exceed the configured body ceiling.
            headers.push(("content-length", "1024".into()));
        }
        let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeaders(headers))
            .step(H3Step::RespondDataUntilCancelled(Bytes::from_static(
                b"forbidden-response-marker",
            )))
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeaders(vec![
                (":status", "200".into()),
                ("content-type", "text/plain".into()),
                ("x-h3-follow-up", "same-connection".into()),
            ]))
            .step(H3Step::RespondData(Bytes::from_static(b"ok")))
            .step(H3Step::RespondTrailers(vec![("x-finished", "true".into())]))
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeaders(vec![
                (":status", "200".into()),
                ("content-type", "text/plain".into()),
            ]))
            .step(H3Step::RespondData(Bytes::from_static(
                b"forbidden-response-marker",
            )))
            .step(H3Step::RespondTrailers(vec![]))
            .step(H3Step::StallFor(Duration::from_secs(30)))
            .spawn()
            .expect("h3 backend");
        let mut config: Value =
            serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
        config["proxies"][0]["response_body_mode"] = json!(body_mode);
        config["proxies"][0]["backend_read_timeout_ms"] = json!(0);
        if waf {
            config["proxies"][0]["plugins"] = json!([{"plugin_config_id": "response-waf"}]);
            config["plugin_configs"] = json!([{
                "id": "response-waf",
                "plugin_name": "waf",
                "scope": "proxy",
                "proxy_id": "scripted-h3",
                "enabled": true,
                "config": {
                    "include_default_rules": false,
                    "response_inspection": true,
                    "response_body_inspection": true,
                    "custom_rules": [{
                        "id": "FORBIDDEN-RESPONSE",
                        "name": "response marker",
                        "category": "custom",
                        "severity": "high",
                        "target": "response_body",
                        "match_kind": "contains",
                        "pattern": "forbidden-response-marker",
                        "action": "enforce"
                    }]
                }
            }]);
        }
        let (harness, _, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
            serde_yaml::to_string(&config).expect("yaml"),
            true,
            None,
            &[
                ("FERRUM_HTTP3_CONNECTIONS_PER_BACKEND", "1"),
                (
                    "FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES",
                    if method == "HEAD" { "64" } else { "0" },
                ),
                ("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0"),
            ],
        )
        .await;
        wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
            .await
            .expect("capability probe")
            .expect("native H3 must be selected");
        let client = Http3Client::insecure().expect("h3 client");
        let url = format!("https://127.0.0.1:{https_port}/api/forbidden");
        let mut connection = client.connect(&url).await.expect("frontend connection");
        let follow = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = connection
                .open_stream(
                    &url,
                    GetOptions::default().method(method.parse().unwrap()),
                    true,
                )
                .await
                .expect("open forbidden response");
            let (received_status, headers) = stream.recv_response().await.expect("headers");
            assert_eq!(received_status.as_u16(), status);
            assert_eq!(headers["x-native-h3"], "forbidden-data");
            if method == "HEAD" {
                assert_eq!(headers["content-length"], "1024");
            } else {
                assert!(!headers.contains_key("content-length"));
            }
            assert!(!headers.contains_key("transfer-encoding"));
            assert!(stream.recv_data().await.expect("clean FIN").is_none());
            assert!(stream.recv_trailers().await.expect("no trailers").is_none());
            let mut follow = connection
                .open_stream(&url, GetOptions::default(), true)
                .await
                .expect("same-connection follow-up");
            let (status, headers) = follow.recv_response().await.expect("follow-up headers");
            let body = follow
                .recv_body()
                .await
                .expect("follow-up body and clean FIN");
            let trailers = follow.recv_trailers().await.expect("follow-up trailers");
            (status, headers, body, trailers)
        })
        .await
        .expect("bodyless response and reuse must not wait for backend EOF or idle timeout");
        let (follow_status, follow_headers, follow_body, follow_trailers) = follow;
        assert_eq!(follow_status.as_u16(), 200);
        assert_eq!(follow_headers["x-h3-follow-up"], "same-connection");
        assert_eq!(follow_body.as_ref(), b"ok");
        if !waf {
            assert_eq!(
                follow_trailers.expect("ordinary trailers")["x-finished"],
                "true"
            );
        }
        assert!(backend.step_errors().await.is_empty());

        // An ordinary body still traverses the configured response policy.
        let control = connection.get(&url).await.expect("ordinary body control");
        if waf {
            assert_eq!(control.status.as_u16(), 403);
            assert!(!control.body_text().contains("forbidden-response-marker"));
        } else {
            assert_eq!(control.status.as_u16(), 200);
            assert_eq!(control.body_bytes.as_ref(), b"forbidden-response-marker");
        }
        assert!(control.body_error.is_none(), "{:?}", control.body_error);
        let requests = backend.received_requests().await;
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(requests[0].method, method);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_forbidden_data_streaming_cancels_and_reuses_connection() {
    assert_h3_forbidden_data_cancelled("stream", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_forbidden_data_buffered_cancels_and_preserves_response_policy() {
    assert_h3_forbidden_data_cancelled("buffer", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_forbidden_data_refined_cancels_and_preserves_response_policy() {
    assert_h3_forbidden_data_cancelled("stream", true).await;
}

/// Spawn a gateway whose single proxy dispatches to a native HTTP/3 backend
/// under a matched `mesh_route_dispatch` rule carrying `timeouts` (#5646), and
/// wait until the capability registry selects the native HTTP/3 pool.
async fn spawn_h3_route_timeout_harness(
    backend_port: u16,
    timeouts: Value,
    retry: Option<Value>,
) -> (GatewayHarness, u16) {
    spawn_h3_route_timeout_harness_with_plugin(backend_port, timeouts, retry, None).await
}

/// [`spawn_h3_route_timeout_harness`] with one more proxy-scoped plugin.
async fn spawn_h3_route_timeout_harness_with_plugin(
    backend_port: u16,
    timeouts: Value,
    retry: Option<Value>,
    plugin: Option<Value>,
) -> (GatewayHarness, u16) {
    let mut config: Value =
        serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
    // A read bound far past every route deadline below, so only the rule's
    // timeouts can end an attempt.
    config["proxies"][0]["backend_read_timeout_ms"] = json!(30_000);
    if let Some(retry) = retry {
        config["proxies"][0]["retry"] = retry;
    }
    // The rule's destination is the proxy's own backend, so the override is a
    // no-op and only its timeouts apply.
    let mut rule = json!({
        "match": {},
        "destination": {"backend_host": "127.0.0.1", "backend_port": backend_port}
    });
    if let (Some(rule), Some(timeouts)) = (rule.as_object_mut(), timeouts.as_object()) {
        for (field, value) in timeouts {
            rule.insert(field.clone(), value.clone());
        }
    }
    config["proxies"][0]["plugins"] = json!([{"plugin_config_id": "h3-route-timeouts"}]);
    config["plugin_configs"] = json!([{
        "id": "h3-route-timeouts",
        "plugin_name": "mesh_route_dispatch",
        "scope": "proxy",
        "proxy_id": "scripted-h3",
        "enabled": true,
        "config": {"rules": [rule]}
    }]);
    if let Some(plugin) = plugin {
        let push = |list: &mut Value, entry: Value| {
            list.as_array_mut().expect("fixture list").push(entry);
        };
        push(
            &mut config["proxies"][0]["plugins"],
            json!({"plugin_config_id": plugin["id"]}),
        );
        push(&mut config["plugin_configs"], plugin);
    }
    // `to_file_mode_yaml` tags struct-variant enums (a retry `backoff`) the
    // way the file loader requires.
    let (harness, _, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
        to_file_mode_yaml(&config),
        true,
        None,
        &[("FERRUM_HTTP3_CONNECTIONS_PER_BACKEND", "1")],
    )
    .await;
    wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
        .await
        .expect("capability probe")
        .expect("native H3 must be selected");
    (harness, https_port)
}

/// A rule's total deadline (`request_timeout_ms`, Gateway API
/// `timeouts.request`, #5646) ends an attempt the native HTTP/3 backend holds
/// without answering: proxy core's route timeout `504`, long before the
/// operator's read bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_request_timeout_answers_504_before_the_response_head() {
    let ca = TestCa::new("h3-route-deadline-head").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    // Accept the request and never answer it.
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("h3 backend");
    let (_harness, https_port) =
        spawn_h3_route_timeout_harness(backend_port, json!({"request_timeout_ms": 800}), None)
            .await;

    let client = Http3Client::insecure().expect("h3 client");
    let started = Instant::now();
    let resp = client
        .get(&format!("https://127.0.0.1:{https_port}/api/stalled"))
        .await
        .expect("h3 request");
    let elapsed = started.elapsed();
    assert_eq!(resp.status.as_u16(), 504, "{resp:?}");
    assert!(
        resp.body_text().contains("Request timeout"),
        "a total deadline answers proxy core's route timeout body: {:?}",
        resp.body_text()
    );
    assert_eq!(
        resp.headers
            .get("x-gateway-error")
            .and_then(|value| value.to_str().ok()),
        Some("backend_timeout")
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the 504 must arrive at the route deadline, not the operator's read bound: {elapsed:?}"
    );
    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "the native HTTP/3 backend must have held the one attempt: {requests:?}"
    );
}

/// A rule's total deadline that expires in the native retry loop's backoff
/// (#5762): no backend holds the request then, so the `504` carries
/// `X-Gateway-Error: request_timeout`, never the `backend_timeout` a backend
/// that held the attempt earns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_request_timeout_in_backoff_is_request_timeout() {
    let ca = TestCa::new("h3-route-deadline-backoff").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    // The one attempt is answered at once with a retryable 503; the retry's
    // backoff then outlives the route deadline.
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "503".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H3Step::RespondData(Bytes::from_static(b"busy")))
        .step(H3Step::RespondTrailers(vec![]))
        .step(H3Step::StallFor(Duration::from_secs(30)))
        .spawn()
        .expect("h3 backend");
    let (_harness, https_port) = spawn_h3_route_timeout_harness(
        backend_port,
        json!({"request_timeout_ms": 800}),
        Some(json!({
            "max_retries": 1,
            "retryable_status_codes": [503],
            "retryable_methods": ["GET"],
            "backoff": {"fixed": {"delay_ms": 10_000}}
        })),
    )
    .await;

    let client = Http3Client::insecure().expect("h3 client");
    let started = Instant::now();
    let resp = client
        .get(&format!("https://127.0.0.1:{https_port}/api/backoff"))
        .await
        .expect("h3 request");
    let elapsed = started.elapsed();
    assert_eq!(resp.status.as_u16(), 504, "{resp:?}");
    assert!(
        resp.body_text().contains("Request timeout"),
        "a total deadline answers proxy core's route timeout body: {:?}",
        resp.body_text()
    );
    assert_eq!(
        resp.headers
            .get("x-gateway-error")
            .and_then(|value| value.to_str().ok()),
        Some("request_timeout"),
        "no backend held the request when the deadline expired"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the 504 must arrive at the route deadline, not after the backoff: {elapsed:?}"
    );
    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        1,
        "the deadline must end the retry loop inside its backoff: {requests:?}"
    );
}

/// After the response head, the rule's total deadline cuts a native HTTP/3
/// body with an `H3_REQUEST_CANCELLED` stream reset, never a clean finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_request_timeout_resets_a_committed_body() {
    let ca = TestCa::new("h3-route-deadline-body").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    // Commit the head and the first bytes, then pause forever.
    let _backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H3Step::RespondData(Bytes::from(vec![b'x'; 1024])))
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("h3 backend");
    let (_harness, https_port) =
        spawn_h3_route_timeout_harness(backend_port, json!({"request_timeout_ms": 800}), None)
            .await;

    let client = Http3Client::insecure().expect("h3 client");
    let started = Instant::now();
    let resp = client
        .get(&format!("https://127.0.0.1:{https_port}/api/partial"))
        .await
        .expect("h3 request");
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "the backend head was committed before the deadline: {resp:?}"
    );
    let body_error = resp.body_error.as_deref().unwrap_or_default();
    assert!(
        body_error.contains("H3_REQUEST_CANCELLED"),
        "the committed body must end in an H3_REQUEST_CANCELLED reset, got {body_error:?}"
    );
    assert!(
        resp.body_bytes.len() <= 1024,
        "the cut body must be the committed prefix: {} bytes",
        resp.body_bytes.len()
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the body must be cut at the route deadline: {elapsed:?}"
    );
}

/// POST a chat completion that does not ask for a stream. The backend streams
/// its answer anyway, so the gateway learns of the stream only from the response
/// headers and answers through `stream_h3_open_response_to_client`.
async fn post_undeclared_chat(https_port: u16) -> (Http3Response, Duration) {
    let started = Instant::now();
    let response = Http3Client::insecure()
        .expect("h3 client")
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}/api/v1/chat/completions"),
            GetOptions::default()
                .method(http::Method::POST)
                .header("content-type", "application/json")
                .body(Bytes::from_static(
                    br#"{"messages":[{"role":"user","content":"hello"}]}"#,
                )),
        )
        .await
        .expect("h3 request");
    (response, started.elapsed())
}

/// The rule's total deadline also cuts a committed native HTTP/3 body while a
/// stream inspector waits for its provider: for a window in the middle of the
/// body, and for the last one after the backend has finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_request_timeout_cuts_a_waiting_inspection() {
    for (content, backend_ends) in [("It is sunny.", false), ("It is sunny", true)] {
        let ca = TestCa::new("h3-route-deadline-inspection").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        let backend_port = tcp.port;
        let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
        let mut backend =
            ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                .step(H3Step::AcceptStream)
                .step(H3Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "text/event-stream".into()),
                ]))
                .step(H3Step::RespondData(chat_event(content).into()));
        if backend_ends {
            backend = backend.step(H3Step::RespondTrailers(vec![]));
        }
        let _backend = backend
            .step(H3Step::StallFor(Duration::from_secs(60)))
            .spawn()
            .expect("h3 backend");
        // The kernel completes the connection and nobody answers the request.
        let provider = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("provider listener");
        let provider_port = provider.local_addr().expect("provider address").port();
        let (_harness, https_port) = spawn_h3_route_timeout_harness_with_plugin(
            backend_port,
            json!({"request_timeout_ms": 2_000}),
            None,
            Some(unbounded_inspection_plugin(
                "scripted-h3",
                provider_port,
                "reject",
            )),
        )
        .await;

        let (resp, elapsed) = post_undeclared_chat(https_port).await;
        assert_eq!(
            resp.status.as_u16(),
            200,
            "{content:?}: the head was committed before the deadline: {resp:?}"
        );
        let body_error = resp.body_error.as_deref().unwrap_or_default();
        assert!(
            body_error.contains("H3_REQUEST_CANCELLED"),
            "{content:?}: the body must end in an H3_REQUEST_CANCELLED reset, got {body_error:?}"
        );
        assert!(
            resp.body_bytes.is_empty(),
            "{content:?}: no uninspected byte may leave: {:?}",
            resp.body_text()
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "{content:?}: the body must be cut at the route deadline: {elapsed:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), provider.accept())
            .await
            .expect("the inspection must have asked its provider")
            .expect("provider connection");
    }
}

/// An inspection that ends inside the rule's total deadline is relayed as if
/// there were no deadline. The provider fails late, and `on_error: warn` then
/// releases the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_request_timeout_leaves_a_late_verdict_alone() {
    let ca = TestCa::new("h3-route-deadline-verdict").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    let event = chat_event("It is sunny.");
    let _backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/event-stream".into()),
        ]))
        .step(H3Step::RespondData(event.clone().into()))
        .step(H3Step::RespondTrailers(vec![]))
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("h3 backend");
    let provider = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("provider listener");
    let provider_port = provider.local_addr().expect("provider address").port();
    let provider = ScriptedTcpBackend::builder(provider)
        .repeat_each_connection()
        .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
        .step(TcpStep::Sleep(Duration::from_millis(300)))
        .step(TcpStep::Write(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        ))
        .step(TcpStep::Drop)
        .spawn()
        .expect("provider");
    let (_harness, https_port) = spawn_h3_route_timeout_harness_with_plugin(
        backend_port,
        json!({"request_timeout_ms": 12_000}),
        None,
        Some(unbounded_inspection_plugin(
            "scripted-h3",
            provider_port,
            "warn",
        )),
    )
    .await;

    let (resp, elapsed) = post_undeclared_chat(https_port).await;
    assert_eq!(resp.status.as_u16(), 200, "{resp:?}");
    assert_eq!(resp.body_error, None);
    assert_eq!(resp.body_text(), event);
    assert!(
        elapsed >= Duration::from_millis(300),
        "the window must wait for its verdict: {elapsed:?}"
    );
    assert!(provider.accepted_connections() >= 1);
}

/// The per-attempt budget (`attempt_timeout_ms`, Gateway API
/// `timeouts.backendRequest`) ends a native HTTP/3 attempt that never answers
/// with the retryable backend-timeout `504`; the retry replays the retained
/// request body on the same pooled QUIC connection, which answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_route_attempt_budget_retries_and_replays_the_body() {
    let ca = TestCa::new("h3-route-deadline-retry").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    // The first request stream is accepted and never answered; the second
    // (the retry) is read and answered.
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::AcceptStream)
        .step(H3Step::ReadRequestData)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H3Step::RespondData(Bytes::from_static(b"retried")))
        .step(H3Step::RespondTrailers(vec![]))
        .step(H3Step::StallFor(Duration::from_secs(30)))
        .spawn()
        .expect("h3 backend");
    let (_harness, https_port) = spawn_h3_route_timeout_harness(
        backend_port,
        json!({"attempt_timeout_ms": 800}),
        Some(json!({
            "max_retries": 1,
            "retryable_status_codes": [504],
            "retryable_methods": ["POST"],
            "retry_on_connect_failure": true
        })),
    )
    .await;

    let client = Http3Client::insecure().expect("h3 client");
    let payload = "replayed-request-body";
    let started = Instant::now();
    let resp = client
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}/api/replayed"),
            GetOptions::default()
                .method(http::Method::POST)
                .header("content-type", "text/plain")
                .header("content-length", payload.len().to_string())
                .body(Bytes::from_static(payload.as_bytes())),
        )
        .await
        .expect("h3 request");
    let elapsed = started.elapsed();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "the retry after the attempt budget must be served: {resp:?}"
    );
    assert_eq!(resp.body_text(), "retried");
    assert!(
        elapsed < Duration::from_secs(10),
        "the first attempt must end on its budget: {elapsed:?}"
    );
    let requests = backend.received_requests().await;
    assert_eq!(
        requests.len(),
        2,
        "one attempt and its retry must reach the backend: {requests:?}"
    );
    assert_eq!(requests[1].method, "POST");
    assert_eq!(
        requests[1].body,
        payload.as_bytes(),
        "the retry must replay the retained request body"
    );
}

/// Spawn a protocol-honest H2-only TLS responder for capability probes,
/// reqwest warmup, and H3 cross-protocol bridge requests.
fn spawn_h2_bridge_backend(
    listener: tokio::net::TcpListener,
    cert: &str,
    key: &str,
    body: &'static [u8],
) -> ScriptedH2Backend {
    ScriptedH2Backend::builder_tls(listener, cert, key)
        .expect("h2 tls bridge builder")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "text/plain".into()),
        ]))
        .step(H2Step::RespondData {
            data: bytes::Bytes::from_static(body),
            end_stream: true,
        })
        .spawn()
        .expect("spawn h2 tls bridge backend")
}

/// Build a frontend TLS cert + CA PEMs and write them to the harness temp
/// dir. Returns `(ca_pem, cert_path, key_path)` as strings.
fn write_frontend_certs(
    harness_scratch: &std::path::Path,
    ca_name: &str,
) -> (String, String, String) {
    let ca = TestCa::new(ca_name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let cert_path = harness_scratch.join("gw.cert.pem");
    let key_path = harness_scratch.join("gw.key.pem");
    std::fs::write(&cert_path, &cert).expect("write cert");
    std::fs::write(&key_path, &key).expect("write key");
    (
        ca.cert_pem,
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

/// Build file-mode YAML for one HTTPS proxy pointing at `(host, port)`.
/// Includes the file-mode-required empty collections.
fn file_mode_yaml_for_h3(port: u16) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

fn file_mode_yaml_for_h3_with_terminal_security(port: u16, remove_terminal: bool) -> String {
    let security_config = if remove_terminal {
        json!({
            "set": {"X-Security-Policy": "gateway-enforced"},
            "remove": ["Grpc-Status", "Grpc-Message", "Grpc-Status-Details-Bin"],
        })
    } else {
        json!({
            "override_existing": true,
            "set": {
                "X-Security-Policy": "gateway-enforced",
                "Grpc-Status": "0",
                "Grpc-Message": "policy override",
                "Grpc-Status-Details-Bin": "hostile",
            },
            "remove": [],
        })
    };
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [
                {"plugin_config_id": "native-h3-key-auth"},
                {"plugin_config_id": "native-h3-chargeback"}
            ],
        }],
        "consumers": [{
            "id": "native-h3-chargeback-consumer",
            "username": "native-h3-chargeback-user",
            "credentials": {
                "keyauth": [{"key": "native-h3-chargeback-key-99887766"}]
            }
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "native-h3-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "scripted-h3",
                "enabled": true,
                "config": {"key_location": "header:x-api-key"},
            },
            {
                "id": "native-h3-chargeback",
                "plugin_name": "api_chargeback",
                "scope": "proxy",
                "proxy_id": "scripted-h3",
                "enabled": true,
                "config": {
                    "pricing_tiers": [
                        {"status_codes": [403], "price_per_call": 0.007}
                    ],
                    "render_cache_ttl_seconds": 0,
                    "cache_invalidation_min_age_ms": 0,
                    "cleanup_interval_seconds": 0,
                },
            },
            {
                "id": "native-h3-terminal-security",
                "plugin_name": "security_headers",
                "scope": "global",
                "enabled": true,
                "config": security_config,
            },
            {
                "id": "native-h3-errors-only",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {"filter": {"errors_only": true}},
            }
        ],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

/// GET the backend capability registry and return the single entry (tests
/// configure a single proxy so the registry should hold exactly one).
/// Returns `None` when the registry is empty (probe hasn't completed).
async fn fetch_capability_entry(
    harness: &GatewayHarness,
) -> Result<Option<Value>, Box<dyn std::error::Error + Send + Sync>> {
    let body = harness.get_admin_json("/backend-capabilities").await?;
    let entries = body["entries"].as_array().cloned().unwrap_or_default();
    Ok(entries.into_iter().next())
}

/// Wait for the registry to contain at least one entry, or `None` if the
/// deadline expires.
async fn wait_for_capability_entry(
    harness: &GatewayHarness,
    timeout: Duration,
) -> Result<Option<Value>, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(entry) = fetch_capability_entry(harness).await? {
            return Ok(Some(entry));
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait for the single capability entry to report `plain_http.h3 ==
/// "supported"`, i.e. for the gateway to be ready to dispatch natively over
/// HTTP/3.
///
/// "An entry exists" is not that: a background refresh (warmup off) publishes
/// an HTTPS target's HTTP/2 verdict as soon as that probe answers, with
/// `plain_http.h3` still `unknown`, and merges the HTTP/3 verdict when its
/// probe finishes. At the deadline this returns whatever entry is published
/// (or `None`) instead of failing here, so that the caller's `h3` assertion
/// reports the state it found. Every caller must therefore assert
/// `plain_http.h3` on the result; none may discard it.
async fn wait_for_h3_supported_entry(
    harness: &GatewayHarness,
    timeout: Duration,
) -> Result<Option<Value>, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let entry = fetch_capability_entry(harness).await?;
        let h3_supported = entry
            .as_ref()
            .is_some_and(|entry| entry["plain_http"]["h3"].as_str() == Some("supported"));
        if h3_supported || std::time::Instant::now() >= deadline {
            return Ok(entry);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait for the single capability entry's H3 class to match `expected`.
async fn wait_for_h3_class(
    harness: &GatewayHarness,
    expected: &str,
    timeout: Duration,
) -> Result<Option<Value>, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(entry) = fetch_capability_entry(harness).await?
            && entry["plain_http"]["h3"].as_str() == Some(expected)
        {
            return Ok(Some(entry));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Drive the gateway's HTTPS port via the scripted H3 client.
async fn h3_get(
    harness: &GatewayHarness,
    path: &str,
) -> Result<crate::scaffolding::clients::Http3Response, Box<dyn std::error::Error + Send + Sync>> {
    let client = Http3Client::insecure()?;
    let https_base = harness.admin_base_url().replace("http://", "https://");
    // The proxy HTTPS port is derived from the HTTP port in the builder.
    // Use `proxy_https_url` logic: take the proxy's bind address and the
    // FERRUM_PROXY_HTTPS_PORT we set above.
    let https_port = harness_proxy_https_port(harness)?;
    let url = format!("https://127.0.0.1:{https_port}{path}");
    // silence unused warning on https_base if not used
    let _ = https_base;
    client.get(&url).await
}

/// Extract the HTTPS/QUIC port the harness was launched with. The shared
/// harness builder binds an ephemeral HTTP port by default; when a test
/// sets `FERRUM_PROXY_HTTPS_PORT` it's pulled from the gateway's
/// environment. For Phase-3 tests we let the gateway pick the HTTPS port
/// automatically and then query health → the cached_config path exposes
/// it via `admin_base_url`.
///
/// Simpler: peek at the temp_dir path for the gateway-written file, or
/// hard-code via an env override. We choose the explicit-env approach in
/// `spawn_h3_harness_with_https`.
fn harness_proxy_https_port(
    harness: &GatewayHarness,
) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
    // We stash the port into a file inside the harness temp dir before
    // spawn — see `spawn_h3_harness_with_explicit_https_port`.
    let path = harness.temp_path().join("https-port.txt");
    let raw = std::fs::read_to_string(&path)?;
    Ok(raw.trim().parse()?)
}

/// Variant of [`spawn_h3_harness`] that binds an explicit HTTPS port so
/// the H3 client can target it deterministically.
async fn spawn_h3_harness_with_explicit_https_port(
    backend_port: u16,
    pool_warmup_enabled: bool,
    refresh_interval_secs: Option<u64>,
) -> (GatewayHarness, String, u16) {
    spawn_h3_harness_with_explicit_https_port_and_config(
        file_mode_yaml_for_h3(backend_port),
        pool_warmup_enabled,
        refresh_interval_secs,
    )
    .await
}

async fn spawn_h3_harness_with_explicit_https_port_and_config(
    yaml: String,
    pool_warmup_enabled: bool,
    refresh_interval_secs: Option<u64>,
) -> (GatewayHarness, String, u16) {
    spawn_h3_harness_with_explicit_https_port_config_and_env(
        yaml,
        pool_warmup_enabled,
        refresh_interval_secs,
        &[],
    )
    .await
}

/// Spawn an H3-enabled binary harness with a freshly reserved
/// `FERRUM_PROXY_HTTPS_PORT` on every attempt.
///
/// The reservation cannot stay open: the gateway subprocess binds its own
/// TCP+UDP sockets, so the test must drop before spawn. Reusing a stolen
/// number loses the same race; inner `max_attempts(1)` avoids wasting
/// `TestGateway`'s default 3 retries on a port that cannot change.
/// Budget is [`BIND_DROP_SPAWN_ATTEMPTS`] (3), not the 10 used for the
/// cheap `127.0.0.1:0` reservation bind.
async fn spawn_h3_harness_with_explicit_https_port_config_and_env(
    yaml: String,
    pool_warmup_enabled: bool,
    refresh_interval_secs: Option<u64>,
    extra_env: &[(&str, &str)],
) -> (GatewayHarness, String, u16) {
    let mut last_error = None;
    let mut last_port = 0u16;
    for attempt in 1..=BIND_DROP_SPAWN_ATTEMPTS {
        // A fixed env-pinned HTTPS/QUIC port cannot be reused after a failed
        // startup. Retry the complete harness with a fresh port and scratch
        // directory, matching the chunked-harness stabilization in PR #2065.
        let reservation = reserve_port().await.expect("reserve https port");
        let https_port = reservation.drop_and_take_port();
        last_port = https_port;

        let scratch = tempfile::tempdir().expect("scratch");
        let (ca_pem, cert_path, key_path) = write_frontend_certs(scratch.path(), "h3-gw-ca");
        let mut builder = GatewayHarness::builder()
            .file_config(yaml.clone())
            .log_level("info")
            .capture_output()
            .max_attempts(1)
            .env("FERRUM_ENABLE_HTTP3", "true")
            .env("FERRUM_PROXY_HTTPS_PORT", https_port.to_string())
            .env("FERRUM_FRONTEND_TLS_CERT_PATH", cert_path)
            .env("FERRUM_FRONTEND_TLS_KEY_PATH", key_path)
            .env("FERRUM_TLS_NO_VERIFY", "true")
            .env(
                "FERRUM_POOL_WARMUP_ENABLED",
                if pool_warmup_enabled { "true" } else { "false" },
            );
        if let Some(secs) = refresh_interval_secs {
            builder = builder.env(
                "FERRUM_BACKEND_CAPABILITY_REFRESH_INTERVAL_SECS",
                secs.to_string(),
            );
        }
        for (k, v) in extra_env {
            builder = builder.env(*k, *v);
        }

        match builder.spawn().await {
            Ok(harness) => {
                Box::leak(Box::new(scratch));
                let port_file = harness.temp_path().join("https-port.txt");
                std::fs::write(&port_file, https_port.to_string()).expect("write https-port.txt");
                return (harness, ca_pem, https_port);
            }
            Err(error) => {
                eprintln!(
                    "H3 harness startup attempt {attempt}/{BIND_DROP_SPAWN_ATTEMPTS} \
                     failed (https_port={https_port}): {error}"
                );
                last_error = Some(error.to_string());
            }
        }
    }
    panic!(
        "H3 harness failed after {BIND_DROP_SPAWN_ATTEMPTS} fresh-port attempts; \
         last https port {last_port}: {}",
        last_error.unwrap_or_else(|| "no startup error recorded".to_string())
    );
}

/// Exercise the card refusal with native H3 on both sides of the gateway.
/// The TCP responder supplies only an ordinary complete body, and the recorded
/// H3 request proves this assertion did not run through a fallback backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn multipart_partial_agent_card_is_refused_on_native_h3() {
    use super::functional_a2a_gateway_http_card_test::{
        CARD_PATH, MULTIPART_TYPE, assert_partial_card_refused, card_gateway_config,
        multipart_card_body,
    };

    let ca = TestCa::new("a2a-multipart-h3").expect("backend CA");
    let (cert, key) = ca.valid().expect("backend certificate");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let _tcp_backend = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    let body = multipart_card_body();
    // Leave the connection waiting for the next request after each completed
    // response, so QUIC connection teardown cannot race the client's body read.
    let steps = (0..8).flat_map(|_| {
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "206".to_string()),
                ("content-type", MULTIPART_TYPE.to_string()),
                ("content-length", body.len().to_string()),
                ("etag", "\"card-v1\"".to_string()),
            ]),
            H3Step::RespondData(body.clone()),
            H3Step::RespondTrailers(vec![]),
        ]
    });
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .steps(steps)
        .spawn()
        .expect("native H3 backend");
    let mut config = card_gateway_config(backend_port, true);
    config["proxies"][0]["backend_scheme"] = json!("https");
    config["proxies"][0]["backend_tls_verify_server_cert"] = json!(false);
    config["proxies"][0]["pool_enable_http2"] = json!(true);
    let (gateway, _, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
        serde_yaml::to_string(&config).expect("config YAML"),
        true,
        None,
        &[],
    )
    .await;
    let entry = wait_for_h3_class(&gateway, "supported", Duration::from_secs(15))
        .await
        .expect("capability registry")
        .expect("native H3 supported");
    assert_eq!(entry["plain_http"]["h3"], "supported");

    let client = Http3Client::insecure().expect("H3 client");
    let response = client
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}{CARD_PATH}"),
            GetOptions::default().header("range", "bytes=0-17,19-"),
        )
        .await
        .expect("H3 card response");
    assert!(response.body_error.is_none(), "{:?}", response.body_error);
    assert_partial_card_refused(response.status, &response.headers, &response.body_bytes);
    assert!(
        backend
            .received_requests()
            .await
            .iter()
            .any(|request| request.path == CARD_PATH)
    );
    assert!(backend.step_errors().await.is_empty());
}

// ────────────────────────────────────────────────────────────────────────────
// Test 1 — H2/TLS backend with no UDP listener.
// Capability probe must classify h3 = Unsupported, h2_tls = Supported.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_probe_classifies_backend_without_quic_as_h3_unsupported() {
    let ca = TestCa::new("phase3-t1").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("backend port");
    let backend_port = reservation.port;
    // Keep a real H2/TLS server available for the H2 probe, reqwest warmup,
    // and cross-protocol bridge; leave UDP unbound (no QUIC listener).
    let _backend = spawn_h2_bridge_backend(reservation.into_listener(), &cert, &key, b"ok");

    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    // Initial capability refresh runs via warmup during `warmup_connection_pools`.
    // Wait for the registry to populate.
    let entry = wait_for_capability_entry(&harness, Duration::from_secs(10))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");

    let h3_class = entry["plain_http"]["h3"].as_str().unwrap_or("");
    let h2_class = entry["plain_http"]["h2_tls"].as_str().unwrap_or("");
    // `unsupported` is the ideal classification — but quinn may
    // time out at the outer `backend_connect_timeout_ms` boundary
    // before emitting a concrete transport error (ICMP unreachable
    // isn't always delivered under load), in which case the probe
    // leaves the classification as `unknown`. Both values have
    // identical observable effect on the hot path:
    // `supports_native_http3_backend` returns false for either, so
    // the gateway falls through to the cross-protocol bridge. Accept
    // both to keep the test deterministic across kernels/schedulers.
    assert!(
        matches!(h3_class, "unsupported" | "unknown"),
        "expected h3=unsupported/unknown for backend without QUIC listener; got {h3_class}; entry: {entry:#?}"
    );
    assert_eq!(
        h2_class, "supported",
        "expected h2_tls=supported for the H2/TLS backend; entry: {entry:#?}"
    );

    // Fire an H3 request — the gateway should dispatch it through the
    // cross-protocol bridge (reqwest → TCP backend) and return 200.
    let resp = h3_get(&harness, "/api/ok")
        .await
        .expect("h3 response from cross-protocol bridge");
    assert_eq!(
        resp.status.as_u16(),
        200,
        "expected 200 via cross-protocol bridge, got {}",
        resp.status
    );

    let _ = https_port;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_cross_protocol_refused_connect_sets_x_gateway_error() {
    let refused = reserve_refused_tcp_port().expect("reserve refused tcp port");
    let yaml = crate::scaffolding::file_mode_yaml_for_backend(refused.port);
    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let resp = h3_get(&harness, "/api/anything")
        .await
        .expect("h3 get against refused backend");
    assert_eq!(
        resp.status.as_u16(),
        502,
        "expected 502, got {} body={}",
        resp.status,
        resp.body_text()
    );
    let gateway_error = resp
        .headers
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok());
    assert_eq!(
        gateway_error,
        Some("connection_failure"),
        "expected X-Gateway-Error=connection_failure, got {gateway_error:?} body={}",
        resp.body_text()
    );
    assert_eq!(
        resp.body_text(),
        r#"{"error":"Backend unavailable"}"#,
        "expected Backend unavailable, got {}",
        resp.body_text()
    );
    let _keep_port_bound = refused;
}

#[test]
#[ignore]
fn h3_quic_phase_failures_are_observable_and_recoverable() {
    crate::common::in_process_gateway_runtime(2)
        .block_on(h3_quic_phase_failures_are_observable_and_recoverable_inner());
}

async fn h3_quic_phase_failures_are_observable_and_recoverable_inner() {
    for (name, connection_step) in [
        ("reject-handshake", H3Step::RejectHandshake),
        ("drop-initial", H3Step::DropInitialPacket),
    ] {
        let ca = TestCa::new(&format!("phase-h3-{name}")).expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
            .await
            .expect("colocated tcp/udp");
        let backend_port = tcp_res.port;

        let _tcp_backend = ScriptedTlsBackend::builder(
            tcp_res.into_listener(),
            TlsConfig::new(cert.clone(), key.clone())
                .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        )
        .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
        .step(TcpStep::Write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbridge".to_vec(),
        ))
        .step(TcpStep::Drop)
        .spawn()
        .expect("spawn TLS sidecar");

        let h3_backend =
            ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
                .steps([
                    connection_step,
                    H3Step::AcceptHandshake,
                    H3Step::AcceptStream,
                    H3Step::RespondHeaders(vec![
                        (":status", "200".into()),
                        ("content-length", "2".into()),
                    ]),
                    H3Step::RespondData(bytes::Bytes::from_static(b"ok")),
                    H3Step::StallFor(Duration::from_millis(100)),
                ])
                .spawn()
                .expect("spawn H3 backend");

        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(file_mode_yaml_for_h3(backend_port))
            .pool_warmup_enabled(true)
            .env("FERRUM_TLS_NO_VERIFY", "true")
            .spawn()
            .await
            .expect("spawn gateway");

        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let observed = match name {
                    "reject-handshake" => h3_backend.refused_handshakes() == 1,
                    "drop-initial" => h3_backend.dropped_initial_packets() == 1,
                    _ => false,
                };
                if observed {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name} was not consumed by the QUIC capability probe"));

        // The open UDP socket proves this was a QUIC connection-phase failure,
        // not the no-listener/ECONNREFUSED family. An explicit refresh then
        // opens a second connection and executes `AcceptHandshake`.
        tokio::time::timeout(
            Duration::from_secs(5),
            harness.post_admin_json("/backend-capabilities/refresh", &json!({})),
        )
        .await
        .expect("refresh request bounded")
        .expect("refresh request");
        let entry = wait_for_h3_class(&harness, "supported", Duration::from_secs(10))
            .await
            .expect("capability lookup")
            .unwrap_or_else(|| panic!("{name} did not recover to h3=supported"));

        let client = harness.http_client().expect("HTTP client");
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(&harness.proxy_url("/api/phase")),
        )
        .await
        .expect("post-refresh request bounded")
        .expect("post-refresh response");
        assert_eq!(response.status.as_u16(), 200, "entry={entry:#?}");
        assert_eq!(response.body_text(), "ok");

        let requests = h3_backend.received_requests().await;
        assert!(
            requests.iter().any(|request| request.path == "/phase"),
            "{name} recovery must execute the explicit H3 handshake/stream script; requests={requests:?}"
        );
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Test 2 — Backend CONNECTION_CLOSE on first request → downgrades, second
// request routes via cross-protocol bridge.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_backend_connection_close_mid_request_downgrades_capability() {
    let ca = TestCa::new("phase3-t2").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // H2/TLS side: always answers 200 so the cross-protocol bridge works
    // on the second request.
    let _tcp_backend = spawn_h2_bridge_backend(tcp_res.into_listener(), &cert, &key, b"hello");

    // UDP side: accept handshake (lets the probe succeed) + accept stream
    // + close the connection. Once the probe completes, the gateway caches
    // `h3 = Supported`. First real request arrives → CONNECTION_CLOSE →
    // gateway 502s + downgrades. Second request skips the H3 pool.
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::CloseConnectionWithCode(0))
        .spawn()
        .expect("spawn h3");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    // Wait for initial probe to populate h3=Supported.
    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch pre-entry")
        .expect("registry populated within timeout");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported after initial probe; entry: {pre:#?}"
    );

    // First H3 request: backend sends CONNECTION_CLOSE, gateway returns 502.
    let first = h3_get(&harness, "/api/t2").await;
    eprintln!("TEST2 first request outcome: {first:?}");
    match first {
        Ok(resp) => {
            // The first request may come back 200 if the gateway
            // dispatched via the cross-protocol bridge (i.e. it
            // didn't actually try the native H3 pool on this
            // request). We tolerate that outcome because the test's
            // load-bearing assertion is the post-request h3
            // classification; a 502 is just the signal that the H3
            // pool *did* get used.
            assert!(
                matches!(resp.status.as_u16(), 502 | 200),
                "unexpected first-request status: {resp:?}"
            );
        }
        Err(e) => {
            // A hard QUIC error at the client is also acceptable — it
            // proves the gateway's H3 frontend returned an error.
            let msg = e.to_string().to_lowercase();
            assert!(
                msg.contains("close")
                    || msg.contains("reset")
                    || msg.contains("protocol")
                    || msg.contains("timeout"),
                "unexpected H3 client error: {msg}"
            );
        }
    }

    // Give the gateway a moment to apply the downgrade.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let post = fetch_capability_entry(&harness)
        .await
        .expect("fetch post-entry")
        .expect("registry entry still present");
    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        post["plain_http"]["h3"].as_str(),
        Some("unsupported"),
        "expected h3=unsupported after CONNECTION_CLOSE; entry: {post:#?}\n--- gateway logs ---\n{logs}"
    );

    // Second request: cross-protocol bridge → TCP+TLS backend → 200.
    let second = h3_get(&harness, "/api/t2-again")
        .await
        .expect("h3 response via cross-protocol bridge");
    assert_eq!(
        second.status.as_u16(),
        200,
        "expected 200 via cross-protocol bridge after downgrade; got {second:?}"
    );

    // Backend observability: the H3 backend should have seen at least
    // one request before closing. (The probe does not send a request.)
    let h3_requests = h3_backend.received_requests().await;
    assert!(
        !h3_requests.is_empty(),
        "expected H3 backend to have received at least one request; got {h3_requests:?}"
    );
    assert!(
        h3_backend.connection_close_sent() >= 1,
        "expected CloseConnectionWithCode to have fired at least once"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 3 — Backend non-graceful close mid-request returns
// `(connection_error=false, transport error class)`; downgrade must still fire.
// Regression test for the Codex P2 fix on the capability-registry PR.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_non_graceful_close_downgrades_via_connection_error_false_path() {
    let ca = TestCa::new("phase3-t3").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // TCP+TLS side — 200 responder for the cross-protocol bridge.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nack".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // H3 side: accept handshake + stream, then close the connection with
    // a non-graceful H3 application code. The request has reached the
    // wire (`connection_error=false`), but the error class is still a
    // transport-class H3 failure, so the cached H3 capability must be
    // downgraded. Do not use GOAWAY / H3_NO_ERROR here: that is now
    // intentionally treated as graceful and must not downgrade the cache.
    let _h3_backend =
        ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::AcceptStream)
            .step(H3Step::CloseConnectionWithCode(0x10c))
            .spawn()
            .expect("spawn h3");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported before non-graceful close; entry: {pre:#?}"
    );

    // First request: non-graceful H3 close.
    let first = h3_get(&harness, "/api/t3").await;
    match first {
        Ok(resp) => {
            assert_eq!(
                resp.status.as_u16(),
                502,
                "first H3 request should 502 after non-graceful close"
            );
        }
        Err(e) => {
            let msg = e.to_string().to_lowercase();
            assert!(
                msg.contains("reset")
                    || msg.contains("goaway")
                    || msg.contains("protocol")
                    || msg.contains("close")
                    || msg.contains("h3")
                    || msg.contains("timeout"),
                "unexpected H3 client error: {msg}"
            );
        }
    }

    // Allow the downgrade to land.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let post = fetch_capability_entry(&harness)
        .await
        .expect("post-entry")
        .expect("registry entry still present");
    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        post["plain_http"]["h3"].as_str(),
        Some("unsupported"),
        "expected h3=unsupported after non-graceful close; entry: {post:#?}\n--- gateway logs ---\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 4 — Backend recovery after periodic refresh.
// ────────────────────────────────────────────────────────────────────────────
//
// Start with a `QuicRefuser` on port P (plus a TCP+TLS backend on the same
// port for the H2 probe + cross-protocol bridge).
// Initial probe sees QUIC CONNECTION_CLOSE → h3 = Unsupported.
// Drop the refuser, bind a real ScriptedH3Backend on the same port, POST
// /backend-capabilities/refresh, assert h3 flips back to Supported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_backend_recovers_after_periodic_refresh() {
    let ca = TestCa::new("phase3-t4").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // TCP+TLS side — stays up for the whole test (used by cross-protocol bridge).
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // Phase A: bring up a QuicRefuser on the UDP port. Use the
    // ALPN-mismatch variant — the gateway's H3 probe advertises `h3`
    // but the refuser advertises `no-h3`, so TLS handshake fails
    // synchronously within `warmup_connection`, pinning the
    // classification to Unsupported rather than racing a subsequent
    // CONNECTION_CLOSE against the probe's cached sender.
    let mut refuser =
        QuicRefuser::start_alpn_mismatch(udp_res, H3TlsConfig::new(cert.clone(), key.clone()))
            .expect("start refuser");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    // Initial probe classifies h3 = Unsupported.
    let pre = wait_for_capability_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("unsupported"),
        "expected h3=unsupported against QuicRefuser; entry: {pre:#?}"
    );

    // Phase B: stop the refuser, bind a real H3 backend on the same
    // UDP port, and trigger a refresh. The TCP listener stays up.
    refuser.shutdown();
    drop(refuser);
    // Briefly wait for the UDP socket to actually free in the kernel.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let recovered_udp = match tokio::net::UdpSocket::bind_test(("127.0.0.1", backend_port)).await {
        Ok(s) => s,
        Err(e) => panic!(
            "failed to rebind UDP port {backend_port} after refuser drop: {e} \
             (race between shutdown and rebind)"
        ),
    };
    let _recovered = ScriptedH3Backend::builder(recovered_udp, H3TlsConfig::new(cert, key))
        // Accept handshakes but never complete a request — probe just
        // needs the handshake to succeed.
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("spawn recovered h3");

    // Trigger a fresh probe via the admin endpoint.
    let _ = harness
        .post_admin_json("/backend-capabilities/refresh", &json!({}))
        .await
        .expect("refresh request");

    // Give the probe a moment to update the registry.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut observed: Option<String> = None;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(entry)) = fetch_capability_entry(&harness).await {
            let class = entry["plain_http"]["h3"].as_str().map(|s| s.to_string());
            observed = class.clone();
            if class.as_deref() == Some("supported") {
                return; // pass
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!(
        "expected h3 to flip to supported after refresh against recovered backend; last observation: {:?}",
        observed
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 5 — H3 frontend → H3 backend failure triggers downgrade from the
// server path (src/http3/server.rs).
// ────────────────────────────────────────────────────────────────────────────
//
// This is the companion to Test 2 but drives the wiring that lives inside
// `http3/server.rs` (the self-audit commit on the capability-registry PR).
// The failure path inside the H3 server's streaming branch must call
// `mark_h3_unsupported` so subsequent requests go through the bridge.
//
// Implementation note: Test 2 already exercises the same surface because
// the native H3 pool dispatch goes through `http3/server.rs`. We keep Test 5
// as a separate test with a different step (StreamReset rather than
// CONNECTION_CLOSE) so any drift in the server-path classifier is caught.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_frontend_to_h3_backend_failure_downgrades_from_server_path() {
    let ca = TestCa::new("phase3-t5").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nack".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // H3 side: accept stream, then close the whole connection. We use
    // CloseConnectionWithCode — distinct from Test 2 only in the
    // intermediate assertion focus (which HANDLER marks_h3_unsupported).
    let _h3_backend =
        ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::AcceptStream)
            .step(H3Step::CloseConnectionWithCode(0x10c)) // H3_REQUEST_CANCELLED
            .spawn()
            .expect("spawn h3");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("supported"),
        "precondition: h3=supported; entry: {pre:#?}"
    );

    // Request hits the native H3 pool (per `use_native_h3_pool` gate in
    // http3/server.rs), fails with a transport error, and the H3
    // server's error path must fire `mark_h3_unsupported`.
    let _first = h3_get(&harness, "/api/t5").await;

    tokio::time::sleep(Duration::from_millis(500)).await;
    let post = fetch_capability_entry(&harness)
        .await
        .expect("post-entry")
        .expect("registry entry still present");
    assert_eq!(
        post["plain_http"]["h3"].as_str(),
        Some("unsupported"),
        "expected h3=unsupported after H3 frontend→H3 backend failure; entry: {post:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Bonus Test 6 — Pool key must separate entries by `dns_override`.
// ────────────────────────────────────────────────────────────────────────────
//
// Two proxies pointed at the same backend hostname but with different
// `dns_override` values must NOT share a QUIC pool entry (their capability
// registry keys differ). Exercises the `pool_key_for_target` fix from the
// recent review. No H3 traffic is required — we only assert on the
// registry shape.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_pool_key_separates_by_dns_override() {
    let ca = TestCa::new("phase3-t6").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    // Same backend port — we don't actually send traffic, we just want
    // the registry to see two distinct proxies.
    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // Keep the backends alive so the probe succeeds.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let _h3_backend =
        ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::StallFor(Duration::from_secs(60)))
            .spawn()
            .expect("spawn h3");

    // Two proxies with the same backend host + port but different dns_override.
    let config = json!({
        "version": "1",
        "proxies": [
            {
                "id": "p-a",
                "listen_path": "/api-a",
                "backend_scheme": "https",
                "backend_host": "pool-key.test",
                "backend_port": backend_port,
                "dns_override": "127.0.0.1",
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_tls_verify_server_cert": false,
            },
            {
                "id": "p-b",
                "listen_path": "/api-b",
                "backend_scheme": "https",
                "backend_host": "pool-key.test",
                "backend_port": backend_port,
                "dns_override": "127.0.0.2",
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_tls_verify_server_cert": false,
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let yaml = serde_yaml::to_string(&config).expect("yaml");
    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    // Poll until the registry has both entries.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let body = harness
            .get_admin_json("/backend-capabilities")
            .await
            .expect("admin GET");
        let entries = body["entries"].as_array().cloned().unwrap_or_default();
        if entries.len() >= 2 {
            let keys: Vec<String> = entries
                .iter()
                .map(|e| e["key"].as_str().unwrap_or("").to_string())
                .collect();
            assert_eq!(
                keys.len(),
                2,
                "expected two distinct registry entries for proxies with different dns_override; got {keys:?}"
            );
            assert_ne!(
                keys[0], keys[1],
                "expected the two capability keys to differ; got identical {:?}",
                keys[0]
            );
            // Both keys must contain the respective dns_override in the
            // pipe-delimited shape: "scheme|host|port|dns_override|..."
            assert!(
                keys.iter().any(|k| k.contains("127.0.0.1")),
                "missing 127.0.0.1 dns_override in keys: {keys:?}"
            );
            assert!(
                keys.iter().any(|k| k.contains("127.0.0.2")),
                "missing 127.0.0.2 dns_override in keys: {keys:?}"
            );
            return; // pass
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "registry only has {} entries after {} seconds: {body:#?}",
                entries.len(),
                15
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Test 7 — H3 client sends only `:authority` (no explicit Host); gateway
// must synthesize a Host header for the forwarded request.
// ────────────────────────────────────────────────────────────────────────────
//
// Real H3 clients (curl, Chromium, Firefox) typically send only the H3
// `:authority` pseudo-header — they do NOT add an explicit `Host` header.
// The h3 crate parks `:authority` on `req.uri().authority()` and does
// not insert it into `req.headers()`. Without server-side synthesis, the
// gateway forwards no Host to the backend, breaking virtual hosting on
// the upstream. This test pins the synthesis behavior in place across
// both `preserve_host_header` settings.
//
// Wire shape: H3 → cross-protocol bridge → TLS HTTP/1.1 backend. We use
// the cross-protocol bridge because it surfaces a recordable HTTP/1.1
// request line + Host header on the wire (`ScriptedTlsBackend::received_bytes`),
// which is the simplest way to make the Host visible to the test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_client_without_host_header_synthesizes_from_authority_preserve_false() {
    let ca = TestCa::new("phase-host-1").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let backend_reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = backend_reservation.port;

    // TLS backend speaks HTTP/1.1 only — forces the cross-protocol bridge.
    // Each connection: read request, send 200, drop.
    let backend = ScriptedTlsBackend::builder(
        backend_reservation.into_listener(),
        TlsConfig::new(cert.clone(), key.clone()).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // Default proxy → preserve_host_header is `false`: the backend Host
    // should be the upstream target host, NOT the client's `:authority`.
    let yaml = file_mode_yaml_for_h3(backend_port);
    let (_harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    // Drive the H3 frontend with the canonical "no explicit Host" wire
    // shape. The bug-fixed gateway must still emit a Host to the backend.
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/x");
    let resp = client
        .get_with_options(
            &url,
            crate::scaffolding::clients::GetOptions {
                host_header: crate::scaffolding::clients::HostHeader::Auto,
                ..Default::default()
            },
        )
        .await
        .expect("h3 response");
    assert_eq!(
        resp.status.as_u16(),
        200,
        "expected 200, got {}",
        resp.status
    );

    // Backend wire bytes — extract the Host header that came alongside our
    // GET. The backend may also have logged a HEAD probe from pool warmup
    // (on a different ephemeral port); we scan for the GET prelude
    // explicitly so the assertion is unambiguous.
    let bytes = backend.received_bytes().await;
    let prelude = String::from_utf8_lossy(&bytes);
    let host_value = host_for_method(&prelude, "GET");
    assert!(
        host_value.is_some(),
        "backend received no Host header for the GET request.\n\
         prelude:\n{prelude}"
    );
    // preserve_host_header=false: backend Host is the dialed target's
    // authority, with its non-default port, exactly as the HTTP/1.1 and
    // HTTP/2 paths send it (issue #7566).
    let expected_host = format!("127.0.0.1:{backend_port}");
    assert_eq!(
        host_value.as_deref(),
        Some(expected_host.as_str()),
        "preserve_host_header=false: backend Host should be the dialed target authority ({expected_host}).\n\
         prelude:\n{prelude}"
    );
}

/// Extract the `Host:` header value from the FIRST request in `prelude`
/// whose request-line method matches `method`. The gateway may run a
/// pool-warmup probe (HEAD) before the test's request lands, so plain
/// "first host: line" scans are ambiguous. The reqwest backend connections
/// each terminate in `Connection: close` so request preludes are
/// concatenated without interleaving.
fn host_for_method(prelude: &str, method: &str) -> Option<String> {
    let lines: Vec<&str> = prelude.lines().collect();
    let mut idx = 0;
    while idx < lines.len() {
        if lines[idx].starts_with(&format!("{method} ")) {
            // Found the request line — scan subsequent lines for Host.
            for line in lines.iter().skip(idx + 1) {
                if line.is_empty() {
                    return None;
                }
                if line.to_ascii_lowercase().starts_with("host:") {
                    return line.split_once(':').map(|(_, v)| v.trim().to_string());
                }
            }
            return None;
        }
        idx += 1;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_client_without_host_header_synthesizes_from_authority_preserve_true() {
    let ca = TestCa::new("phase-host-2").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let backend_reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = backend_reservation.port;
    let backend = ScriptedTlsBackend::builder(
        backend_reservation.into_listener(),
        TlsConfig::new(cert.clone(), key.clone()).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // preserve_host_header=true: backend Host should be the H3 client's
    // `:authority` value. Without the synthesis fix, no Host is emitted.
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3-preserve",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "preserve_host_header": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let yaml = serde_yaml::to_string(&config).expect("yaml");
    let (_harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/x");
    let resp = client
        .get_with_options(
            &url,
            crate::scaffolding::clients::GetOptions {
                host_header: crate::scaffolding::clients::HostHeader::Auto,
                ..Default::default()
            },
        )
        .await
        .expect("h3 response");
    assert_eq!(
        resp.status.as_u16(),
        200,
        "expected 200, got {}",
        resp.status
    );

    let bytes = backend.received_bytes().await;
    let prelude = String::from_utf8_lossy(&bytes);
    let host_value = host_for_method(&prelude, "GET");
    let expected = format!("127.0.0.1:{https_port}");
    assert_eq!(
        host_value.as_deref(),
        Some(expected.as_str()),
        "preserve_host_header=true: backend Host should equal client's `:authority` ({expected}).\n\
         prelude:\n{prelude}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_client_explicit_host_matches_authority_preserved() {
    // When the H3 client sends an explicit Host header that matches
    // `:authority` (the safe shape required by RFC 9114 §4.3.1 when both
    // are present), the synthesis path is a no-op. preserve_host_header=true
    // forwards the explicit Host unchanged.
    let ca = TestCa::new("phase-host-3").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let backend_reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = backend_reservation.port;
    let backend = ScriptedTlsBackend::builder(
        backend_reservation.into_listener(),
        TlsConfig::new(cert.clone(), key.clone()).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3-preserve-explicit",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "preserve_host_header": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let yaml = serde_yaml::to_string(&config).expect("yaml");
    let (_harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/x");
    let resp = client
        .get_with_options(
            &url,
            crate::scaffolding::clients::GetOptions {
                host_header: crate::scaffolding::clients::HostHeader::SameAsAuthority,
                ..Default::default()
            },
        )
        .await
        .expect("h3 response");
    assert_eq!(resp.status.as_u16(), 200);

    let bytes = backend.received_bytes().await;
    let prelude = String::from_utf8_lossy(&bytes);
    let host_value = host_for_method(&prelude, "GET");
    let expected = format!("127.0.0.1:{https_port}");
    assert_eq!(
        host_value.as_deref(),
        Some(expected.as_str()),
        "preserve_host_header=true with matching Host + :authority: backend should see the unchanged Host.\n\
         prelude:\n{prelude}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Codex P1 regression — Use SELECTED upstream-target host on synthesis path.
//
// PR #492's first synthesis fix populated `Host` from `:authority` for H3
// clients that didn't send an explicit Host. But on the H3 NATIVE pool path,
// `build_h3_backend_headers` then rewrote Host with `proxy.backend_host` when
// `preserve_host_header=false` — while `request_with_target*` still routed
// to `upstream_target.host`. For upstream-backed proxies where those
// differ (the common case: `backend_host` is a template fallback,
// load-balanced targets are the real backends), the H3 connection went to
// `upstream_target.host` while the synthesized Host pointed at
// `proxy.backend_host`. Strict virtual-host routing on the upstream
// rejected those requests; common clients (curl, Chromium, reqwest) all
// sent only `:authority`, so the bug applied to the realistic majority.
//
// This test pins the fix: the synthesized Host MUST equal the
// SELECTED target's host on an upstream-backed H3 native-pool dispatch.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_synthesizes_host_from_upstream_target_not_proxy_backend_host() {
    let ca = TestCa::new("phase-host-codex-p1").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    // Colocated TCP+UDP so the capability probe reaches both transports
    // and classifies h3 = Supported (gateway then takes the native H3 pool).
    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // TCP+TLS sidecar for the capability probe (advertises h2+http/1.1).
    // It's never actually hit by the test request — that lands on H3.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // Real H3 backend that records the inbound `:authority` + headers.
    // Accept stream, send 200 + 2-byte body, then hold the connection open
    // briefly before the implicit script-end drop.
    //
    // The StallFor is load-bearing: without it, the script's end-of-loop
    // drop closes the connection immediately after `RespondData`, which on
    // Linux + io_uring (CI) coalesces the CONNECTION_CLOSE(H3_NO_ERROR)
    // into the same UDP burst as the HEADERS+DATA+FIN. quinn then surfaces
    // the close to the gateway's H3 client BEFORE h3 finishes parsing the
    // HEADERS frame, so `recv_response()` returns
    // `Err(ApplicationClose: H3_NO_ERROR)` — the gateway 502s and
    // `mark_h3_unsupported` fires, and this Host-header assertion never
    // gets the chance to run. Same coalescing race the PR's
    // `drain_h3_response_body` recovery handles at `recv_data`, but at the
    // `recv_response` boundary instead — which can't be made transparent
    // (there are no synthesizable headers). 50ms is comfortably more than
    // any plausible single-host gateway read latency for an empty path.
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "2".to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(b"ok")))
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .spawn()
        .expect("spawn h3 backend");

    // Upstream-backed proxy. `backend_host` is a TEMPLATE fallback that's
    // syntactically valid and resolvable but DIFFERS from the upstream
    // target's host. Without the Codex P1 fix, the synthesized Host would
    // end up as "localhost" while the H3 connection lands at "127.0.0.1".
    // With the fix, the synthesized Host = upstream target host = "127.0.0.1".
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-codex-p1",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_port": backend_port,
            "upstream_id": "lb",
            "strip_listen_path": true,
            "preserve_host_header": false,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
        }],
        "upstreams": [{
            "id": "lb",
            "name": "lb",
            "targets": [{
                "host": "127.0.0.1",
                "port": backend_port,
                "weight": 1,
            }],
            "algorithm": "round_robin",
        }],
        "consumers": [],
        "plugin_configs": [],
    });
    let yaml = serde_yaml::to_string(&config).expect("yaml");
    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    // Wait for capability classification — gateway must see h3=supported
    // before it'll route via the native H3 pool.
    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the request uses the native H3 backend path; entry: {entry:#?}"
    );

    // H3 client sends only `:authority` (no explicit Host). Mimics curl,
    // Chromium, Firefox, reqwest defaults.
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/x");
    let resp = client
        .get_with_options(
            &url,
            crate::scaffolding::clients::GetOptions {
                host_header: crate::scaffolding::clients::HostHeader::Auto,
                ..Default::default()
            },
        )
        .await
        .expect("h3 response");
    if resp.status.as_u16() != 200 {
        let logs = harness.captured_combined().unwrap_or_default();
        let entry = fetch_capability_entry(&harness).await.ok().flatten();
        panic!(
            "expected 200 from H3 native pool; got {} \n--- registry: {:?}\n--- logs: ---\n{}",
            resp.status, entry, logs
        );
    }

    // The H3 backend recorded the request — assert the authority the gateway
    // forwarded equals the SELECTED upstream-target host. Issue #7827: the
    // outbound Host travels as the `:authority` pseudo-header, never as a
    // second `host` field.
    let received = h3_backend.received_requests().await;
    let req = received
        .iter()
        .find(|r| r.method == "GET")
        .expect("backend must have received a GET");
    assert!(
        !req.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host")),
        "the outbound Host must be sent as :authority, not as a host field: {:?}",
        req.headers
    );
    let host = req
        .authority
        .as_deref()
        .expect("backend must have received an :authority");
    // Issue #4539: the synthesized Host carries the selected target's FULL
    // authority; the scripted backend listens on a non-default port, so the
    // port is appended (a 443 backend would render the bare host).
    let expected_host = format!("127.0.0.1:{backend_port}");
    assert_eq!(
        host, expected_host,
        "preserve_host_header=false on upstream-backed H3 native-pool dispatch: \
         synthesized Host MUST equal SELECTED upstream-target authority (127.0.0.1:<port>), \
         NOT the proxy's template `backend_host` (\"localhost\"). \
         Without the Codex P1 fix on PR #492, this assertion fails — the H3 \
         connection lands at 127.0.0.1 while the Host header points at the \
         template, breaking virtual-host routing on the backend. \
         Recorded request: method={} authority={:?} host_header={host}",
        req.method, req.authority,
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 11 — H1 frontend → native H3 backend must preserve frontend protocol
// metadata in X-Forwarded-Proto, Via, and Forwarded.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_frontend_to_native_h3_backend_uses_frontend_forwarding_metadata() {
    let ca = TestCa::new("phase-h1-to-h3-metadata").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // Capability probing needs the colocated TCP+TLS side to answer; the
    // actual test request should go to the H3 backend once h3=supported.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "2".to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(b"ok")))
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .spawn()
        .expect("spawn h3 backend");

    let harness = GatewayHarness::builder()
        .file_config(file_mode_yaml_for_h3(backend_port))
        .log_level("info")
        .capture_output()
        // Let file mode run its initial capability refresh, but avoid pool
        // warmup issuing an extra H3 request before this regression's GET.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("FERRUM_ADD_VIA_HEADER", "true")
        .env("FERRUM_ADD_FORWARDED_HEADER", "true")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the request uses the native H3 backend path; entry: {entry:#?}"
    );

    let client = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("reqwest client");
    let resp = client
        .get(harness.proxy_url("/api/metadata"))
        .header(reqwest::header::HOST, "edge.example")
        .send()
        .await
        .expect("request through gateway");
    if resp.status().as_u16() != 200 {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "expected 200 from H1 frontend to native H3 backend; got {}\n--- registry: {entry:#?}\n--- logs ---\n{}",
            resp.status(),
            logs
        );
    }

    let received = h3_backend.received_requests().await;
    let req = received
        .iter()
        .find(|r| r.method == "GET")
        .expect("H3 backend must have received the frontend GET");
    let header = |name: &str| {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    assert_eq!(header("x-forwarded-proto"), Some("http"));
    assert_eq!(header("via"), Some("1.1 ferrum-edge"));
    let forwarded = header("forwarded").expect("Forwarded header should be present");
    assert!(
        forwarded.contains("for=127.0.0.1")
            && forwarded.contains("proto=http")
            && forwarded.contains("host=edge.example"),
        "Forwarded header should describe the H1 frontend request, got {forwarded:?}; \
         recorded request: {req:#?}"
    );
}

/// Issue #2952: with `FERRUM_ADD_FORWARDED_HEADER=true`, the H1→native-H3
/// header builder must strip a spoofed client `Forwarded` and emit exactly
/// one gateway-owned element once `h3=supported`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h1_frontend_to_native_h3_strips_spoofed_client_forwarded() {
    let ca = TestCa::new("phase-h1-to-h3-forwarded-ownership").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "2".to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(b"ok")))
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .spawn()
        .expect("spawn h3 backend");

    let harness = GatewayHarness::builder()
        .file_config(file_mode_yaml_for_h3(backend_port))
        .log_level("info")
        .capture_output()
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("FERRUM_ADD_FORWARDED_HEADER", "true")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so ownership coverage uses the native H3 path; entry: {entry:#?}"
    );

    let client = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("reqwest client");
    let resp = client
        .get(harness.proxy_url("/api/ownership"))
        .header(reqwest::header::HOST, "edge.example")
        .header("forwarded", "for=10.0.0.1;proto=https")
        .header("x-forwarded-for", "198.51.100.9")
        .header("x-real-ip", "8.8.8.8")
        .send()
        .await
        .expect("request through gateway");
    if resp.status().as_u16() != 200 {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "expected 200 from H1 frontend to native H3 ownership path; got {}\n\
             --- registry: {entry:#?}\n--- logs ---\n{logs}",
            resp.status()
        );
    }

    let received = h3_backend.received_requests().await;
    let req = received
        .iter()
        .find(|r| r.method == "GET" && (r.path == "/ownership" || r.path.ends_with("/ownership")))
        .unwrap_or_else(|| {
            panic!(
                "native H3 backend never received the ownership GET — path not exercised. \
                 received={received:#?}"
            )
        });
    let forwarded: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("forwarded"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        forwarded,
        vec!["for=127.0.0.1;proto=http;host=edge.example"],
        "native H3 path must emit exactly one gateway-owned Forwarded; got {forwarded:?} \
         (headers={:?})",
        req.headers
    );
    assert!(
        forwarded.iter().all(|v| !v.contains("10.0.0.1")),
        "spoofed client Forwarded must not reach the native H3 backend: {forwarded:?}"
    );
    let xff: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        xff,
        vec!["127.0.0.1"],
        "untrusted inbound XFF must not reach the native H3 backend; got {xff:?} \
         (headers={:?})",
        req.headers
    );
    let real_ip: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-real-ip"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert!(
        real_ip.is_empty(),
        "untrusted X-Real-IP must not reach the native H3 backend: {real_ip:?}"
    );
}

// A request transformer can introduce `stream: true` only in the final request
// body. Dispatch preference and response buffering must be re-evaluated from
// that finalized context before an H3-capable backend transport is committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn transformer_added_stream_marker_reclassifies_h3_capable_dispatch() {
    const DENIED_SSE: &str = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"rm_rf\",\"arguments\":\"{\\\"path\\\":\\\"/etc\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );

    let ca = TestCa::new("h3-post-transform-dispatch").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        DENIED_SSE.len(),
        DENIED_SSE
    );
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone()).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(response.into_bytes()))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls backend");

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "text/event-stream".to_string()),
            ("content-length", DENIED_SSE.len().to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            DENIED_SSE.as_bytes(),
        )))
        .spawn()
        .expect("spawn h3 backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "post-transform-h3",
            "listen_path": "/ai",
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_tls_verify_server_cert": false,
            "plugins": [
                {"plugin_config_id": "transformer"},
                {"plugin_config_id": "governor"}
            ]
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "transformer",
                "proxy_id": "post-transform-h3",
                "plugin_name": "request_transformer",
                "scope": "proxy",
                "enabled": true,
                "config": {"rules": [{
                    "operation": "add",
                    "target": "body",
                    "key": "stream",
                    "value": true
                }]}
            },
            {
                "id": "governor",
                "proxy_id": "post-transform-h3",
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
                    }
                }
            }
        ]
    });
    let harness = GatewayHarness::builder()
        .file_config(serde_yaml::to_string(&config).expect("yaml"))
        .pool_warmup_enabled(true)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("capability entry")
        .expect("registry populated");
    assert_eq!(entry["plain_http"]["h3"].as_str(), Some("supported"));

    let response = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("client")
        .post(harness.proxy_url("/ai/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(r#"{"model":"test","messages":[]}"#)
        .send()
        .await
        .expect("request through gateway");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(response.headers().get("content-length").is_none());
    let body = response.text().await.expect("response body");
    assert!(
        body.contains("ai_tool_governor_tool_blocked"),
        "transformed streaming request must be governed: {body}"
    );
    assert!(!body.contains("/etc"), "held frames leaked: {body}");

    let received = h3_backend.received_requests().await;
    assert!(
        !received.iter().any(|request| request.method == "POST"),
        "post-transform reqwest preference was frozen before final-body hooks: {received:#?}"
    );
}

// A bodyless request has no request-body marker that could prefer reqwest. Once
// capability warmup proves the backend H3-capable, its SSE response must still
// run through the native-H3 `StreamingH3` inspector arm. The Content-Length
// assertion also covers the split between the preserved backend length (used
// for graceful-close classification) and the stripped client-visible header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bodyless_native_h3_sse_response_is_governed() {
    const DENIED_SSE: &str = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"rm_rf\",\"arguments\":\"{\\\"path\\\":\\\"/etc\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );

    let ca = TestCa::new("h3-bodyless-governor").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // Keep the TCP side available to the concurrent H2 capability probe. The
    // functional request must still land on the QUIC backend, asserted below.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls probe backend");

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "text/event-stream".to_string()),
            ("content-length", DENIED_SSE.len().to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(
            DENIED_SSE.as_bytes(),
        )))
        // Keep the scripted connection alive long enough for the gateway to
        // parse HEADERS and attach the response inspector before script-end
        // teardown can race recv_response() on CI.
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .spawn()
        .expect("spawn h3 backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "native-h3-governor",
            "listen_path": "/events",
            "backend_scheme": "https",
            "backend_host": "localhost",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_tls_verify_server_cert": false,
            "plugins": [{"plugin_config_id": "governor"}]
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "governor",
            "proxy_id": "native-h3-governor",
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
                }
            }
        }]
    });
    let harness = GatewayHarness::builder()
        .file_config(serde_yaml::to_string(&config).expect("yaml"))
        // Initial capability refresh establishes h3=supported without issuing
        // a request. Pool warmup would consume this fixture's single scripted
        // H3 stream before the regression GET reaches it.
        .pool_warmup_enabled(false)
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("capability entry")
        .expect("registry populated");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "precondition: native-H3 streaming arm requires h3=supported; entry: {entry:#?}"
    );

    let response = reqwest::Client::builder()
        .http1_only()
        .build()
        .expect("client")
        .get(harness.proxy_url("/events/live"))
        .send()
        .await
        .expect("bodyless request");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(
        response.headers().get("content-length").is_none(),
        "an attached inspector may cut or transform the body"
    );
    let body = response.text().await.expect("response body");
    assert!(
        body.contains("ai_tool_governor_tool_blocked"),
        "governor must terminate the native-H3 stream: {body}"
    );
    assert!(
        !body.contains("/etc"),
        "held denied tool-call frames must not leak: {body}"
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received
            .iter()
            .any(|request| request.method == "GET" && request.path == "/live"),
        "bodyless GET must reach the native H3 backend; received: {received:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 12 — STREAMING H3 response path recovers a graceful QUIC close that
// arrives AFTER a complete Content-Length body.
//
// Positive coverage for the recovery gate in `H3FrameSource::poll_frame`
// (`src/proxy/body.rs`, the `Poll::Ready(Err(err))` arm): a connection-level
// graceful close (`GOAWAY`/`RemoteClosing` here) that follows a COMPLETE body
// must NOT surface as a spurious mid-stream error — it must emit clean EOS,
// mirroring the buffered `drain_h3_response_body` path. A unit test can't reach
// this: the vendored `h3::error::StreamError` is `#[non_exhaustive]` and
// unconstructible downstream, so no mock can synthesize a graceful close.
//
// Wiring that forces the STREAMING `direct_streaming_h3_body` builder (the one
// that owns `H3FrameSource`), NOT the buffered drain:
//   * H2 (h2c) frontend → native H3 backend, so dispatch runs through
//     `handle_proxy_request_inner` → `ResponseBody::StreamingH3` → `H3FrameSource`
//     rather than the H3-frontend `src/http3/server.rs` loop (which has its own
//     inline recovery and is already covered).
//   * `FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES=0` + `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=0`
//     select `direct_streaming_h3_body` (the `response_buffer_cutoff == 0 &&
//     max_response_body_size == 0` arm in `mod.rs:~11391`), so the body is
//     `DirectH3Body` over `H3FrameSource`.
//
// Why an H2 frontend (not H1): when the recovery gate is NOT taken, the
// gateway's frontend body errors AFTER the complete body. On HTTP/1.1 hyper
// has already written the full Content-Length, treats the response as framed,
// and silently swallows the trailing error — so an H1 client cannot observe
// recovery success vs failure. On HTTP/2 the body must reach a clean
// `END_STREAM`; a trailing body error makes hyper emit `RST_STREAM` instead,
// which the H2 client surfaces as a body-read error. The H2 frontend is thus
// what makes this a real positive guard for the branch (verified: with the gate
// stubbed off, the H2 read fails; with it live, the read succeeds).
//
// Backend script (same proven shape as the integration tests
// `h3_goaway_after_complete_body_is_treated_as_graceful` /
// `h3_buffered_response_survives_graceful_close_race`):
//   AcceptStream → RespondHeaders(200, content-length=N) → RespondData(N) →
//   StallFor(50ms) → SendGoaway(0).
// `SendGoaway` skips `stream.finish()`, so there is NO FIN — the gateway's H3
// `recv_data()` yields the full N bytes, then on the NEXT poll hits
// `Err(RemoteClosing)` at the recv_DATA boundary. That is exactly the gate.
// The 50ms stall is load-bearing: it keeps the GOAWAY out of the HEADERS+DATA
// UDP burst so `recv_response()` parses headers (and the body streams) before
// the close arrives — otherwise the close races to the recv_RESPONSE boundary
// (a different, unrecoverable 502 path) and this assertion never runs.
//
// Assert: H2 client gets 200 AND the full N-byte body with a clean stream end.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2_frontend_streaming_h3_recovers_graceful_goaway_after_complete_body() {
    let ca = TestCa::new("phase-h3-stream-goaway-recover").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // Capability probing needs the colocated TCP+TLS side to answer; the
    // actual test request lands on the H3 backend once h3=supported.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // Deterministic body so we can assert exact bytes. 4 KiB exercises a
    // real streamed data frame (vs a trivial 2-byte payload) while staying
    // a single H3 DATA frame from the scripted backend.
    let body_len = 4096usize;
    let body: bytes::Bytes = bytes::Bytes::from(vec![b'h'; body_len]);

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", body_len.to_string()),
            ("content-type", "application/octet-stream".to_string()),
        ]))
        .step(H3Step::RespondData(body.clone()))
        // Let HEADERS+DATA propagate and the gateway parse the response +
        // stream the body BEFORE the graceful close, so the close lands at
        // the recv_DATA boundary (not recv_response). See the integration
        // tests `h3_goaway_after_complete_body_is_treated_as_graceful` etc.
        .step(H3Step::StallFor(Duration::from_millis(50)))
        // GOAWAY = graceful "no new streams"; in-progress streams complete.
        // Skips `stream.finish()`, so recv_data hits Err(RemoteClosing) after
        // the complete body — the streaming recovery gate must emit clean EOS.
        .step(H3Step::SendGoaway(0))
        .spawn()
        .expect("spawn h3 backend");

    let harness = GatewayHarness::builder()
        .file_config(file_mode_yaml_for_h3(backend_port))
        .log_level("info")
        .capture_output()
        // Avoid pool warmup consuming the scripted backend's single
        // connection script before this regression's GET.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        // Force the STREAMING `direct_streaming_h3_body` builder: both
        // cutoff and the size limit must be 0 to take the direct-stream arm
        // (see `mod.rs:~11391`). Otherwise the coalescing/size-limited arms
        // run — still `H3FrameSource`, but we pin the direct path explicitly.
        .env("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")
        .env("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")
        .spawn()
        .await
        .expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the request uses the native H3 backend path; entry: {entry:#?}"
    );

    // h2c (HTTP/2 prior-knowledge) frontend client. `Http2Client::get` reads
    // the whole body via `resp.bytes()`, so a trailing `RST_STREAM` from a
    // failed recovery (no clean END_STREAM) surfaces as a `reqwest::Error`
    // rather than a successful read — the detective signal for this branch.
    let client = Http2Client::h2c_prior_knowledge().expect("h2 client");
    let resp = match client.get(&harness.proxy_url("/api/stream")).await {
        Ok(resp) => resp,
        Err(e) => {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!(
                "streaming H3 response failed over the H2 frontend after a graceful \
                 GOAWAY (the recovery gate should have emitted clean EOS so the H2 \
                 stream ends with END_STREAM, not RST_STREAM): {e}\n--- registry: \
                 {entry:#?}\n--- logs ---\n{logs}"
            );
        }
    };
    if resp.status.as_u16() != 200 {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "expected 200 from H2 frontend to streaming H3 backend after graceful \
             GOAWAY; got {}\n--- registry: {entry:#?}\n--- logs ---\n{logs}",
            resp.status
        );
    }
    if resp.body_bytes.len() != body_len || resp.body_bytes.as_ref() != body.as_ref() {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "expected the full {body_len}-byte streaming body with clean EOS; got \
             {} bytes\n--- logs ---\n{logs}",
            resp.body_bytes.len()
        );
    }

    // Sanity: the H3 backend actually received the proxied GET (i.e. the
    // request took the native H3 path, not a fallback).
    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.method == "GET"),
        "H3 backend must have received the frontend GET; recorded: {received:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Tests 13–14 — H1/H2 frontend → native H3 backend RESPONSE STREAMING downgrade.
//
// When a response-body plugin (here `compression`) is active and the client
// offers `accept-encoding`, the base decision is to BUFFER the response
// (`should_stream_response_body` == false). For a `206`/`Content-Range` (or SSE)
// body that the plugin would release, the reqwest / direct-H2 backend paths
// already DOWNGRADE buffer→stream via `refine_stream_response_for_content_type`
// once the response headers are known. The H1/H2-frontend → native-H3-backend
// path used to be unable to: the H3 pool's buffered `request()` drained the
// whole body internally before exposing headers, so a large ranged H3 download
// was buffered (and could trip the response-size limit into a `502
// ResponseBodyTooLarge`) and backend trailers were dropped.
//
// These tests pin the fix: `proxy_to_backend_http3` now calls the STREAMING H3
// pool API on the buffered branch, runs the same `refine_*` downgrade, and
// streams the response (forwarding backend trailers via `H3FrameSource`). They
// reuse the proven h2c-frontend → native-H3-backend wiring from Test 12.
// ────────────────────────────────────────────────────────────────────────────

/// File-mode YAML for one HTTPS proxy at `(127.0.0.1, port)` with a
/// proxy-scoped `compression` plugin. compression buffers the response by
/// default (when the client offers `accept-encoding`), forcing the buffered
/// dispatch decision these tests need to exercise the downgrade.
///
/// The chain pins `min_content_length: 0` so that buffering decision depends
/// only on what these protocol tests are about (the frontend/backend framing),
/// never on how large a fixture body happens to be: compression declines to
/// buffer a response whose declared `Content-Length` is under
/// `min_content_length`, because it would decline to encode it in `after_proxy`
/// too (issue #5094), and the plugin's default threshold is 256 bytes. The
/// scripted bodies here are deliberately tiny (a few bytes, so a truncation or
/// a mid-body stall is unambiguous), which is exactly the shape that exclusion
/// releases.
fn file_mode_yaml_for_h3_with_compression(port: u16) -> String {
    file_mode_yaml_for_h3_with_compression_and_read_timeout(port, 5000)
}

/// A `security_headers` chain whose `remove` names a field the backend sends
/// ONLY as a response TRAILER. The removal is a no-op on the initial header
/// map, so nothing but the plugin's `response_trailer_policy()` declaration can
/// bind the trailer section (advisory GHSA-r78v-rc86-6r86).
fn file_mode_yaml_for_h3_streaming_trailer_policy(port: u16) -> String {
    file_mode_yaml_for_h3_streaming_trailer_policy_with_read_timeout(port, 5000)
}

/// Same chain with a caller-chosen `backend_read_timeout_ms`, so a test can make
/// the trailer-phase deadline fire while h3 still withholds an already-received
/// TRAILERS frame behind a delayed FIN.
fn file_mode_yaml_for_h3_streaming_trailer_policy_with_read_timeout(
    port: u16,
    backend_read_timeout_ms: u64,
) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": backend_read_timeout_ms,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "h3-trailer-policy-security",
                "plugin_name": "security_headers",
                "scope": "global",
                "enabled": true,
                "config": {
                    "set": {"X-Security-Policy": "gateway-enforced"},
                    "remove": ["X-Powered-By"],
                },
            },
            {
                "id": "h3-access-log",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {},
            }
        ],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

fn file_mode_yaml_for_h3_with_compression_and_read_timeout(
    port: u16,
    backend_read_timeout_ms: u64,
) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": backend_read_timeout_ms,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [{ "plugin_config_id": "compress-1" }],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "compress-1",
                "proxy_id": "scripted-h3",
                "plugin_name": "compression",
                "scope": "proxy",
                "enabled": true,
                // `min_content_length: 0`: keep every scripted response on the
                // buffered decision regardless of its declared Content-Length
                // (see this helper's doc comment).
                "config": { "algorithms": ["gzip"], "min_content_length": 0 },
            },
            {
                "id": "h3-access-log",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {},
            }
        ],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

/// Minimal response captured by [`raw_h2c_request`].
struct RawH2Response {
    status: u16,
    headers: std::collections::HashMap<String, String>,
    body: Vec<u8>,
    /// Response trailers (lower-cased names), populated from the H2 trailers
    /// frame. reqwest discards trailers, so the tests can't use `Http2Client`.
    trailers: std::collections::HashMap<String, String>,
    /// `Some` when the body stream ended with an error (e.g. a `RST_STREAM`
    /// after a mid-stream size-limit truncation) instead of a clean END_STREAM.
    body_error: Option<String>,
}

/// Drive a single raw h2c (HTTP/2 prior-knowledge over cleartext) request to
/// the gateway and capture status, headers, body, AND trailers. The status +
/// headers are read as soon as the response head arrives, so a request whose
/// body later truncates (size-limit `RST_STREAM`) still surfaces its `206`
/// status — the signal that the response STREAMED rather than being rejected
/// as a buffered `502`.
async fn raw_h2c_request(
    url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
) -> Result<RawH2Response, Box<dyn std::error::Error + Send + Sync>> {
    raw_h2c_request_with_body(url, method, extra_headers, Bytes::new()).await
}

/// [`raw_h2c_request`] with a request body. The response is read as soon as its
/// head arrives, whether or not the whole body has been sent.
async fn raw_h2c_request_with_body(
    url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    request_body: Bytes,
) -> Result<RawH2Response, Box<dyn std::error::Error + Send + Sync>> {
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let uri: hyper::Uri = url.parse()?;
    let authority = uri.authority().ok_or("url missing authority")?.to_string();
    let addr: std::net::SocketAddr = authority.parse()?;
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = hyper::Request::builder().method(method).uri(url);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(request_body))?;
    let resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req)).await??;

    let status = resp.status().as_u16();
    let mut headers = std::collections::HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }

    let mut body = Vec::new();
    let mut trailers = std::collections::HashMap::new();
    let mut body_error = None;
    let mut incoming = resp.into_body();
    loop {
        match tokio::time::timeout(Duration::from_secs(15), incoming.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    body.extend_from_slice(data);
                } else if let Some(tr) = frame.trailers_ref() {
                    for (k, v) in tr {
                        if let Ok(s) = v.to_str() {
                            trailers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                }
            }
            Ok(Some(Err(e))) => {
                body_error = Some(e.to_string());
                break;
            }
            Ok(None) => break,
            Err(_) => {
                body_error = Some("body read timed out".to_string());
                break;
            }
        }
    }
    conn_task.abort();

    Ok(RawH2Response {
        status,
        headers,
        body,
        trailers,
        body_error,
    })
}

/// Spawn the colocated TCP+TLS capability sidecar + scripted H3 backend +
/// gateway (compression-enabled), wait for `h3 = supported`, and return the
/// harness + backend handle. Shared by tests 13–14.
async fn spawn_h3_streaming_downgrade_harness(
    ca_name: &str,
    h3_steps: Vec<H3Step>,
    extra_env: &[(&str, &str)],
) -> (GatewayHarness, ScriptedH3Backend) {
    spawn_h3_streaming_downgrade_harness_with_read_timeout(ca_name, h3_steps, extra_env, 5000).await
}

async fn spawn_h3_streaming_downgrade_harness_with_read_timeout(
    ca_name: &str,
    h3_steps: Vec<H3Step>,
    extra_env: &[(&str, &str)],
    backend_read_timeout_ms: u64,
) -> (GatewayHarness, ScriptedH3Backend) {
    spawn_h3_streaming_harness_with_config(ca_name, h3_steps, extra_env, &|port| {
        file_mode_yaml_for_h3_with_compression_and_read_timeout(port, backend_read_timeout_ms)
    })
    .await
}

/// Same H3 streaming harness, with the file config chosen by the caller from
/// the allocated backend port. Lets a test swap the plugin chain (for example
/// `security_headers` instead of `compression`) without duplicating the
/// capability-probe sidecar and `h3=supported` barrier.
async fn spawn_h3_streaming_harness_with_config(
    ca_name: &str,
    h3_steps: Vec<H3Step>,
    extra_env: &[(&str, &str)],
    file_config: &dyn Fn(u16) -> String,
) -> (GatewayHarness, ScriptedH3Backend) {
    let ca = TestCa::new(ca_name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    // TCP+TLS sidecar answers the capability probe (advertises h2+http/1.1);
    // the real request lands on the H3 backend once h3=supported.
    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");
    // Keep the sidecar alive for the whole test (probe may re-run).
    Box::leak(Box::new(_tcp_backend));

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .steps(h3_steps)
        .spawn()
        .expect("spawn h3 backend");

    let mut builder = GatewayHarness::builder()
        .file_config(file_config(backend_port))
        .log_level("info")
        .capture_output()
        // Avoid pool warmup issuing an extra H3 request before the test's GET.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false");
    for (k, v) in extra_env {
        builder = builder.env(*k, *v);
    }
    let harness = builder.spawn().await.expect("spawn gateway");

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the request uses the native H3 backend path; entry: {entry:#?}"
    );

    (harness, h3_backend)
}

async fn spawn_h3_frontend_refined_buffering_harness(
    ca_name: &str,
    h3_steps: Vec<H3Step>,
    extra_env: &[(&str, &str)],
) -> (GatewayHarness, ScriptedH3Backend, u16) {
    let ca = TestCa::new(ca_name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");
    Box::leak(Box::new(_tcp_backend));

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .steps(h3_steps)
        .spawn()
        .expect("spawn h3 backend");

    let (harness, _ca_pem, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
        file_mode_yaml_for_h3_with_compression(backend_port),
        true,
        None,
        extra_env,
    )
    .await;

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the H3 frontend uses the native H3 backend path; entry: {entry:#?}"
    );

    (harness, h3_backend, https_port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_mid_body_reset_and_goaway_surface_protocol_error_family() {
    for (name, terminal_step) in [
        ("reset-stream", H3Step::SendStreamReset(0x10c)),
        ("goaway", H3Step::SendGoaway(0)),
    ] {
        let declared_len = 64usize;
        let prefix = bytes::Bytes::from_static(b"partial-");
        let (harness, h3_backend) = spawn_h3_streaming_downgrade_harness(
            &format!("phase-h3-{name}"),
            vec![
                H3Step::AcceptStream,
                H3Step::RespondHeaders(vec![
                    (":status", "206".to_string()),
                    (
                        "content-range",
                        format!("bytes 0-{}/{declared_len}", declared_len - 1),
                    ),
                    ("content-length", declared_len.to_string()),
                    ("content-type", "text/plain".to_string()),
                ]),
                H3Step::RespondData(prefix.clone()),
                H3Step::StallFor(Duration::from_millis(50)),
                terminal_step,
            ],
            &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")],
        )
        .await;

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            raw_h2c_request(
                &harness.proxy_url(&format!("/api/{name}")),
                "GET",
                &[("accept-encoding", "gzip"), ("range", "bytes=0-63")],
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{name} response hung past the outer timeout"))
        .unwrap_or_else(|error| panic!("{name} raw H2 client error: {error}"));

        assert_eq!(
            response.status, 206,
            "{name} should fail after the streaming response head; response body_error={:?}",
            response.body_error
        );
        assert_eq!(response.body.as_slice(), prefix.as_ref());
        assert!(
            response.body_error.is_some(),
            "{name} must terminate the partial body with an error, not clean END_STREAM"
        );

        let logs = harness
            .wait_for_log_contains(
                |logs| logs.contains("\"body_error_class\":\"protocol_error\""),
                Duration::from_secs(5),
            )
            .await;
        assert!(
            logs.contains("\"body_error_class\":\"protocol_error\""),
            "{name} must classify as the H3 protocol-error family; logs:\n{logs}"
        );
        assert!(
            !logs.contains("\"body_error_class\":\"connection_reset\""),
            "{name} was falsely classified as a connection reset instead of a stream protocol error; logs:\n{logs}"
        );

        let capability = fetch_capability_entry(&harness)
            .await
            .expect("capability lookup")
            .expect("capability entry");
        assert_eq!(
            capability["plain_http"]["h3"].as_str(),
            Some("supported"),
            "{name} is a post-headers stream fault and must not falsely downgrade the backend's H3 capability; capability={capability:#?}"
        );
        let requests = h3_backend.received_requests().await;
        assert!(
            requests
                .iter()
                .any(|request| request.path == format!("/{name}")),
            "{name} request did not reach the native H3 backend; requests={requests:?}"
        );
        assert!(
            h3_backend.step_errors().await.is_empty(),
            "{name} script errors: {:?}",
            h3_backend.step_errors().await
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_pool_partial_data_read_timeout_returns_timeout_without_downgrade() {
    let prefix = bytes::Bytes::from_static(b"partial-");
    let (harness, h3_backend) = spawn_h3_streaming_downgrade_harness_with_read_timeout(
        "phase-h3-partial-read-timeout",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", "64".to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(prefix),
            H3Step::StallFor(Duration::from_secs(30)),
        ],
        // A bounded (non-zero, <= 32 MiB) response-body limit keeps the
        // compression plugin on the buffered collect path. Response compression
        // is disabled when the gateway limit is unlimited (0) or above the
        // 32 MiB compression ceiling, and only the buffered collect converts a
        // mid-body backend read timeout into a pre-commit 504 Backend timeout
        // instead of a committed partial 200. The declared `Content-Length: 64`
        // stays on that path only because the harness config pins
        // `min_content_length: 0`; at the plugin default (256) compression
        // releases the body up front and this response would stream.
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "1048576")],
        200,
    )
    .await;

    let response = tokio::time::timeout(
        Duration::from_secs(4),
        raw_h2c_request(
            &harness.proxy_url("/api/partial-timeout"),
            "GET",
            &[("accept-encoding", "gzip")],
        ),
    )
    .await
    .expect("native-H3 read timeout must beat the scripted 30s stall")
    .expect("gateway timeout response");

    assert_eq!(response.status, 504, "response={:?}", response.body);
    assert!(
        String::from_utf8_lossy(&response.body).contains("Backend timeout"),
        "unexpected timeout body: {:?}",
        response.body
    );
    let entry = fetch_capability_entry(&harness)
        .await
        .expect("capability lookup")
        .expect("capability entry");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "a response read timeout proves latency, not loss of H3 capability; entry={entry:#?}"
    );
    let requests = h3_backend.received_requests().await;
    assert!(
        requests
            .iter()
            .any(|request| request.path == "/partial-timeout"),
        "timeout request did not reach the native H3 backend; requests={requests:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 13 — H3 frontend refined-buffered drain rejects a clean FIN that arrives
// before the declared Content-Length is satisfied.
//
// The compression plugin plus `accept-encoding` makes the initial response-body
// decision buffered. A plain `200 text/plain` response stays buffered after the
// content-type refinement, so the H3 frontend runs
// `collect_h3_open_response_body` in `src/http3/server.rs`. Pre-fix that drain
// broke on `recv_data() == Ok(None)` and forwarded a short 2-byte body as a
// complete 200 despite `Content-Length: 5`.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_frontend_refined_buffered_rejects_truncated_content_length_fin() {
    let declared_len = 5usize;
    let actual = bytes::Bytes::from_static(b"ok");

    let (harness, h3_backend, https_port) = spawn_h3_frontend_refined_buffering_harness(
        "phase-h3-refined-buffered-truncated-cl",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", declared_len.to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(actual),
            H3Step::RespondTrailers(vec![("x-backend-finished", "true".to_string())]),
            H3Step::StallFor(Duration::from_millis(100)),
        ],
        // A bounded (non-zero, <= 32 MiB) response-body limit keeps the
        // compression plugin on the refined-buffered collect path. Response
        // compression is disabled when the gateway limit is unlimited (0) or
        // above the 32 MiB compression ceiling, and only the buffered collect
        // (`collect_h3_open_response_body`) rejects a short Content-Length FIN
        // as a pre-commit 502 truncation instead of forwarding a committed 200.
        // The 5-byte declared length stays on that path only because the
        // harness config pins `min_content_length: 0`; at the plugin default
        // (256) compression releases the body up front and the short body would
        // stream out as a committed 200.
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "1048576")],
    )
    .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/truncated-cl");
    let resp = client
        .get_with_options(
            &url,
            GetOptions::default().header("accept-encoding", "gzip"),
        )
        .await
        .unwrap_or_else(|err| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 request failed: {err}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        502,
        "short Content-Length-delimited H3 body must surface as 502, not a complete 200; body={:?}\n--- logs ---\n{logs}",
        String::from_utf8_lossy(&resp.body_bytes)
    );
    assert!(
        String::from_utf8_lossy(&resp.body_bytes).contains("HTTP/3 backend response truncated"),
        "expected truncation error body; got {:?}\n--- logs ---\n{logs}",
        String::from_utf8_lossy(&resp.body_bytes)
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.path == "/truncated-cl"),
        "backend should have received the real test request; received={received:?}"
    );
}

/// A request that asks for a stream must reach a backend that has no TCP
/// listener. `ai_token_metrics` learns only from the response headers whether
/// the answer streams, so the H3 frontend answers through
/// `stream_h3_open_response_to_client`, whose inspector must meter the stream
/// and leave the body and the trailers as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_only_backend_serves_and_meters_a_requested_stream() {
    const STREAM: &str = concat!(
        "data: {\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o\",",
        "\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: {\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o\",\"choices\":[],",
        "\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":4,\"total_tokens\":15}}\n\n",
        "data: [DONE]\n\n",
    );
    let (head, tail) = STREAM.split_at(40);

    let ca = TestCa::new("h3-only-metered-stream").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let udp_res = reserve_udp_port().await.expect("reserve h3-only udp port");
    let backend_port = udp_res.port;
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .steps(vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-type", "text/event-stream".to_string()),
            ]),
            H3Step::RespondData(Bytes::from_static(head.as_bytes())),
            H3Step::RespondData(Bytes::from_static(tail.as_bytes())),
            H3Step::RespondTrailers(vec![("x-backend-finished", "true".to_string())]),
            H3Step::StallFor(Duration::from_millis(500)),
        ])
        .spawn()
        .expect("spawn h3-only backend");

    let mut config: Value =
        serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("base config");
    config["plugin_configs"] = json!([
        {
            "id": "token-metrics",
            "plugin_name": "ai_token_metrics",
            "scope": "global",
            "enabled": true,
            "config": {},
        },
        {
            "id": "h3-access-log",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {},
        },
    ]);
    let (harness, _ca_pem, https_port) = spawn_h3_harness_with_explicit_https_port_and_config(
        serde_yaml::to_string(&config).expect("yaml serialize"),
        true,
        None,
    )
    .await;
    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "precondition: h3=supported; entry: {entry:#?}"
    );
    assert_ne!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("supported"),
        "precondition: the backend has no TCP listener; entry: {entry:#?}"
    );

    let response = Http3Client::insecure()
        .expect("h3 client")
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}/api/stream"),
            GetOptions::default().header("accept", "application/json, text/event-stream"),
        )
        .await
        .unwrap_or_else(|err| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 request failed: {err}\n--- logs ---\n{logs}");
        });
    let logs = harness
        .wait_for_log_contains(
            |logs| logs.contains("\"ai_total_tokens\":\"15\""),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(
        response.status.as_u16(),
        200,
        "the request must stay on HTTP/3; body={:?}\n--- logs ---\n{logs}",
        response.body_text()
    );
    assert!(response.body_error.is_none(), "{:?}", response.body_error);
    assert_eq!(response.body_text(), STREAM);
    assert_eq!(response.trailer("x-backend-finished"), Some("true"));
    assert!(
        logs.contains("\"ai_total_tokens\":\"15\""),
        "the streamed usage must be metered\n--- logs ---\n{logs}"
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|request| request.path == "/stream"),
        "the backend must have received the request; received={received:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 14 — a 206 the buffered (compression) decision would have buffered is
// DOWNGRADED to streaming, delivering the full body AND forwarding backend
// trailers to the H2 downstream client (with hop-by-hop trailer names stripped).
// Pre-fix this path drained the body buffered and dropped the trailers.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2c_frontend_h3_backend_206_buffered_decision_streams_and_forwards_trailers() {
    let body_len = 512usize;
    let body = bytes::Bytes::from(vec![b'r'; body_len]);

    let (harness, h3_backend) = spawn_h3_streaming_downgrade_harness(
        "phase-h3-206-trailers",
        vec![
            H3Step::AcceptStream,
            // 206 + Content-Range WITH Content-Length. The Content-Length is
            // load-bearing: the backend drops the QUIC connection
            // (H3_NO_ERROR) at end-of-script, and `H3FrameSource`'s
            // graceful-close recovery only treats that close as a clean EOS
            // when the body is provably complete — which needs a
            // Content-Length (see `is_response_body_complete`). Without it the
            // streamed body ends in an error instead of clean END_STREAM.
            H3Step::RespondHeaders(vec![
                (":status", "206".to_string()),
                (
                    "content-range",
                    format!("bytes 0-{}/{}", body_len - 1, body_len * 8),
                ),
                ("content-length", body_len.to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(body.clone()),
            // Let HEADERS+DATA reach the gateway + stream to the client before
            // the trailers, mirroring the proven streaming-test shape.
            H3Step::StallFor(Duration::from_millis(50)),
            H3Step::RespondTrailers(vec![
                ("x-backend-checksum", "sha256-deadbeef".to_string()),
                // Hop-by-hop trailer name — must be stripped before forwarding.
                ("transfer-encoding", "chunked".to_string()),
            ]),
            // Keep the connection open briefly so trailers propagate before the
            // implicit end-of-script connection drop.
            H3Step::StallFor(Duration::from_millis(100)),
        ],
        // Unlimited response size: this test is about the downgrade + trailer
        // forwarding, so the full body + trailers must arrive cleanly.
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")],
    )
    .await;

    let resp = raw_h2c_request(
        &harness.proxy_url("/api/range"),
        "GET",
        // No explicit Host: the H2 `:authority` is set from the request URI
        // (127.0.0.1:<port>); an extra mismatched Host would trip
        // `check_host_authority_consistency` (400) before routing.
        &[("accept-encoding", "gzip"), ("range", "bytes=0-511")],
    )
    .await
    .unwrap_or_else(|e| {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!("raw h2c request failed: {e}\n--- logs ---\n{logs}");
    });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status, 206,
        "expected the 206 to STREAM (not a buffered 502); headers={:?} body_error={:?}\n--- logs ---\n{logs}",
        resp.headers, resp.body_error
    );
    assert!(
        resp.body_error.is_none(),
        "expected a clean stream end; body_error={:?}\n--- logs ---\n{logs}",
        resp.body_error
    );
    assert_eq!(
        resp.body.len(),
        body_len,
        "expected the full {body_len}-byte body; got {}",
        resp.body.len()
    );
    assert_eq!(
        resp.body.as_slice(),
        body.as_ref(),
        "downstream body must match the backend body byte-for-byte"
    );
    assert_eq!(
        resp.trailers.get("x-backend-checksum").map(String::as_str),
        Some("sha256-deadbeef"),
        "backend trailer must be forwarded to the H2 downstream client (the buffered \
         decision was downgraded to streaming); trailers={:?}",
        resp.trailers
    );
    assert!(
        !resp.trailers.contains_key("transfer-encoding"),
        "hop-by-hop trailer name must be stripped before forwarding; trailers={:?}",
        resp.trailers
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.method == "GET"),
        "H3 backend must have received the GET; recorded: {received:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 14b — the H1/H2 frontend → native-H3 backend STREAMING relay
// (`ResponseBody::StreamingH3`) enforces the response-header policy on the
// backend's TRAILERS frame (advisory GHSA-r78v-rc86-6r86).
//
// `security_headers` is configured with `{"remove": ["X-Powered-By"]}` and the
// backend sends `x-powered-by` ONLY as a trailer. The removal is a no-op on the
// initial header map, so no observed-mutation diff can catch it — only the
// plugin's declared `response_trailer_policy()` name binds the trailer section.
// Pre-fix `H3FrameSource` stripped hop-by-hop names and forwarded everything
// else verbatim, landing the suppressed field on the wire after the policy had
// already run. An UNDECLARED backend trailer must still be forwarded (issue
// #2941 pass-through).
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2c_frontend_h3_backend_streaming_trailers_obey_response_header_policy() {
    let body_len = 512usize;
    let body = bytes::Bytes::from(vec![b's'; body_len]);

    let (harness, h3_backend) = spawn_h3_streaming_harness_with_config(
        "phase-h3-trailer-policy",
        vec![
            H3Step::AcceptStream,
            // Content-Length is load-bearing for the same reason as test 14:
            // `H3FrameSource`'s graceful-close recovery only treats the
            // end-of-script QUIC close as a clean EOS on a provably complete
            // body. `x-powered-by` is deliberately ABSENT from the initial
            // header block so the policy removal is a no-op there.
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", body_len.to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(body.clone()),
            H3Step::StallFor(Duration::from_millis(50)),
            H3Step::RespondTrailers(vec![
                // Governed: `security_headers` declared this name.
                ("x-powered-by", "backend-trailer-bypass".to_string()),
                // Ungoverned: nothing in the chain owns this field.
                ("x-backend-checksum", "sha256-cafebabe".to_string()),
                // Gateway-owned (#5759): a plain (non-gRPC) backend trailer must
                // never forge the gateway's diagnostic fields.
                ("x-gateway-error", "backend_error".to_string()),
                ("x-gateway-upstream-status", "degraded".to_string()),
            ]),
            H3Step::StallFor(Duration::from_millis(100)),
        ],
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")],
        &file_mode_yaml_for_h3_streaming_trailer_policy,
    )
    .await;

    let resp = raw_h2c_request(&harness.proxy_url("/api/stream"), "GET", &[])
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("raw h2c request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status, 200,
        "expected the response to STREAM; headers={:?} body_error={:?}\n--- logs ---\n{logs}",
        resp.headers, resp.body_error
    );
    assert!(
        resp.body_error.is_none(),
        "expected a clean stream end; body_error={:?}\n--- logs ---\n{logs}",
        resp.body_error
    );
    assert_eq!(
        resp.body.len(),
        body_len,
        "expected the full {body_len}-byte body; got {}",
        resp.body.len()
    );
    assert!(
        !resp.trailers.contains_key("x-powered-by"),
        "a backend TRAILER carrying a name `security_headers` removes must not reach the client \
         — the removal was a no-op on the initial header map, so the trailer section is the only \
         place it could land (GHSA-r78v-rc86-6r86); trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailers.get("x-backend-checksum").map(String::as_str),
        Some("sha256-cafebabe"),
        "an UNGOVERNED backend trailer must still be forwarded (issue #2941); trailers={:?}",
        resp.trailers
    );
    for owned in ["x-gateway-error", "x-gateway-upstream-status"] {
        assert!(
            !resp.trailers.contains_key(owned) && !resp.headers.contains_key(owned),
            "a backend-forged gateway-owned `{owned}` trailer must not reach the client \
             (#5759); headers={:?} trailers={:?}",
            resp.headers,
            resp.trailers
        );
    }
    assert_eq!(
        resp.headers.get("x-security-policy").map(String::as_str),
        Some("gateway-enforced"),
        "the security_headers chain must actually have run on this response; headers={:?}",
        resp.headers
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.method == "GET"),
        "H3 backend must have received the GET; recorded: {received:#?}"
    );
}

/// `backend_read_timeout_ms` for the delayed-FIN trailer tests (14c and 15).
///
/// The one knob bounds every backend read on these routes: the initial
/// response-header wait on a freshly pooled QUIC connection, the DATA phase and
/// the trailer phase. Only the trailer-phase expiry is under test; the earlier
/// reads must simply finish inside it. At 25 ms the cold first-request header
/// wait in an unoptimized gateway on a shared hosted runner already sat at the
/// edge (`latency_backend_ttfb_ms` 27.08 in the 504 of H1 Profile run
/// 37994566757, attempt 1), so the margin, not the absolute value, is what
/// these tests depend on.
const DELAYED_FIN_READ_TIMEOUT_MS: u64 = 500;

/// How long the scripted backend withholds FIN after its trailer HEADERS.
///
/// The script FINs only after this stall, which starts after the request has
/// reached the backend. A complete response observed by the client in less
/// than this duration was therefore delivered by the trailer-phase timeout
/// collapse, never by a FIN that had not been sent yet:
/// [`assert_trailers_beat_delayed_fin`] makes that proof explicit so neither
/// test can pass vacuously through the ordinary FIN route.
const DELAYED_FIN_STALL: Duration = Duration::from_secs(5);

fn assert_trailers_beat_delayed_fin(elapsed: Duration, logs: &str) {
    assert!(
        elapsed < DELAYED_FIN_STALL,
        "the response must complete through the {DELAYED_FIN_READ_TIMEOUT_MS} ms trailer-phase \
         timeout collapse, before the backend's delayed FIN ({DELAYED_FIN_STALL:?}); \
         elapsed={elapsed:?}\n--- logs ---\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 14c — the SAME response-header policy binds the trailer section on the
// delayed-FIN / trailer-timeout-collapse route, not just on the ordinary FIN
// route covered by test 14b (advisory GHSA-r78v-rc86-6r86).
//
// `H3FrameSource` reaches the trailer phase, sees `Pending` from
// `poll_recv_trailers`, and PEEKS the TRAILERS frame h3 has already received but
// is withholding until the terminal stream FIN. That peeked map is handed to
// `H3ReadProgress.pending_trailers`, and the outer `IdleReadTimeoutBody` — which
// carries no governor of its own — forwards it verbatim when its trailer-phase
// deadline fires. So a governed field that never reaches the `Ready` arm above
// still lands on the wire unless the peek path applies the governor too.
//
// The script therefore NEVER sends FIN: the trailers can only reach the client
// through the timeout collapse. A plain FIN-path test cannot exercise this.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2c_frontend_h3_backend_delayed_fin_trailers_obey_response_header_policy() {
    let body_len = 512usize;
    let body = bytes::Bytes::from(vec![b'p'; body_len]);

    let (harness, h3_backend) = spawn_h3_streaming_harness_with_config(
        "phase-h3-delayed-fin-trailer-policy",
        vec![
            H3Step::AcceptStream,
            // Content-Length declared and satisfied so the DATA phase ends on a
            // provably COMPLETE body — that is what lets the source enter the
            // trailer phase (and the outer deadline collapse cleanly rather than
            // erroring). `x-powered-by` is deliberately ABSENT here so the
            // `security_headers` removal is a no-op on the initial header map and
            // only the declared `response_trailer_policy()` name can bind it.
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", body_len.to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(body.clone()),
            H3Step::RespondTrailersWithoutFin(vec![
                // Governed: `security_headers` declared this name.
                ("x-powered-by", "backend-trailer-bypass".to_string()),
                // Ungoverned: nothing in the chain owns this field.
                ("x-backend-checksum", "sha256-delayed-policy".to_string()),
                // Hop-by-hop: stripped on this route before the governor runs.
                ("transfer-encoding", "chunked".to_string()),
                // Gateway-owned (#5759): stripped on the peek route too.
                ("x-gateway-error", "backend_error".to_string()),
                ("x-gateway-upstream-status", "degraded".to_string()),
            ]),
            // Hold the stream open well past the backend read timeout so the
            // trailer-phase deadline is the ONLY thing that can deliver the
            // buffered trailer map downstream.
            H3Step::StallFor(DELAYED_FIN_STALL),
        ],
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")],
        &|port| {
            file_mode_yaml_for_h3_streaming_trailer_policy_with_read_timeout(
                port,
                DELAYED_FIN_READ_TIMEOUT_MS,
            )
        },
    )
    .await;

    let started = Instant::now();
    let resp = raw_h2c_request(&harness.proxy_url("/api/delayed-fin-policy"), "GET", &[])
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("raw h2c request failed: {e}\n--- logs ---\n{logs}");
        });
    let elapsed = started.elapsed();

    let logs = harness.captured_combined().unwrap_or_default();
    assert_trailers_beat_delayed_fin(elapsed, &logs);
    assert_eq!(
        resp.status, 200,
        "expected the response to STREAM; headers={:?} body_error={:?}\n--- logs ---\n{logs}",
        resp.headers, resp.body_error
    );
    assert!(
        resp.body_error.is_none(),
        "expected the trailer-phase timeout to collapse cleanly; body_error={:?}\n--- logs ---\n{logs}",
        resp.body_error
    );
    assert_eq!(resp.body.as_slice(), body.as_ref());
    // The load-bearing pair: the collapse must have delivered a trailer section
    // (so this really is the peek/timeout route, not a silent drop) AND that
    // section must be governed.
    assert_eq!(
        resp.trailers.get("x-backend-checksum").map(String::as_str),
        Some("sha256-delayed-policy"),
        "the peeked trailer map must still reach the client through the timeout collapse — \
         without this the `x-powered-by` assertion below would pass vacuously; \
         trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert!(
        !resp.trailers.contains_key("x-powered-by"),
        "a governed trailer must not bypass the response-header policy on the delayed-FIN / \
         trailer-timeout-collapse route either (GHSA-r78v-rc86-6r86); trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert!(
        !resp.trailers.contains_key("transfer-encoding"),
        "hop-by-hop trailer name must still be stripped on this route; trailers={:?}",
        resp.trailers
    );
    for owned in ["x-gateway-error", "x-gateway-upstream-status"] {
        assert!(
            !resp.trailers.contains_key(owned),
            "a backend-forged gateway-owned `{owned}` trailer must not reach the client on \
             the delayed-FIN route (#5759); trailers={:?}",
            resp.trailers
        );
    }
    assert_eq!(
        resp.headers.get("x-security-policy").map(String::as_str),
        Some("gateway-enforced"),
        "the security_headers chain must actually have run on this response; headers={:?}",
        resp.headers
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.path == "/delayed-fin-policy"),
        "H3 backend must have received the delayed-FIN request; recorded: {received:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 15 — trailer HEADERS delivered before a delayed FIN survive the
// H3 trailer-phase read-timeout collapse.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2c_frontend_h3_backend_forwards_trailers_when_fin_is_delayed_past_timeout() {
    let body_len = 128usize;
    let body = bytes::Bytes::from(vec![b't'; body_len]);

    let (harness, h3_backend) = spawn_h3_streaming_downgrade_harness_with_read_timeout(
        "phase-h3-delayed-fin-trailers",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "206".to_string()),
                (
                    "content-range",
                    format!("bytes 0-{}/{}", body_len - 1, body_len * 8),
                ),
                ("content-length", body_len.to_string()),
                ("content-type", "text/plain".to_string()),
            ]),
            H3Step::RespondData(body.clone()),
            H3Step::RespondTrailersWithoutFin(vec![
                ("x-backend-checksum", "sha256-delayed-fin".to_string()),
                ("transfer-encoding", "chunked".to_string()),
            ]),
            // Keep the stream open past the backend read timeout. Pre-fix, h3
            // had the trailer HEADERS buffered internally but withheld them
            // until FIN, so the gateway's timeout collapse emitted clean EOS and
            // dropped the trailers.
            H3Step::StallFor(DELAYED_FIN_STALL),
        ],
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "0")],
        DELAYED_FIN_READ_TIMEOUT_MS,
    )
    .await;

    let started = Instant::now();
    let resp = raw_h2c_request(
        &harness.proxy_url("/api/delayed-fin-trailers"),
        "GET",
        &[("accept-encoding", "gzip"), ("range", "bytes=0-127")],
    )
    .await
    .unwrap_or_else(|e| {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!("raw h2c request failed: {e}\n--- logs ---\n{logs}");
    });
    let elapsed = started.elapsed();

    let logs = harness.captured_combined().unwrap_or_default();
    assert_trailers_beat_delayed_fin(elapsed, &logs);
    assert_eq!(
        resp.status, 206,
        "expected delayed-FIN trailered response to stay successful; headers={:?} body_error={:?}\n--- logs ---\n{logs}",
        resp.headers, resp.body_error
    );
    assert!(
        resp.body_error.is_none(),
        "expected delayed-FIN trailer timeout to end cleanly; body_error={:?}\n--- logs ---\n{logs}",
        resp.body_error
    );
    assert_eq!(resp.body.as_slice(), body.as_ref());
    assert_eq!(
        resp.trailers.get("x-backend-checksum").map(String::as_str),
        Some("sha256-delayed-fin"),
        "backend trailer buffered before delayed FIN must be forwarded; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert!(
        !resp.trailers.contains_key("transfer-encoding"),
        "hop-by-hop trailer name must be stripped before forwarding; trailers={:?}",
        resp.trailers
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.path == "/delayed-fin-trailers"),
        "H3 backend must have received the delayed-FIN request; recorded: {received:#?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Test 16 — a LARGE 206 (no Content-Length) under a small response-size limit
// is STREAMED (status 206 reaches the client) instead of being converted into a
// buffered `502 ResponseBodyTooLarge`. The streamed body is then truncated at
// the limit (a mid-stream `RST_STREAM`), but the `206` status proves the
// response started streaming — pre-fix the buffered drain rejected it with a
// 502 before any bytes/headers reached the client.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h2c_frontend_h3_backend_large_206_streams_not_buffered_502() {
    // Keep `LIMIT` and the env string below in lock-step.
    const LIMIT: usize = 4096;
    const LIMIT_ENV: &str = "4096";
    // First chunk is UNDER the limit, second chunk pushes cumulative OVER it.
    let first_chunk = bytes::Bytes::from(vec![b'd'; 2048]);
    let second_chunk = bytes::Bytes::from(vec![b'e'; 4096]);

    let (harness, h3_backend) = spawn_h3_streaming_downgrade_harness(
        "phase-h3-large-206",
        vec![
            H3Step::AcceptStream,
            // 206 with NO Content-Length: the declared-length pre-stream reject
            // can't fire, so the downgrade must stream and the incremental
            // size-limit applies WHILE streaming (truncating mid-body) rather
            // than rejecting up front with a buffered 502.
            H3Step::RespondHeaders(vec![
                (":status", "206".to_string()),
                ("content-range", format!("bytes 0-12287/{}", 64 * 1024)),
                ("content-type", "application/octet-stream".to_string()),
            ]),
            // First (under-limit) chunk, then a stall so the gateway's coalescer
            // flushes the 206 headers + this chunk to the client BEFORE the
            // over-limit chunk trips the size guard. Without that flush, the
            // size error would surface on the first body poll (before headers)
            // and reset the stream with no status — masking the "streamed, not
            // buffered-502" signal.
            H3Step::RespondData(first_chunk),
            H3Step::StallFor(Duration::from_millis(60)),
            // This chunk pushes cumulative bytes past the limit → mid-stream
            // truncation (RST_STREAM), NOT a pre-stream buffered 502.
            H3Step::RespondData(second_chunk),
            H3Step::StallFor(Duration::from_millis(100)),
        ],
        &[("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", LIMIT_ENV)],
    )
    .await;

    let resp = raw_h2c_request(
        &harness.proxy_url("/api/big-range"),
        "GET",
        // No explicit Host (see the trailers test): the URI sets `:authority`.
        &[("accept-encoding", "gzip"), ("range", "bytes=0-")],
    )
    .await
    .unwrap_or_else(|e| {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!("raw h2c request failed: {e}\n--- logs ---\n{logs}");
    });

    let logs = harness.captured_combined().unwrap_or_default();
    // The KEY assertion: the client sees 206 (streaming started), NOT a buffered
    // 502 ResponseBodyTooLarge. Pre-fix the H3 buffered drain produced the 502.
    assert_eq!(
        resp.status, 206,
        "large H3-backend range response must STREAM (status 206) instead of being \
         converted into a buffered 502; got {} headers={:?} body_error={:?}\n--- logs ---\n{logs}",
        resp.status, resp.headers, resp.body_error
    );
    // The body is bounded by the incremental size limit (the stream is cut once
    // it would exceed the cap), so the client received at most ~`limit` bytes
    // and the stream ended with an error rather than a clean END_STREAM.
    assert!(
        resp.body.len() <= LIMIT,
        "streamed body must be bounded by the incremental size limit ({LIMIT}); got {}",
        resp.body.len()
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received.iter().any(|r| r.method == "GET"),
        "H3 backend must have received the GET; recorded: {received:#?}"
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Native H3 gRPC dispatch (`dispatch_grpc_native_h3`).
//
// A gRPC request received over the H3 frontend, whose concrete backend is
// proven H3-capable, is streamed directly over the native QUIC backend pool —
// NOT the H2-only gRPC pool. Because the scripted H3 backend speaks only QUIC
// (no h2/h2c listener of its own), a successful gRPC round-trip PROVES native
// H3 dispatch: the cross-protocol H2 gRPC bridge could never reach it. Each
// test additionally asserts the H3 backend actually recorded the proxied gRPC
// POST.
// ════════════════════════════════════════════════════════════════════════════

/// Length-prefixed gRPC message frame: `[compressed:1][len:u32 BE][payload]`.
fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0u8); // not compressed
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Send a unary gRPC POST over the H3 frontend (`content-type: application/grpc`)
/// and return the buffered response (status + headers + body + trailers).
async fn h3_grpc_post(
    harness: &GatewayHarness,
    path: &str,
    request_frame: Vec<u8>,
) -> Result<crate::scaffolding::clients::Http3Response, Box<dyn std::error::Error + Send + Sync>> {
    h3_grpc_post_with_headers(harness, path, request_frame, &[]).await
}

async fn h3_grpc_post_with_headers(
    harness: &GatewayHarness,
    path: &str,
    request_frame: Vec<u8>,
    extra_headers: &[(&str, &str)],
) -> Result<crate::scaffolding::clients::Http3Response, Box<dyn std::error::Error + Send + Sync>> {
    let client = Http3Client::insecure()?;
    let https_port = harness_proxy_https_port(harness)?;
    let url = format!("https://127.0.0.1:{https_port}{path}");
    let mut opts = crate::scaffolding::clients::GetOptions::default()
        .method(http::Method::POST)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(bytes::Bytes::from(request_frame));
    for (name, value) in extra_headers {
        opts = opts.header(*name, *value);
    }
    client.get_with_options(&url, opts).await
}

/// Build the colocated TCP+TLS (h2 ALPN) capability-probe backend used by the
/// native-H3 gRPC tests so the capability registry can classify the target as
/// H3-capable before traffic. The real gRPC request lands on the H3 backend.
fn spawn_grpc_probe_tcp_backend(
    listener: tokio::net::TcpListener,
    cert: String,
    key: String,
) -> crate::scaffolding::backends::ScriptedTlsBackend {
    ScriptedTlsBackend::builder(
        listener,
        TlsConfig::new(cert, key).with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls probe backend")
}

// ────────────────────────────────────────────────────────────────────────────
// Unary gRPC over native H3: body framing + `grpc-status`/`grpc-message`
// trailers must be preserved end to end.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_unary_preserves_body_and_trailers() {
    let ca = TestCa::new("phase-h3-grpc-unary").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend =
        spawn_grpc_probe_tcp_backend(tcp_res.into_listener(), cert.clone(), key.clone());

    let reply_frame = grpc_frame(b"pong-from-h3-grpc");

    // The script is consumed once per QUIC connection; the capability probe and
    // the real request each get a fresh copy. Each serves a gRPC unary response:
    // HEADERS(200, application/grpc) -> DATA(one framed message) -> terminal
    // TRAILERS(grpc-status: 0, grpc-message: OK).
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "application/grpc".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from(reply_frame.clone())))
        .step(H3Step::RespondTrailers(vec![
            ("grpc-status", "0".to_string()),
            ("grpc-message", "OK".to_string()),
        ]))
        // Keep the connection open after the trailers + FIN so the gateway reads
        // the complete trailered response before the script-end connection drop
        // (see `H3Step::RespondTrailers`). CI can schedule the H3 poll after a
        // short 100ms grace window under shard load.
        .step(H3Step::StallFor(Duration::from_secs(1)))
        .spawn()
        .expect("spawn h3 backend");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, false, Some(1)).await;

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the gRPC request uses the native H3 backend path; entry: {entry:#?}"
    );

    let resp = match h3_grpc_post(&harness, "/api/echo.Echo/Unary", grpc_frame(b"ping")).await {
        Ok(resp) => resp,
        Err(e) => {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("native H3 gRPC unary request failed: {e}\n--- logs ---\n{logs}");
        }
    };

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "gRPC over native H3 must return HTTP 200; got {}\n--- logs ---\n{logs}",
        resp.status
    );
    assert_eq!(
        resp.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc"),
        "content-type must be preserved as application/grpc; headers: {:#?}",
        resp.headers
    );
    assert_eq!(
        resp.grpc_status(),
        Some(0),
        "grpc-status trailer must be forwarded; trailers: {:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.grpc_message().as_deref(),
        Some("OK"),
        "grpc-message trailer must be forwarded; trailers: {:#?}",
        resp.trailers
    );
    assert_eq!(
        resp.body_bytes.as_ref(),
        reply_frame.as_slice(),
        "gRPC response body frame must be forwarded byte-for-byte"
    );

    // Proves native H3 dispatch: the H3-only backend recorded the proxied gRPC
    // POST. The H2 gRPC bridge could never have reached this QUIC-only backend.
    let received = h3_backend.received_requests().await;
    assert!(
        received
            .iter()
            .any(|r| r.method == "POST" && r.path.ends_with("/echo.Echo/Unary")),
        "H3 backend must have received the proxied gRPC POST (native H3 dispatch); \
         recorded: {received:#?}\n--- logs ---\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #3283 — FULL BIDIRECTIONAL streaming over a native H3 backend.
//
// The scripted H3 backend reads ONE request message and answers immediately,
// without waiting for request EOF. The client never half-closes until it has
// the complete response. Before the duplex relay this deadlocked: the gateway
// drained the client request stream and FINished the backend send side before
// it ever read response headers, so neither side could make progress.
//
// A successful round-trip additionally PROVES native H3 dispatch — the scripted
// backend speaks only QUIC, so the cross-protocol H2 gRPC bridge could never
// reach it.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_bidi_server_responds_before_client_half_close() {
    let ca = TestCa::new("phase-h3-grpc-bidi").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;
    let _tcp_backend =
        spawn_grpc_probe_tcp_backend(tcp_res.into_listener(), cert.clone(), key.clone());

    let reply_frame = grpc_frame(b"bidi-early-reply");
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        // Consume the first client message, then answer while the request
        // direction is still open — the defining bidi shape.
        .step(H3Step::ReadRequestData)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "application/grpc".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from(reply_frame.clone())))
        .step(H3Step::RespondTrailers(vec![
            ("grpc-status", "0".to_string()),
            ("grpc-message", "OK".to_string()),
        ]))
        .step(H3Step::StallFor(Duration::from_secs(1)))
        .spawn()
        .expect("spawn h3 backend");

    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, false, Some(1)).await;
    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported so the gRPC request uses the native H3 backend path; \
         entry: {entry:#?}"
    );

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/echo.Echo/Bidi");
    let mut stream = client
        .open_grpc_stream(&url)
        .await
        .expect("open native H3 gRPC stream");

    // Send one request message and DELIBERATELY do not finish: the request
    // stream stays open, exactly like a bidi client awaiting the server's reply.
    stream
        .send_message(b"bidi-hello")
        .await
        .expect("send request message");

    // On the old drain-then-read relay this block never completes.
    let (status, body, trailers) = tokio::time::timeout(Duration::from_secs(15), async {
        let (status, _headers) = stream.recv_response().await.expect("recv response");
        let (body, trailers) = stream
            .recv_body_and_trailers()
            .await
            .expect("recv body + trailers");
        (status, body, trailers)
    })
    .await
    .unwrap_or_else(|_| {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "native H3 gRPC backend must respond BEFORE the client half-closes\n\
             --- logs ---\n{logs}"
        )
    });

    assert_eq!(status.as_u16(), 200);
    assert_eq!(
        body.as_ref(),
        reply_frame.as_slice(),
        "the server-streamed message must reach the client before half-close"
    );
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0"),
        "terminal grpc-status must be forwarded on the duplex relay; \
         trailers: {trailers:#?}"
    );

    // The reply followed observed request DATA, so the request direction really
    // did flow to an H3-only backend before EOF — not merely request headers.
    let received = h3_backend.received_requests().await;
    let logs = harness.captured_combined().unwrap_or_default();
    assert!(
        received.iter().any(|r| r.method == "POST"
            && r.path.ends_with("/echo.Echo/Bidi")
            && r.body == grpc_frame(b"bidi-hello")),
        "the H3-only backend must have received the pre-half-close request \
         message; recorded: {received:#?}\n--- logs ---\n{logs}"
    );

    // Best effort: once the RPC completed the gateway STOP_SENDINGs the request
    // upload, so a late `finish()` may legitimately see a closed stream.
    let _ = stream.finish().await;
}

async fn assert_h3_native_grpc_trailers_only_preserves_terminal_metadata(remove_terminal: bool) {
    let ca = TestCa::new("phase-h3-grpc-trailers-only").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;
    let _tcp_backend =
        spawn_grpc_probe_tcp_backend(tcp_res.into_listener(), cert.clone(), key.clone());

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeadersEndStream(vec![
            (":status", "200".to_string()),
            ("content-type", "application/grpc".to_string()),
            ("grpc-status", "7".to_string()),
            ("grpc-message", "permission denied".to_string()),
            ("grpc-status-details-bin", "AQID".to_string()),
        ]))
        .step(H3Step::StallFor(Duration::from_secs(1)))
        .spawn()
        .expect("spawn h3 backend");

    let config = file_mode_yaml_for_h3_with_terminal_security(backend_port, remove_terminal);
    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(config, false, Some(1)).await;
    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected native H3 dispatch; entry: {entry:#?}"
    );

    let resp = match h3_grpc_post_with_headers(
        &harness,
        "/api/echo.Echo/Denied",
        grpc_frame(b"ping"),
        &[("x-api-key", "native-h3-chargeback-key-99887766")],
    )
    .await
    {
        Ok(resp) => resp,
        Err(error) => {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("native H3 Trailers-Only request failed: {error}\n--- logs ---\n{logs}");
        }
    };
    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "unexpected status; logs:\n{logs}"
    );
    assert!(
        resp.body_bytes.is_empty(),
        "Trailers-Only body must be empty"
    );
    assert_eq!(
        resp.headers
            .get("x-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("gateway-enforced")
    );
    assert!(
        resp.headers.get("grpc-status").is_none(),
        "native H3 relays terminal metadata on the trailer channel"
    );
    assert_eq!(
        resp.grpc_status(),
        Some(7),
        "trailers: {:#?}",
        resp.trailers
    );
    assert_eq!(resp.grpc_message().as_deref(), Some("permission denied"));
    assert_eq!(
        resp.trailers
            .as_ref()
            .and_then(|trailers| trailers.get("grpc-status-details-bin"))
            .and_then(|value| value.to_str().ok()),
        Some("AQID")
    );

    let logs = harness
        .wait_for_log_contains(
            |logs| {
                logs.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                        entry["proxy_id"] == "scripted-h3" && entry["grpc_status"] == 7
                    })
                })
            },
            Duration::from_secs(5),
        )
        .await;
    let access_logs: Vec<Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == "scripted-h3")
        .collect();
    assert_eq!(
        access_logs.len(),
        1,
        "native H3 errors_only must emit the status-7 terminal failure; logs:\n{logs}"
    );
    assert_eq!(access_logs[0]["response_status_code"], 200);
    assert_eq!(access_logs[0]["grpc_status"], 7);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let charges = loop {
        let charges = harness
            .get_admin_json("/charges?format=json")
            .await
            .expect("fetch native H3 chargeback JSON");
        if charges["consumers"]["native-h3-chargeback-user"]["proxies"]["scripted-h3"]["by_status"]
            ["403"]["calls"]
            .as_u64()
            == Some(1)
        {
            break charges;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "native H3 chargeback did not settle: {charges:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let by_status =
        &charges["consumers"]["native-h3-chargeback-user"]["proxies"]["scripted-h3"]["by_status"];
    let denied_charge = by_status["403"]["charges"]
        .as_f64()
        .expect("status 403 charge");
    assert!((denied_charge - 0.007).abs() < 1e-12);
    assert!(
        by_status.get("200").is_none(),
        "terminal gRPC status 7 must not be billed as HTTP 200: {charges:#?}"
    );

    let received = h3_backend.received_requests().await;
    assert!(
        received
            .iter()
            .any(|request| request.method == "POST" && request.path.ends_with("/echo.Echo/Denied")),
        "H3-only backend must receive the proxied request; received: {received:#?}\nlogs:\n{logs}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_trailers_only_resists_hostile_terminal_set() {
    assert_h3_native_grpc_trailers_only_preserves_terminal_metadata(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_trailers_only_resists_terminal_removal() {
    assert_h3_native_grpc_trailers_only_preserves_terminal_metadata(true).await;
}

// ────────────────────────────────────────────────────────────────────────────
// Server-streaming gRPC over native H3: every DATA frame is relayed in order
// and the terminal `grpc-status` trailer is preserved.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_server_streaming_preserves_frames_and_trailers() {
    let ca = TestCa::new("phase-h3-grpc-stream").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend =
        spawn_grpc_probe_tcp_backend(tcp_res.into_listener(), cert.clone(), key.clone());

    let frame_a = grpc_frame(b"stream-msg-1");
    let frame_b = grpc_frame(b"stream-msg-2");
    let frame_c = grpc_frame(b"stream-msg-3");
    let mut expected_body = Vec::new();
    expected_body.extend_from_slice(&frame_a);
    expected_body.extend_from_slice(&frame_b);
    expected_body.extend_from_slice(&frame_c);

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "application/grpc".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from(frame_a.clone())))
        .step(H3Step::RespondData(bytes::Bytes::from(frame_b.clone())))
        .step(H3Step::RespondData(bytes::Bytes::from(frame_c.clone())))
        .step(H3Step::RespondTrailers(vec![(
            "grpc-status",
            "0".to_string(),
        )]))
        // Keep the connection open after the trailers + FIN so the gateway reads
        // the complete trailered response before the script-end connection drop
        // (see `H3Step::RespondTrailers`). CI can schedule the H3 poll after a
        // short 100ms grace window under shard load.
        .step(H3Step::StallFor(Duration::from_secs(1)))
        .spawn()
        .expect("spawn h3 backend");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, false, Some(1)).await;

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported for native H3 gRPC server-streaming; entry: {entry:#?}"
    );

    let resp = match h3_grpc_post(&harness, "/api/echo.Echo/ServerStream", grpc_frame(b"go")).await
    {
        Ok(resp) => resp,
        Err(e) => {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("native H3 gRPC server-streaming request failed: {e}\n--- logs ---\n{logs}");
        }
    };

    let logs = harness.captured_combined().unwrap_or_default();
    let received = h3_backend.received_requests().await;
    let backend_errors = h3_backend.step_errors().await;
    assert_eq!(resp.status.as_u16(), 200, "status; --- logs ---\n{logs}");
    assert_eq!(
        resp.trailer("grpc-status"),
        Some("0"),
        "grpc-status trailer must be forwarded after the streamed frames; \
         headers: {:#?}\ntrailers: {:#?}\nbackend requests: {received:#?}\n\
         backend errors: {backend_errors:#?}\n--- logs ---\n{logs}",
        resp.headers,
        resp.trailers
    );
    assert_eq!(
        resp.body_bytes.as_ref(),
        expected_body.as_slice(),
        "all server-streaming gRPC frames must be relayed in order, byte-for-byte"
    );

    assert!(
        received
            .iter()
            .any(|r| r.method == "POST" && r.path.ends_with("/echo.Echo/ServerStream")),
        "H3 backend must have received the proxied gRPC POST (native H3 dispatch); \
         recorded: {received:#?}\n--- logs ---\n{logs}"
    );
}

/// Native-H3 gRPC config carrying a `response_transformer`, which declares
/// `ResponseTrailerPolicy::Unbounded` — its `after_proxy` also applies
/// `mesh_route_dispatch` route overrides whose field names do not exist until
/// the request runs, so the governed set is not enumerable at config time.
fn file_mode_yaml_for_h3_grpc_with_response_transformer(port: u16) -> String {
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [{"plugin_config_id": "h3-grpc-response-transformer"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "h3-grpc-response-transformer",
            "plugin_name": "response_transformer",
            "scope": "proxy",
            "proxy_id": "scripted-h3",
            "enabled": true,
            "config": {
                "rules": [{
                    "target": "header",
                    "operation": "remove",
                    "key": "x-internal-debug",
                }],
            },
        }],
    });
    serde_yaml::to_string(&config).expect("yaml serialize")
}

// ────────────────────────────────────────────────────────────────────────────
// GHSA-r78v-rc86-6r86 — native H3 gRPC streaming.
//
// The advisory's reproduction: `response_transformer` removes
// `x-internal-debug`, the backend sends that field ONLY in the terminal
// metadata, and the streaming path runs `after_proxy` on the initial headers
// alone. Before the fix the trailer sailed straight past the operator's rule.
//
// Both halves are asserted here, because a fix that simply dropped the whole
// trailer section would be worse than the bug: the RESERVED terminal fields
// (`grpc-status` / `grpc-message` / `grpc-status-details-bin`) must survive so
// the client still learns the RPC outcome.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_native_grpc_streaming_governs_application_metadata_only() {
    let ca = TestCa::new("phase-h3-grpc-trailer-policy").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend =
        spawn_grpc_probe_tcp_backend(tcp_res.into_listener(), cert.clone(), key.clone());

    let frame = grpc_frame(b"stream-msg-1");

    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-type", "application/grpc".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from(frame.clone())))
        .step(H3Step::RespondTrailers(vec![
            ("grpc-status", "9".to_string()),
            ("grpc-message", "FAILED_PRECONDITION".to_string()),
            ("grpc-status-details-bin", "AQID".to_string()),
            // Trailer-ONLY application metadata: the removal rule is a no-op on
            // the initial header map, so only the trailer boundary can bind it.
            ("x-internal-debug", "backend-trace-9f2a".to_string()),
            ("x-tenant-shard", "eu-3".to_string()),
        ]))
        .step(H3Step::StallFor(Duration::from_secs(1)))
        .spawn()
        .expect("spawn h3 backend");

    let (harness, _ca_pem, _https_port) = spawn_h3_harness_with_explicit_https_port_and_config(
        file_mode_yaml_for_h3_grpc_with_response_transformer(backend_port),
        false,
        Some(1),
    )
    .await;

    let entry = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("fetch capability entry")
        .expect("registry populated within timeout");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "expected h3=supported for the native H3 gRPC trailer-policy case; entry: {entry:#?}"
    );

    let resp = match h3_grpc_post(&harness, "/api/echo.Echo/ServerStream", grpc_frame(b"go")).await
    {
        Ok(resp) => resp,
        Err(e) => {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("native H3 gRPC trailer-policy request failed: {e}\n--- logs ---\n{logs}");
        }
    };

    let logs = harness.captured_combined().unwrap_or_default();
    let backend_errors = h3_backend.step_errors().await;
    assert_eq!(resp.status.as_u16(), 200, "status; --- logs ---\n{logs}");
    assert_eq!(
        resp.body_bytes.as_ref(),
        frame.as_slice(),
        "the streamed gRPC frame must still be relayed byte-for-byte"
    );

    // Reserved terminal metadata survives: generic header policy must never
    // corrupt or suppress a valid RPC outcome.
    assert_eq!(
        resp.trailer("grpc-status"),
        Some("9"),
        "grpc-status must survive response-header governance; trailers: {:#?}\n\
         backend errors: {backend_errors:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailer("grpc-message"),
        Some("FAILED_PRECONDITION"),
        "grpc-message must survive; trailers: {:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailer("grpc-status-details-bin"),
        Some("AQID"),
        "grpc-status-details-bin must survive; trailers: {:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );

    // Application metadata does NOT: `response_transformer` is unbounded, so the
    // non-reserved terminal fields fail closed.
    assert_eq!(
        resp.trailer("x-internal-debug"),
        None,
        "trailer-only gRPC application metadata must not bypass the \
         response_transformer header policy; trailers: {:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailer("x-tenant-shard"),
        None,
        "every non-reserved gRPC trailer field must fail closed under an \
         unbounded policy; trailers: {:#?}\n--- logs ---\n{logs}",
        resp.trailers
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2939 — plain native-H3 streaming mid-body non-graceful abort
// downgrades capability so the next request bridges to TCP instead of
// repeating the truncation.
//
// Fault injection uses `CloseConnectionWithCode(0x10c)` (H3_REQUEST_CANCELLED)
// after a partial body rather than `SendStreamReset`. On Linux the scripted
// backend's end-of-script drop can race ahead of RESET_STREAM and surface as
// `ApplicationClose: H3_NO_ERROR` at `recv_data`; that trips
// `is_h3_graceful_close` and correctly suppresses the downgrade — so a
// SendStreamReset-only fixture can falsely fail this assertion even when
// production behavior is right. The scaffolding still holds the connection
// open after `SendStreamReset` to shrink that race for other tests; this
// case uses the explicit non-graceful close that
// `h3_frontend_to_h3_backend_failure_downgrades_from_server_path` and
// `retry_attempts_within_same_request_stay_on_h3_pool` already rely on.
// The companion `h3_frontend_mid_body_graceful_goaway_keeps_capability_supported`
// pins the negative side of the same guard.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_frontend_mid_body_stream_reset_downgrades_and_bridges() {
    let ca = TestCa::new("h3-midbody-downgrade").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let tcp_backend = spawn_h2_bridge_backend(tcp_res.into_listener(), &cert, &key, b"bridged");

    let prefix = bytes::Bytes::from_static(b"partial-");
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", "64".to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(prefix))
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .step(H3Step::CloseConnectionWithCode(0x10c))
        .spawn()
        .expect("spawn h3");

    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("supported"),
        "precondition: h3=supported; entry: {pre:#?}"
    );

    let _first = h3_get(&harness, "/api/midbody").await;

    let downgraded = wait_for_h3_class(&harness, "unsupported", Duration::from_secs(10))
        .await
        .expect("capability lookup");
    if downgraded.is_none() {
        let logs = harness.captured_combined().unwrap_or_default();
        panic!(
            "mid-body non-graceful H3 abort on the plain streaming path must \
             mark h3=unsupported; entry: {:?}\n--- logs ---\n{logs}",
            fetch_capability_entry(&harness).await
        );
    }

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/bridged");
    let second = client
        .get(&url)
        .await
        .expect("post-downgrade bridged response");
    assert_eq!(second.status.as_u16(), 200, "body={:?}", second.body_text());
    assert_eq!(second.body_text(), "bridged");

    let h3_paths: Vec<_> = h3_backend
        .received_requests()
        .await
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert!(
        h3_paths.iter().any(|p| p == "/midbody"),
        "first request must have hit the H3 backend; paths={h3_paths:?}"
    );
    assert!(
        !h3_paths.iter().any(|p| p == "/bridged"),
        "second request must not re-dial the H3 backend after downgrade; paths={h3_paths:?}"
    );
    assert!(
        tcp_backend.accepted_connections() >= 1,
        "bridge must have accepted at least one TCP connection"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2939 (negative case) — a graceful `H3_NO_ERROR` / GOAWAY teardown
// mid-body still fails the request but must NEVER downgrade H3 capability.
// The raw stream classifier maps that teardown to `ConnectionClosed`, which is
// inside `is_h3_transport_error_class`, so only the explicit
// `is_h3_graceful_close` exclusion keeps the classification intact.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_frontend_mid_body_graceful_goaway_keeps_capability_supported() {
    let ca = TestCa::new("h3-midbody-goaway-keep").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .repeat_each_connection()
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    // Declares 64 bytes, sends 8, then tears the connection down gracefully —
    // an incomplete body, so the streaming recovery gate cannot treat it as a
    // success, and the downgrade guard is the only thing under test.
    let _h3_backend =
        ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", "64".to_string()),
                ("content-type", "text/plain".to_string()),
            ]))
            .step(H3Step::RespondData(bytes::Bytes::from_static(b"partial-")))
            .step(H3Step::StallFor(Duration::from_millis(50)))
            .step(H3Step::SendGoaway(0))
            .spawn()
            .expect("spawn h3");

    let (harness, _ca_pem, _https_port) =
        spawn_h3_harness_with_explicit_https_port(backend_port, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(
        pre["plain_http"]["h3"].as_str(),
        Some("supported"),
        "precondition: h3=supported; entry: {pre:#?}"
    );

    let _first = h3_get(&harness, "/api/goaway").await;

    // Give any (incorrect) downgrade time to land before asserting it did not.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let post = fetch_capability_entry(&harness)
        .await
        .expect("post-entry")
        .expect("registry entry still present");
    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        post["plain_http"]["h3"].as_str(),
        Some("supported"),
        "a graceful mid-body teardown must not downgrade H3 capability; \
         entry: {post:#?}\n--- gateway logs ---\n{logs}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2937 — H3 frontend buffered retry recomputes native-H3 eligibility
// when LB rotation moves onto an H2-only target.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_frontend_retry_rotation_bridges_to_h2_only_target() {
    let ca = TestCa::new("h3-retry-mixed-cap").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_a, udp_a) = reserve_colocated_tcp_udp().await.expect("target A ports");
    let target_a_port = tcp_a.port;
    let _tcp_a = spawn_h2_bridge_backend(tcp_a.into_listener(), &cert, &key, b"ok");

    let h3_a_tls = H3TlsConfig::new(cert.clone(), key.clone());
    let h3_a = ScriptedH3Backend::builder(udp_a.into_socket(), h3_a_tls)
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "503".to_string()),
            ("content-length", "5".to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(bytes::Bytes::from_static(b"retry")))
        .step(H3Step::StallFor(Duration::from_millis(50)))
        .spawn()
        .expect("spawn A h3");

    let tcp_b = reserve_port().await.expect("target B port");
    let target_b_port = tcp_b.port;
    let tcp_b_backend = spawn_h2_bridge_backend(tcp_b.into_listener(), &cert, &key, b"from-b!");

    let yaml = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-retry-mixed",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": target_a_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 1500,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "upstream_id": "mixed-h3-upstream",
            "retry": {
                "max_retries": 1,
                "retryable_status_codes": [503],
                "retryable_methods": ["GET"],
            },
        }],
        "consumers": [],
        "upstreams": [{
            "id": "mixed-h3-upstream",
            "name": "mixed-h3-upstream",
            "algorithm": "round_robin",
            "targets": [
                { "host": "127.0.0.1", "port": target_a_port, "weight": 1 },
                { "host": "127.0.0.1", "port": target_b_port, "weight": 1 },
            ],
        }],
        "plugin_configs": [],
    });
    let yaml = serde_yaml::to_string(&yaml).expect("yaml");

    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        if let Ok(body) = harness.get_admin_json("/backend-capabilities").await {
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            let mut a_ok = false;
            let mut b_not = false;
            for e in &entries {
                let port: u16 = e["key"]
                    .as_str()
                    .unwrap_or("")
                    .split('|')
                    .nth(2)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let h3 = e["plain_http"]["h3"].as_str();
                if port == target_a_port && h3 == Some("supported") {
                    a_ok = true;
                }
                if port == target_b_port && matches!(h3, Some("unsupported") | Some("unknown")) {
                    b_not = true;
                }
            }
            if a_ok && b_not {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        ready,
        "warmup must classify A=h3-supported and B=h3-(unsupported|unknown) before the request"
    );

    let b_baseline = tcp_b_backend.received_streams().await.len();
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/mixed");
    let resp = client.get(&url).await.expect("mixed-capability response");
    let logs = harness.captured_combined().unwrap_or_default();

    assert_eq!(
        resp.status.as_u16(),
        200,
        "rotation onto H2-only B must bridge and return 200; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "from-b!");
    let b_streams = tcp_b_backend.received_streams().await;
    assert!(
        b_streams[b_baseline..]
            .iter()
            .any(|stream| stream.path == "/mixed"),
        "retry must have reached H2 target B; baseline={b_baseline} streams={b_streams:?}"
    );
    let a_paths: Vec<_> = h3_a
        .received_requests()
        .await
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert!(
        a_paths.iter().any(|p| p == "/mixed"),
        "first attempt must have hit H3 target A; paths={a_paths:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Issue #2941 — auth/logging-only plugins must not drop buffered H3 trailers.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_buffered_auth_logging_plugins_preserve_backend_trailers() {
    let ca = TestCa::new("h3-buffered-trailers-auth").expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let _tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .repeat_each_connection()
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let body = bytes::Bytes::from_static(b"trailer-body");
    let _h3_backend =
        ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-length", body.len().to_string()),
                ("content-type", "text/plain".to_string()),
            ]))
            .step(H3Step::RespondData(body.clone()))
            .step(H3Step::RespondTrailers(vec![
                ("x-backend-finished", "true".to_string()),
                ("x-request-id", "trail-auth-1".to_string()),
            ]))
            .step(H3Step::StallFor(Duration::from_millis(100)))
            .spawn()
            .expect("spawn h3");

    let yaml = json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
            "listen_path": "/api",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "response_body_mode": "buffer",
            "auth_mode": "single",
            "plugins": [
                {"plugin_config_id": "trail-key-auth"},
                {"plugin_config_id": "trail-stdout-logging"},
            ],
        }],
        "consumers": [{
            "id": "trail-consumer",
            "username": "trail-user",
            "credentials": {
                "keyauth": [{"key": "trail-key-11223344"}]
            }
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "trail-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "scripted-h3",
                "enabled": true,
                "config": {"key_location": "header:x-api-key"},
            },
            {
                "id": "trail-stdout-logging",
                "plugin_name": "stdout_logging",
                "scope": "proxy",
                "proxy_id": "scripted-h3",
                "enabled": true,
                "config": {},
            },
        ],
    });
    let yaml = serde_yaml::to_string(&yaml).expect("yaml");

    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(pre["plain_http"]["h3"].as_str(), Some("supported"));

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(
            &url,
            GetOptions::default().header("x-api-key", "trail-key-11223344"),
        )
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 buffered trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "buffered auth/logging path must succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.trailer("x-backend-finished"),
        Some("true"),
        "auth/logging-only plugins must preserve backend trailers on the buffered H3 path; \
         trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(resp.trailer("x-request-id"), Some("trail-auth-1"));
}

// ────────────────────────────────────────────────────────────────────────────
// A response-header policy binds the TRAILER section too. `after_proxy` only
// ever sees the initial header map, so a backend trailer repeating a governed
// field name would otherwise reintroduce exactly what the policy removed —
// while ungoverned trailer fields must still reach the client untouched.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_buffered_security_headers_policy_strips_only_governed_backend_trailers() {
    let (harness, https_port, _keep) =
        spawn_h3_trailer_policy_harness("h3-buffered-trailers-policy", |backend_port| {
            json!({
                "version": "1",
                "proxies": [{
                    "id": "scripted-h3",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "127.0.0.1",
                    "backend_port": backend_port,
                    "strip_listen_path": true,
                    "backend_connect_timeout_ms": 2000,
                    "backend_read_timeout_ms": 5000,
                    "backend_write_timeout_ms": 5000,
                    "backend_tls_verify_server_cert": false,
                    "response_body_mode": "buffer",
                    "plugins": [{"plugin_config_id": "trail-security-headers"}],
                }],
                "consumers": [],
                "upstreams": [],
                "plugin_configs": [{
                    "id": "trail-security-headers",
                    "plugin_name": "security_headers",
                    "scope": "proxy",
                    "proxy_id": "scripted-h3",
                    "enabled": true,
                    // The backend never sends `x-powered-by` as a HEADER, so
                    // this removal is a no-op on the initial map. Only the
                    // config-time policy declaration can bind the trailer copy.
                    "config": {"remove": ["x-powered-by"]},
                }],
            })
        })
        .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(&url, GetOptions::default())
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 buffered trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "buffered security_headers path must succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.trailer("x-powered-by"),
        None,
        "a backend trailer must not reintroduce a field the response header \
         policy removes; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailer("x-backend-finished"),
        Some("true"),
        "ungoverned backend trailers must survive a response header policy; \
         trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
}

// A plugin whose governed field set is not enumerable at config time fails
// closed: `response_transformer` also applies per-request route overrides
// published by `mesh_route_dispatch`, so the whole trailer section is dropped
// rather than reconciled field by field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_buffered_unbounded_response_policy_drops_backend_trailers() {
    let (harness, https_port, _keep) =
        spawn_h3_trailer_policy_harness("h3-buffered-trailers-unbounded", |backend_port| {
            json!({
                "version": "1",
                "proxies": [{
                    "id": "scripted-h3",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "127.0.0.1",
                    "backend_port": backend_port,
                    "strip_listen_path": true,
                    "backend_connect_timeout_ms": 2000,
                    "backend_read_timeout_ms": 5000,
                    "backend_write_timeout_ms": 5000,
                    "backend_tls_verify_server_cert": false,
                    "response_body_mode": "buffer",
                    "plugins": [{"plugin_config_id": "trail-response-transformer"}],
                }],
                "consumers": [],
                "upstreams": [],
                "plugin_configs": [{
                    "id": "trail-response-transformer",
                    "plugin_name": "response_transformer",
                    "scope": "proxy",
                    "proxy_id": "scripted-h3",
                    "enabled": true,
                    "config": {
                        "rules": [{
                            "target": "header",
                            "operation": "add",
                            "key": "x-gateway-note",
                            "value": "transformed",
                        }],
                    },
                }],
            })
        })
        .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(&url, GetOptions::default())
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 buffered trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "buffered response_transformer path must succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.headers
            .get("x-gateway-note")
            .and_then(|value| value.to_str().ok()),
        Some("transformed")
    );
    assert_eq!(
        resp.trailer("x-backend-finished"),
        None,
        "a non-enumerable response header policy must fail closed on the trailer \
         section; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(resp.trailer("x-powered-by"), None);
}

/// Spawn an H3 harness whose scripted backend answers `/api/trailers` with a
/// buffered body plus two trailer fields — one that a response-header policy
/// may govern (`x-powered-by`) and one that no policy names
/// (`x-backend-finished`).
///
/// Returned as a tuple so the scripted TLS/H3 backends stay alive for the whole
/// test; dropping them would tear the listeners down mid-request.
async fn spawn_h3_trailer_policy_harness(
    ca_name: &str,
    build_config: impl FnOnce(u16) -> serde_json::Value,
) -> (GatewayHarness, u16, (ScriptedTlsBackend, ScriptedH3Backend)) {
    spawn_h3_trailer_policy_harness_with_trailers(
        ca_name,
        &[
            ("x-powered-by", "backend/1.2"),
            ("x-backend-finished", "true"),
        ],
        build_config,
    )
    .await
}

/// [`spawn_h3_trailer_policy_harness`] with a caller-chosen backend trailer
/// section, so a test can prove that a specific field NAME earns no special
/// treatment from the reconciliation.
async fn spawn_h3_trailer_policy_harness_with_trailers(
    ca_name: &str,
    backend_trailers: &[(&'static str, &'static str)],
    build_config: impl FnOnce(u16) -> serde_json::Value,
) -> (GatewayHarness, u16, (ScriptedTlsBackend, ScriptedH3Backend)) {
    let ca = TestCa::new(ca_name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");

    let (tcp_res, udp_res) = reserve_colocated_tcp_udp()
        .await
        .expect("colocated tcp/udp");
    let backend_port = tcp_res.port;

    let tcp_backend = ScriptedTlsBackend::builder(
        tcp_res.into_listener(),
        TlsConfig::new(cert.clone(), key.clone())
            .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .repeat_each_connection()
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn tls");

    let body = bytes::Bytes::from_static(b"trailer-body");
    let h3_backend = ScriptedH3Backend::builder(udp_res.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::AcceptStream)
        .step(H3Step::RespondHeaders(vec![
            (":status", "200".to_string()),
            ("content-length", body.len().to_string()),
            ("content-type", "text/plain".to_string()),
        ]))
        .step(H3Step::RespondData(body.clone()))
        .step(H3Step::RespondTrailers(
            backend_trailers
                .iter()
                .map(|(name, value)| (*name, (*value).to_string()))
                .collect(),
        ))
        .step(H3Step::StallFor(Duration::from_millis(100)))
        .spawn()
        .expect("spawn h3");

    let yaml = serde_yaml::to_string(&build_config(backend_port)).expect("yaml");
    let (harness, _ca_pem, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, true, None).await;

    let pre = wait_for_h3_supported_entry(&harness, Duration::from_secs(15))
        .await
        .expect("pre-entry")
        .expect("registry populated");
    assert_eq!(pre["plain_http"]["h3"].as_str(), Some("supported"));

    (harness, https_port, (tcp_backend, h3_backend))
}

// ────────────────────────────────────────────────────────────────────────────
// The same boundary on the STREAMING relays. Here the initial HEADERS frame is
// already on the wire when the backend's trailer section arrives, so the
// reconciliation happens at the trailer frame instead of at response build.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_security_headers_policy_strips_only_governed_backend_trailers() {
    let (harness, https_port, _keep) =
        spawn_h3_trailer_policy_harness("h3-streaming-trailers-policy", |backend_port| {
            json!({
                "version": "1",
                "proxies": [{
                    "id": "scripted-h3",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "127.0.0.1",
                    "backend_port": backend_port,
                    "strip_listen_path": true,
                    "backend_connect_timeout_ms": 2000,
                    "backend_read_timeout_ms": 5000,
                    "backend_write_timeout_ms": 5000,
                    "backend_tls_verify_server_cert": false,
                    "response_body_mode": "stream",
                    "plugins": [{"plugin_config_id": "trail-security-headers"}],
                }],
                "consumers": [],
                "upstreams": [],
                "plugin_configs": [{
                    "id": "trail-security-headers",
                    "plugin_name": "security_headers",
                    "scope": "proxy",
                    "proxy_id": "scripted-h3",
                    "enabled": true,
                    // Removal is a no-op on the initial header map; only the
                    // config-time declaration can bind the trailer copy, which
                    // arrives long after the HEADERS frame was committed.
                    "config": {"remove": ["x-powered-by"]},
                }],
            })
        })
        .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(&url, GetOptions::default())
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 streaming trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "streaming security_headers path must succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.trailer("x-powered-by"),
        None,
        "a streamed backend trailer must not reintroduce a field the response \
         header policy removes; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(
        resp.trailer("x-backend-finished"),
        Some("true"),
        "ungoverned backend trailers must survive on the streaming relay; \
         trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
}

// The fail-closed arm applies to the streaming relay too: a chain whose
// governed field set is not enumerable at config time drops the whole trailer
// section rather than guessing which names the route overrides touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_unbounded_response_policy_drops_backend_trailers() {
    let (harness, https_port, _keep) =
        spawn_h3_trailer_policy_harness("h3-streaming-trailers-unbounded", |backend_port| {
            json!({
                "version": "1",
                "proxies": [{
                    "id": "scripted-h3",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "127.0.0.1",
                    "backend_port": backend_port,
                    "strip_listen_path": true,
                    "backend_connect_timeout_ms": 2000,
                    "backend_read_timeout_ms": 5000,
                    "backend_write_timeout_ms": 5000,
                    "backend_tls_verify_server_cert": false,
                    "response_body_mode": "stream",
                    "plugins": [{"plugin_config_id": "trail-response-transformer"}],
                }],
                "consumers": [],
                "upstreams": [],
                "plugin_configs": [{
                    "id": "trail-response-transformer",
                    "plugin_name": "response_transformer",
                    "scope": "proxy",
                    "proxy_id": "scripted-h3",
                    "enabled": true,
                    "config": {
                        "rules": [{
                            "target": "header",
                            "operation": "add",
                            "key": "x-gateway-note",
                            "value": "transformed",
                        }],
                    },
                }],
            })
        })
        .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(&url, GetOptions::default())
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 streaming trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "streaming response_transformer path must succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.headers
            .get("x-gateway-note")
            .and_then(|value| value.to_str().ok()),
        Some("transformed")
    );
    assert_eq!(
        resp.trailer("x-backend-finished"),
        None,
        "a non-enumerable response header policy must fail closed on the \
         streamed trailer section; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(resp.trailer("x-powered-by"), None);
}

// A `grpc-*` trailer NAME earns no exemption on a PLAIN response. Reserved-field
// handling is selected structurally from the dispatch the gateway committed to,
// never from the trailer's own name, and this proxy is an ordinary HTTP backend
// that merely happens to name its trailer `grpc-status`. Without that rule the
// one word would carry it past a fail-closed response-header policy. The mirror
// case — the SAME names surviving on a real native gRPC dispatch — is
// `h3_native_grpc_streaming_governs_application_metadata_only` below.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_grpc_named_trailer_from_a_plain_backend_is_not_exempt() {
    let (harness, https_port, _keep) = spawn_h3_trailer_policy_harness_with_trailers(
        "h3-streaming-trailers-grpc-name",
        &[
            ("grpc-status", "0"),
            ("grpc-message", "smuggled"),
            ("x-backend-finished", "true"),
        ],
        |backend_port| {
            json!({
                "version": "1",
                "proxies": [{
                    "id": "scripted-h3",
                    "listen_path": "/api",
                    "backend_scheme": "https",
                    "backend_host": "127.0.0.1",
                    "backend_port": backend_port,
                    "strip_listen_path": true,
                    "backend_connect_timeout_ms": 2000,
                    "backend_read_timeout_ms": 5000,
                    "backend_write_timeout_ms": 5000,
                    "backend_tls_verify_server_cert": false,
                    "response_body_mode": "stream",
                    "plugins": [{"plugin_config_id": "trail-response-transformer"}],
                }],
                "consumers": [],
                "upstreams": [],
                "plugin_configs": [{
                    "id": "trail-response-transformer",
                    "plugin_name": "response_transformer",
                    "scope": "proxy",
                    "proxy_id": "scripted-h3",
                    "enabled": true,
                    "config": {
                        "rules": [{
                            "target": "header",
                            "operation": "add",
                            "key": "x-gateway-note",
                            "value": "transformed",
                        }],
                    },
                }],
            })
        },
    )
    .await;

    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/trailers");
    let resp = client
        .get_with_options(&url, GetOptions::default())
        .await
        .unwrap_or_else(|e| {
            let logs = harness.captured_combined().unwrap_or_default();
            panic!("h3 streaming trailer request failed: {e}\n--- logs ---\n{logs}");
        });

    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(
        resp.status.as_u16(),
        200,
        "streaming path must still succeed; body={:?}\n--- logs ---\n{logs}",
        resp.body_text()
    );
    assert_eq!(resp.body_text(), "trailer-body");
    assert_eq!(
        resp.trailer("grpc-status"),
        None,
        "a grpc-named trailer from a plain backend must not bypass the \
         fail-closed response header policy; trailers={:?}\n--- logs ---\n{logs}",
        resp.trailers
    );
    assert_eq!(resp.trailer("grpc-message"), None);
    assert_eq!(resp.trailer("x-backend-finished"), None);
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

fn h3_http_backend_timeout_yaml(port: u16, read_timeout_ms: u64, write_timeout_ms: u64) -> String {
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [{
            "id": "scripted-h3",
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

const H3_UPLOAD_STALL_BYTES: usize = 8 * 1024 * 1024;
const H3_SSE_FIRST_EVENT: &[u8] = b"data: hello\r\n\n";
// Pin the listener before accept so the backend cannot autotune a large receive
// window. The upload remains larger than ordinary sender buffers, guaranteeing
// that a backend which never reads eventually backpressures the upload pump.
const BACKEND_RECEIVE_BUFFER_BYTES: usize = 1024;

// #4055 H3 frontend → HTTP backend that accepts and never reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_backend_write_timeout_maps_to_504() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .receive_buffer_size(BACKEND_RECEIVE_BUFFER_BYTES)
        .step(TcpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let write_timeout_ms: u64 = 800;
    let yaml = h3_http_backend_timeout_yaml(backend_port, 8_000, write_timeout_ms);
    let (harness, _ca, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/twrite");
    let started = Instant::now();
    let result = client
        .post_bytes(&url, Bytes::from(vec![b'x'; H3_UPLOAD_STALL_BYTES]))
        .await;
    let elapsed = started.elapsed();
    assert_timeout_envelope(elapsed, write_timeout_ms);
    match result {
        Ok(resp) => {
            assert_eq!(
                resp.status.as_u16(),
                504,
                "H3 write timeout must be 504, got {} body={:?}",
                resp.status.as_u16(),
                resp.body_text()
            );
            let gw = resp
                .headers
                .get("x-gateway-error")
                .and_then(|v| v.to_str().ok());
            assert_eq!(gw, Some("backend_timeout"));
            assert!(
                resp.body_text().contains("Backend timeout"),
                "timeout body={:?}",
                resp.body_text()
            );
        }
        Err(err) => {
            // H3 clients can observe a stream reset (status 0) once headers
            // cannot be committed. Timing + classification still bind.
            let _ = err;
        }
    }

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "H3 write timeout must classify as read_write_timeout; logs:\n{logs}"
    );
}

// #4057 H3 frontend → HTTP SSE stall after the first event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_sse_stall_after_first_event_classifies_read_write_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        // Drain the request before answering. Unlike the H1/H2 arms of this
        // matrix — where the gateway forwards a bodiless GET as a bodiless
        // request — the H3 bridge always hands reqwest a STREAMING request
        // body, so a backend that answers without ever reading is a
        // simultaneous early-response/unread-upload case rather than the plain
        // response stall #4057 is about. `TrickleBody`, used by the
        // progressing-SSE sibling below, consumes the request implicitly for
        // the same reason.
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Type".into(),
            value: "text/event-stream".into(),
        })
        .step(HttpStep::RespondBodyChunk(H3_SSE_FIRST_EVENT.to_vec()))
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let yaml = h3_http_backend_timeout_yaml(backend_port, read_timeout_ms, 5_000);
    let (harness, _ca, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/ssestall");
    let started = Instant::now();
    let resp = client
        .get_with_options(
            &url,
            GetOptions::default().header("accept", "text/event-stream"),
        )
        .await
        .expect("H3 SSE headers");
    let elapsed = started.elapsed();
    assert_eq!(resp.status.as_u16(), 200, "body={:?}", resp.body_text());
    assert!(
        resp.body_text().contains("data: hello"),
        "first SSE event missing from {:?}",
        resp.body_text()
    );
    assert!(
        resp.body_error.is_some(),
        "committed SSE stall must abort the body, not finish cleanly; \
         body_error={:?} body={:?}",
        resp.body_error,
        resp.body_text()
    );
    assert_timeout_envelope(elapsed, read_timeout_ms);

    let logs = harness
        .wait_for_log_contains(&has_read_write_timeout_class, Duration::from_secs(5))
        .await;
    assert!(
        has_read_write_timeout_class(&logs),
        "H3 SSE stall must classify as read_write_timeout; logs:\n{logs}"
    );
}

// Slow-but-progressing SSE over H3 must complete under an 800ms idle watermark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_progressing_sse_survives_idle_read_timeout() {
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

    let yaml = h3_http_backend_timeout_yaml(backend_port, 800, 5_000);
    let (_harness, _ca, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let client = Http3Client::insecure().expect("h3 client");
    let url = format!("https://127.0.0.1:{https_port}/api/ssetrickle");
    let resp = client.get(&url).await.expect("progressing SSE");
    assert_eq!(resp.status.as_u16(), 200);
    assert!(
        resp.body_error.is_none(),
        "progressing SSE must complete; body_error={:?} body={:?}",
        resp.body_error,
        resp.body_text()
    );
    let text = resp.body_text();
    assert!(
        text.contains("data: a") && text.contains("data: c"),
        "progressing SSE body truncated: {text:?}"
    );
}

/// Config for the H3→HTTP bridge carrying one `sse` instance.
fn h3_sse_plugin_yaml(
    port: u16,
    read_timeout_ms: u64,
    plugin: Value,
    retry: Option<Value>,
) -> String {
    let mut proxy = json!({
        "id": "scripted-h3",
        "listen_path": "/api",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "strip_listen_path": true,
        "backend_connect_timeout_ms": 2000,
        "backend_read_timeout_ms": read_timeout_ms,
        "backend_write_timeout_ms": 5_000,
        "plugins": [{"plugin_config_id": "sse"}],
    });
    if let Some(retry) = retry {
        proxy["retry"] = retry;
    }
    to_file_mode_yaml(&json!({
        "version": "1",
        "proxies": [proxy],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "sse",
            "plugin_name": "sse",
            "proxy_id": "scripted-h3",
            "scope": "proxy",
            "enabled": true,
            "config": plugin,
        }],
    }))
}

/// #5097 — an H3 client must receive the SAME framed event an H1/H2 client
/// receives for the same wrapped non-SSE origin response.
///
/// The bridge used to run `after_proxy` first, so the `sse` instance relabelled
/// the response to `text/event-stream` and the buffer/stream refinement that
/// followed then released the body — there is nothing left for a wrapper to do
/// in an already-SSE response. The origin's plain text went out verbatim under
/// the event-stream label the wrap was supposed to fill.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_bridge_frames_a_wrapped_non_sse_response() {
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
            value: "text/plain".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "12".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"hello\r\nworld".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn");

    let yaml = h3_sse_plugin_yaml(
        backend_port,
        5_000,
        json!({"wrap_non_sse_responses": true, "retry_ms": 2500}),
        None,
    );
    let (_harness, _ca, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let client = Http3Client::insecure().expect("h3 client");
    let resp = client
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}/api/text"),
            GetOptions::default().header("accept", "text/event-stream"),
        )
        .await
        .expect("H3 wrapped response");

    assert_eq!(resp.status.as_u16(), 200, "body={:?}", resp.body_text());
    let content_type = resp.headers.get("content-type");
    let content_type = content_type.and_then(|value| value.to_str().ok());
    assert_eq!(content_type, Some("text/event-stream"));
    assert_eq!(
        resp.body_text(),
        "retry: 2500\ndata: hello\ndata: world\n\n",
        "the H3 bridge must frame a wrapped non-SSE body exactly as H1/H2 does"
    );
}

/// #5099 — a default (non-wrapping) `sse` proxy streams to an H3 client even
/// with retries configured.
///
/// The backend commits SSE headers plus one event and then stalls past the read
/// watermark, so a streamed response delivers that event before the body
/// aborts, while a buffered one collects until the timeout and delivers nothing.
/// The bridge used to force buffering whenever `retry` was configured at all,
/// even though every retry decision it makes is taken from the response status
/// before a single body byte is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_bridge_streams_default_sse_with_retries_configured() {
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
        .step(HttpStep::RespondBodyChunk(H3_SSE_FIRST_EVENT.to_vec()))
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let yaml = h3_sse_plugin_yaml(
        backend_port,
        read_timeout_ms,
        json!({}),
        Some(json!({"max_retries": 1})),
    );
    let (_harness, _ca, https_port) =
        spawn_h3_harness_with_explicit_https_port_and_config(yaml, false, None).await;
    let client = Http3Client::insecure().expect("h3 client");
    let resp = client
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}/api/ssestall"),
            GetOptions::default().header("accept", "text/event-stream"),
        )
        .await
        .expect("H3 SSE headers");

    assert_eq!(resp.status.as_u16(), 200, "body={:?}", resp.body_text());
    assert!(
        resp.body_text().contains("data: hello"),
        "configuring retries must not buffer a default SSE response on the H3 \
         bridge; body={:?} body_error={:?}",
        resp.body_text(),
        resp.body_error
    );
}

/// Ordinary responses report the backend hop, including a retained earlier
/// Via value, on both buffered and streaming H3 frontend paths. Every backend
/// also forges the gateway-owned `X-Gateway-Error` / `X-Gateway-Upstream-Status`
/// (#5759): neither may reach the client on the native H3 relays or the H3
/// bridge to HTTP/1.1 and HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_response_via_matches_backend_protocol_for_stream_and_buffer() {
    for protocol in ["1.1", "2.0", "3.0"] {
        for body_mode in ["stream", "buffer"] {
            let ca = TestCa::new("h3-response-via").expect("ca");
            let (cert, key) = ca.valid().expect("leaf");
            let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
            let backend_port = tcp.port;
            let mut h1 = None;
            let mut h2 = None;
            let mut h3 = None;
            if protocol == "1.1" {
                h1 = Some(
                    ScriptedTlsBackend::builder(
                        tcp.into_listener(),
                        TlsConfig::new(cert.clone(), key.clone())
                            .with_alpn(vec![b"http/1.1".to_vec()]),
                    )
                    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
                    .step(TcpStep::Write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nVia: 1.1 upstream\r\nX-Gateway-Error: backend_error\r\nX-Gateway-Upstream-Status: degraded\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
                    ))
                    .step(TcpStep::Drop)
                    .spawn()
                    .expect("h1 backend"),
                );
            } else {
                h2 = Some(
                    ScriptedH2Backend::builder_tls(tcp.into_listener(), &cert, &key)
                        .expect("h2 builder")
                        .repeat_script(true)
                        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
                        .step(H2Step::RespondHeaders(vec![
                            (":status", "200".into()),
                            ("content-type", "text/plain".into()),
                            ("via", "1.1 upstream".into()),
                            ("x-gateway-error", "backend_error".into()),
                            ("x-gateway-upstream-status", "degraded".into()),
                        ]))
                        .step(H2Step::RespondData {
                            data: Bytes::from_static(b"ok"),
                            end_stream: true,
                        })
                        .spawn()
                        .expect("h2 backend"),
                );
            }
            if protocol == "3.0" {
                h3 = Some(
                    ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                        .step(H3Step::AcceptStream)
                        .step(H3Step::RespondHeaders(vec![
                            (":status", "200".into()),
                            ("content-type", "text/plain".into()),
                            ("via", "1.1 upstream".into()),
                            ("x-gateway-error", "backend_error".into()),
                            ("x-gateway-upstream-status", "degraded".into()),
                        ]))
                        .step(H3Step::RespondData(Bytes::from_static(b"ok")))
                        // FIN the response, then keep its QUIC connection alive
                        // until the client has consumed it and drops the fixture.
                        // Script-end close can race HEADERS parsing on the peer.
                        .step(H3Step::RespondTrailers(vec![]))
                        .step(H3Step::StallFor(Duration::from_secs(30)))
                        .spawn()
                        .expect("h3 backend"),
                );
            }
            let mut config: Value =
                serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
            config["proxies"][0]["response_body_mode"] = json!(body_mode);
            let (harness, _, _) = spawn_h3_harness_with_explicit_https_port_config_and_env(
                serde_yaml::to_string(&config).unwrap(),
                true,
                None,
                &[
                    ("FERRUM_ADD_VIA_HEADER", "true"),
                    ("FERRUM_VIA_PSEUDONYM", "routing-test"),
                    ("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0"),
                ],
            )
            .await;
            if protocol == "3.0" {
                wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
                    .await
                    .expect("capability probe")
                    .expect("native H3 must be selected");
            }
            let response = h3_get(&harness, "/api/routing-headers")
                .await
                .expect("response");
            assert_eq!(
                response.status.as_u16(),
                200,
                "{protocol}/{body_mode}; body={:?}; gateway logs:\n{}",
                response.body_text(),
                harness.captured_combined().unwrap_or_default()
            );
            assert_eq!(response.body_bytes.as_ref(), b"ok");
            assert_eq!(
                response.headers.get("via").unwrap().to_str().unwrap(),
                format!("1.1 upstream, {protocol} routing-test"),
                "{protocol}/{body_mode}"
            );
            for owned in ["x-gateway-error", "x-gateway-upstream-status"] {
                assert!(
                    !response.headers.contains_key(owned),
                    "{protocol}/{body_mode}: backend-forged {owned} reached the client: {:?}",
                    response.headers
                );
            }
            drop((harness, h1, h2, h3));
        }
    }
}

/// A backend 5xx relayed to an HTTP/3 client carries the gateway's own
/// `X-Gateway-Error: backend_error` on every path, exactly as the HTTP/1.1 and
/// HTTP/2 builder writes it (#5783): the native H3 streaming relay and buffered
/// writer, and the H3 bridge to HTTP/1.1 and HTTP/2 in both body modes. Each
/// backend also forges a different token, which must be replaced, never
/// forwarded or duplicated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_backend_5xx_carries_the_gateway_backend_error_token_for_stream_and_buffer() {
    for protocol in ["1.1", "2.0", "3.0"] {
        for body_mode in ["stream", "buffer"] {
            let ca = TestCa::new("h3-backend-5xx-token").expect("ca");
            let (cert, key) = ca.valid().expect("leaf");
            let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
            let backend_port = tcp.port;
            let mut h1 = None;
            let mut h2 = None;
            let mut h3 = None;
            if protocol == "1.1" {
                h1 = Some(
                    ScriptedTlsBackend::builder(
                        tcp.into_listener(),
                        TlsConfig::new(cert.clone(), key.clone())
                            .with_alpn(vec![b"http/1.1".to_vec()]),
                    )
                    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
                    .step(TcpStep::Write(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nX-Gateway-Error: connection_failure\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec(),
                    ))
                    .step(TcpStep::Drop)
                    .spawn()
                    .expect("h1 backend"),
                );
            } else {
                h2 = Some(
                    ScriptedH2Backend::builder_tls(tcp.into_listener(), &cert, &key)
                        .expect("h2 builder")
                        .repeat_script(true)
                        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
                        .step(H2Step::RespondHeaders(vec![
                            (":status", "503".into()),
                            ("content-type", "text/plain".into()),
                            ("x-gateway-error", "connection_failure".into()),
                        ]))
                        .step(H2Step::RespondData {
                            data: Bytes::from_static(b"busy"),
                            end_stream: true,
                        })
                        .spawn()
                        .expect("h2 backend"),
                );
            }
            if protocol == "3.0" {
                h3 = Some(
                    ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                        .step(H3Step::AcceptStream)
                        .step(H3Step::RespondHeaders(vec![
                            (":status", "503".into()),
                            ("content-type", "text/plain".into()),
                            ("x-gateway-error", "connection_failure".into()),
                        ]))
                        .step(H3Step::RespondData(Bytes::from_static(b"busy")))
                        // FIN the response, then keep its QUIC connection alive
                        // until the client has consumed it and drops the fixture.
                        .step(H3Step::RespondTrailers(vec![]))
                        .step(H3Step::StallFor(Duration::from_secs(30)))
                        .spawn()
                        .expect("h3 backend"),
                );
            }
            let mut config: Value =
                serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
            config["proxies"][0]["response_body_mode"] = json!(body_mode);
            let (harness, _, _) = spawn_h3_harness_with_explicit_https_port_config_and_env(
                serde_yaml::to_string(&config).unwrap(),
                true,
                None,
                &[("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")],
            )
            .await;
            if protocol == "3.0" {
                wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
                    .await
                    .expect("capability probe")
                    .expect("native H3 must be selected");
            }
            let response = h3_get(&harness, "/api/backend-5xx-token")
                .await
                .expect("response");
            assert_eq!(
                response.status.as_u16(),
                503,
                "{protocol}/{body_mode}; body={:?}; gateway logs:\n{}",
                response.body_text(),
                harness.captured_combined().unwrap_or_default()
            );
            assert_eq!(response.body_bytes.as_ref(), b"busy");
            let tokens: Vec<_> = response
                .headers
                .get_all("x-gateway-error")
                .iter()
                .map(|value| value.to_str().unwrap_or_default().to_string())
                .collect();
            assert_eq!(
                tokens,
                ["backend_error"],
                "{protocol}/{body_mode}: a relayed backend 5xx carries exactly the gateway's \
                 own token: {:?}",
                response.headers
            );
            drop((harness, h1, h2, h3));
        }
    }
}

/// Every `X-Gateway-Error` value on an HTTP/3 response, in wire order.
fn h3_gateway_error_tokens(response: &crate::scaffolding::clients::Http3Response) -> Vec<String> {
    response
        .headers
        .get_all("x-gateway-error")
        .iter()
        .map(|value| value.to_str().unwrap_or_default().to_string())
        .collect()
}

/// A single `waf` instance whose one enforcing custom rule scans `target`
/// (`request_body` or `response_body`), so the proxy's request or response
/// body is buffered for inspection.
fn h3_body_waf_plugin_config(target: &str) -> Value {
    let mut config = json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "H3-OVERSIZE-MARKER",
            "name": "body marker",
            "category": "custom",
            "severity": "high",
            "target": target,
            "match_kind": "contains",
            "pattern": "h3-oversize-marker",
            "action": "enforce"
        }]
    });
    if target == "response_body" {
        config["response_inspection"] = json!(true);
        config["response_body_inspection"] = json!(true);
        // The fixture serves `application/octet-stream`; this test pins the
        // oversize relay, not the unlisted-type disposition, so keep that body
        // on the streaming path.
        config["on_unlisted_response_content_type"] = json!("allow");
    }
    json!({
        "id": "h3-oversize-waf",
        "plugin_name": "waf",
        "scope": "proxy",
        "proxy_id": "scripted-h3",
        "enabled": true,
        "config": config
    })
}

/// A backend response whose declared `Content-Length` exceeds the response
/// ceiling is refused with a `502` that carries the gateway's own
/// `X-Gateway-Error: backend_error`, as the HTTP/1.1 / HTTP/2 builder writes
/// it (#5804). Covers the three native HTTP/3 streaming relays (the inline
/// streaming-request relay, the refined relay, and the buffered-request relay)
/// and the HTTP/3 bridge to HTTP/1.1 and HTTP/2 in both body modes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_declared_oversize_response_carries_backend_error_on_every_relay() {
    for (label, protocol, body_mode, waf_target) in [
        ("native-inline", "3.0", "stream", None),
        // A response-body WAF rule forces the refined relay. It releases an
        // `application/octet-stream` body, so the refined path streams.
        ("native-refined", "3.0", "stream", Some("response_body")),
        // A request-body WAF rule buffers the request while the response
        // still streams.
        (
            "native-buffered-request",
            "3.0",
            "stream",
            Some("request_body"),
        ),
        ("bridge-h1-stream", "1.1", "stream", None),
        ("bridge-h1-buffer", "1.1", "buffer", None),
        ("bridge-h2-stream", "2.0", "stream", None),
        ("bridge-h2-buffer", "2.0", "buffer", None),
    ] {
        let ca = TestCa::new("h3-oversize-token").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        let backend_port = tcp.port;
        let oversized = Bytes::from(vec![b'x'; 1024]);
        let mut h1 = None;
        let mut h2 = None;
        let mut h3 = None;
        match protocol {
            "1.1" => {
                let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
                response.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
                response.extend_from_slice(b"Content-Length: 1024\r\nConnection: close\r\n\r\n");
                response.extend_from_slice(&oversized);
                h1 = Some(
                    ScriptedTlsBackend::builder(
                        tcp.into_listener(),
                        TlsConfig::new(cert.clone(), key.clone())
                            .with_alpn(vec![b"http/1.1".to_vec()]),
                    )
                    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
                    .step(TcpStep::Write(response))
                    .step(TcpStep::Drop)
                    .spawn()
                    .expect("h1 backend"),
                );
            }
            "2.0" => {
                h2 = Some(
                    ScriptedH2Backend::builder_tls(tcp.into_listener(), &cert, &key)
                        .expect("h2 builder")
                        .repeat_script(true)
                        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
                        .step(H2Step::RespondHeaders(vec![
                            (":status", "200".into()),
                            ("content-type", "application/octet-stream".into()),
                            ("content-length", "1024".into()),
                        ]))
                        .step(H2Step::RespondData {
                            data: oversized.clone(),
                            end_stream: true,
                        })
                        .spawn()
                        .expect("h2 backend"),
                );
            }
            _ => {
                let listener = tcp.into_listener();
                h2 = Some(spawn_h2_bridge_backend(listener, &cert, &key, b"fallback"));
                h3 = Some(
                    ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                        .step(H3Step::AcceptStream)
                        .step(H3Step::RespondHeaders(vec![
                            (":status", "200".into()),
                            ("content-type", "application/octet-stream".into()),
                            ("content-length", "1024".into()),
                        ]))
                        .step(H3Step::RespondData(oversized.clone()))
                        .step(H3Step::RespondTrailers(vec![]))
                        .step(H3Step::StallFor(Duration::from_secs(30)))
                        .spawn()
                        .expect("h3 backend"),
                );
            }
        }
        let mut config: Value =
            serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
        config["proxies"][0]["response_body_mode"] = json!(body_mode);
        if let Some(target) = waf_target {
            config["proxies"][0]["plugins"] = json!([{"plugin_config_id": "h3-oversize-waf"}]);
            config["plugin_configs"] = json!([h3_body_waf_plugin_config(target)]);
        }
        let (harness, _, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
            serde_yaml::to_string(&config).expect("yaml"),
            true,
            None,
            &[
                ("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "64"),
                ("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0"),
            ],
        )
        .await;
        if protocol == "3.0" {
            wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
                .await
                .expect("capability probe")
                .expect("native H3 must be selected");
        }
        let client = Http3Client::insecure().expect("h3 client");
        let url = format!("https://127.0.0.1:{https_port}/api/oversize");
        let options = if waf_target == Some("request_body") {
            GetOptions::default()
                .method(http::Method::POST)
                .header("content-type", "text/plain")
                .body(Bytes::from_static(b"benign request body"))
        } else {
            GetOptions::default()
        };
        let response = client
            .get_with_options(&url, options)
            .await
            .unwrap_or_else(|error| panic!("{label}: H3 request failed: {error}"));
        assert_eq!(
            response.status.as_u16(),
            502,
            "{label}; body={:?}; gateway logs:\n{}",
            response.body_text(),
            harness.captured_combined().unwrap_or_default()
        );
        assert!(
            response.body_text().contains("exceeds maximum size"),
            "{label}: {:?}",
            response.body_text()
        );
        assert_eq!(
            h3_gateway_error_tokens(&response),
            ["backend_error"],
            "{label}: a declared oversize response carries the gateway's own token: {:?}",
            response.headers
        );
        if protocol == "3.0" {
            let requests = h3.as_ref().expect("h3 backend").received_requests().await;
            assert_eq!(
                requests.len(),
                1,
                "{label}: the native HTTP/3 backend served the request: {requests:?}"
            );
        }
        drop((harness, h1, h2, h3));
    }
}

/// A bridged backend response with no declared length (HTTP/1.1 chunked, or
/// HTTP/2 without `content-length`) that outgrows the response ceiling while
/// the bridge's buffered path collects it is refused with a `502` carrying
/// the gateway's own `X-Gateway-Error: backend_error`, as the HTTP/1.1 /
/// HTTP/2 builder writes it for the same collector refusal (#5804).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_bridge_buffered_collected_oversize_response_carries_backend_error() {
    for protocol in ["1.1", "2.0"] {
        let ca = TestCa::new("h3-collected-oversize-token").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        // No QUIC listener: the request crosses the HTTP/3 bridge.
        drop(udp);
        let backend_port = tcp.port;
        let oversized = Bytes::from(vec![b'x'; 1024]);
        let mut h1 = None;
        let mut h2 = None;
        if protocol == "1.1" {
            let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
            response.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
            response.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            response.extend_from_slice(b"Connection: close\r\n\r\n");
            response.extend_from_slice(b"400\r\n");
            response.extend_from_slice(&oversized);
            response.extend_from_slice(b"\r\n0\r\n\r\n");
            h1 = Some(
                ScriptedTlsBackend::builder(
                    tcp.into_listener(),
                    TlsConfig::new(cert.clone(), key.clone()).with_alpn(vec![b"http/1.1".to_vec()]),
                )
                .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
                .step(TcpStep::Write(response))
                .step(TcpStep::Drop)
                .spawn()
                .expect("h1 backend"),
            );
        } else {
            h2 = Some(
                ScriptedH2Backend::builder_tls(tcp.into_listener(), &cert, &key)
                    .expect("h2 builder")
                    .repeat_script(true)
                    .step(H2Step::ExpectHeaders(MatchHeaders::any()))
                    .step(H2Step::RespondHeaders(vec![
                        (":status", "200".into()),
                        ("content-type", "application/octet-stream".into()),
                    ]))
                    .step(H2Step::RespondData {
                        data: oversized.clone(),
                        end_stream: true,
                    })
                    .spawn()
                    .expect("h2 backend"),
            );
        }
        let mut config: Value =
            serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
        config["proxies"][0]["response_body_mode"] = json!("buffer");
        let (harness, _, _) = spawn_h3_harness_with_explicit_https_port_config_and_env(
            serde_yaml::to_string(&config).expect("yaml"),
            false,
            None,
            &[
                ("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "64"),
                ("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0"),
            ],
        )
        .await;
        let response = h3_get(&harness, "/api/collected-oversize")
            .await
            .unwrap_or_else(|error| panic!("{protocol}: H3 request failed: {error}"));
        assert_eq!(
            response.status.as_u16(),
            502,
            "{protocol}; body={:?}; gateway logs:\n{}",
            response.body_text(),
            harness.captured_combined().unwrap_or_default()
        );
        assert!(
            response.body_text().contains("exceeds maximum size"),
            "{protocol}: {:?}",
            response.body_text()
        );
        assert_eq!(
            h3_gateway_error_tokens(&response),
            ["backend_error"],
            "{protocol}: a body found too large while collected carries the gateway's own \
             token: {:?}",
            response.headers
        );
        drop((harness, h1, h2));
    }
}

/// A plugin that writes its own `X-Gateway-Error` on an HTTP/3 streaming
/// relay does not reach the client: the relay writes exactly the gateway's
/// `backend_error` for a backend 5xx, on the native H3 relay and the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_streaming_relay_replaces_a_plugin_written_gateway_error_token() {
    for protocol in ["1.1", "3.0"] {
        let ca = TestCa::new("h3-plugin-token").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        let backend_port = tcp.port;
        let mut h1 = None;
        let mut h2 = None;
        let mut h3 = None;
        if protocol == "1.1" {
            h1 = Some(
                ScriptedTlsBackend::builder(
                    tcp.into_listener(),
                    TlsConfig::new(cert.clone(), key.clone())
                        .with_alpn(vec![b"http/1.1".to_vec()]),
                )
                .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
                .step(TcpStep::Write(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec(),
                ))
                .step(TcpStep::Drop)
                .spawn()
                .expect("h1 backend"),
            );
        } else {
            let listener = tcp.into_listener();
            h2 = Some(spawn_h2_bridge_backend(listener, &cert, &key, b"fallback"));
            h3 = Some(
                ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                    .step(H3Step::AcceptStream)
                    .step(H3Step::RespondHeaders(vec![
                        (":status", "503".into()),
                        ("content-type", "text/plain".into()),
                    ]))
                    .step(H3Step::RespondData(Bytes::from_static(b"busy")))
                    .step(H3Step::RespondTrailers(vec![]))
                    .step(H3Step::StallFor(Duration::from_secs(30)))
                    .spawn()
                    .expect("h3 backend"),
            );
        }
        let mut config: Value =
            serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
        config["proxies"][0]["response_body_mode"] = json!("stream");
        config["proxies"][0]["plugins"] = json!([{"plugin_config_id": "h3-token-writer"}]);
        config["plugin_configs"] = json!([{
            "id": "h3-token-writer",
            "plugin_name": "response_transformer",
            "scope": "proxy",
            "proxy_id": "scripted-h3",
            "enabled": true,
            "config": {
                "rules": [
                    {
                        "operation": "add",
                        "target": "header",
                        "key": "X-Gateway-Error",
                        "value": "connection_failure"
                    },
                    {
                        "operation": "add",
                        "target": "header",
                        "key": "X-Plugin-Ran",
                        "value": "h3-token-writer"
                    }
                ]
            }
        }]);
        let (harness, _, _) = spawn_h3_harness_with_explicit_https_port_config_and_env(
            serde_yaml::to_string(&config).expect("yaml"),
            true,
            None,
            &[("FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES", "0")],
        )
        .await;
        if protocol == "3.0" {
            wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
                .await
                .expect("capability probe")
                .expect("native H3 must be selected");
        }
        let response = h3_get(&harness, "/api/plugin-token")
            .await
            .expect("response");
        assert_eq!(
            response.status.as_u16(),
            503,
            "{protocol}; body={:?}; gateway logs:\n{}",
            response.body_text(),
            harness.captured_combined().unwrap_or_default()
        );
        assert_eq!(response.body_bytes.as_ref(), b"busy");
        // The marker proves the plugin ran on this response, so the token
        // assertion below cannot pass because the plugin never wrote one.
        assert_eq!(
            response
                .headers
                .get("x-plugin-ran")
                .and_then(|value| value.to_str().ok()),
            Some("h3-token-writer"),
            "{protocol}: the token-writing plugin ran on the response: {:?}",
            response.headers
        );
        assert_eq!(
            h3_gateway_error_tokens(&response),
            ["backend_error"],
            "{protocol}: a plugin-written token is replaced by the gateway's own: {:?}",
            response.headers
        );
        drop((harness, h1, h2, h3));
    }
}

/// A gRPC backend's HTTP 5xx relayed to an HTTP/3 client carries the gateway's
/// `backend_error` on the native HTTP/3 gRPC relay and on the bridge's gRPC
/// streaming and buffered paths (#5783).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_backend_http_5xx_carries_backend_error_on_native_and_bridge() {
    for (label, body_mode) in [
        ("native", "stream"),
        ("bridge-stream", "stream"),
        ("bridge-buffer", "buffer"),
    ] {
        let ca = TestCa::new("h3-grpc-5xx-token").expect("ca");
        let (cert, key) = ca.valid().expect("leaf");
        let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
        let backend_port = tcp.port;
        let mut probe = None;
        let mut h2 = None;
        let mut h3 = None;
        let harness = if label == "native" {
            let probe_backend =
                spawn_grpc_probe_tcp_backend(tcp.into_listener(), cert.clone(), key.clone());
            probe = Some(probe_backend);
            h3 = Some(
                ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
                    .step(H3Step::AcceptStream)
                    .step(H3Step::RespondHeaders(vec![
                        (":status", "503".into()),
                        ("content-type", "application/grpc".into()),
                    ]))
                    .step(H3Step::RespondTrailers(vec![("grpc-status", "14".into())]))
                    .step(H3Step::StallFor(Duration::from_secs(1)))
                    .spawn()
                    .expect("h3 backend"),
            );
            let (harness, _, _) =
                spawn_h3_harness_with_explicit_https_port(backend_port, false, Some(1)).await;
            wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
                .await
                .expect("capability probe")
                .expect("native H3 must be selected");
            harness
        } else {
            // No QUIC listener: the gRPC request crosses the HTTP/3 bridge.
            drop(udp);
            h2 = Some(
                ScriptedH2Backend::builder_tls(tcp.into_listener(), &cert, &key)
                    .expect("h2 builder")
                    .repeat_script(true)
                    .step(H2Step::ExpectHeaders(MatchHeaders::any()))
                    .step(H2Step::DrainRequestBody)
                    .step(H2Step::RespondHeaders(vec![
                        (":status", "503".into()),
                        ("content-type", "application/grpc".into()),
                    ]))
                    .step(H2Step::RespondTrailers(vec![("grpc-status", "14".into())]))
                    .spawn()
                    .expect("h2 backend"),
            );
            let fixture = file_mode_yaml_for_h3(backend_port);
            let mut config: Value = serde_yaml::from_str(&fixture).expect("fixture config");
            config["proxies"][0]["response_body_mode"] = json!(body_mode);
            let (harness, _, _) = spawn_h3_harness_with_explicit_https_port_config_and_env(
                serde_yaml::to_string(&config).expect("yaml"),
                false,
                None,
                &[],
            )
            .await;
            harness
        };
        let response = h3_grpc_post(&harness, "/api/echo.Echo/Unary", grpc_frame(b"ping"))
            .await
            .unwrap_or_else(|error| panic!("{label}: H3 gRPC request failed: {error}"));
        assert_eq!(
            response.status.as_u16(),
            503,
            "{label}; gateway logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        assert_eq!(
            h3_gateway_error_tokens(&response),
            ["backend_error"],
            "{label}: a gRPC backend's HTTP 5xx carries the gateway's own token: {:?}",
            response.headers
        );
        if label == "native" {
            let requests = h3.as_ref().expect("h3 backend").received_requests().await;
            assert_eq!(
                requests.len(),
                1,
                "the native HTTP/3 gRPC backend served the RPC: {requests:?}"
            );
        }
        drop((harness, probe, h2, h3));
    }
}

// ────────────────────────────────────────────────────────────────────────────
// A native HTTP/3 backend that ends one request's stream without a fault: it
// refuses the request unprocessed, or answers before it has read the upload.
// Neither says that HTTP/3 does not work for the backend, so the capability
// stays `supported` although a TCP fallback is proven.
// ────────────────────────────────────────────────────────────────────────────

/// A gateway with both frontends in front of one backend: native HTTP/3 that
/// runs `h3_steps` on its one pooled connection, and an HTTP/2 fallback that
/// answers `fallback`.
async fn spawn_h3_backend_with_proven_tcp_fallback(
    ca_name: &str,
    h3_steps: Vec<H3Step>,
    retry: Option<Value>,
) -> (GatewayHarness, u16, ScriptedH3Backend, ScriptedH2Backend) {
    let ca = TestCa::new(ca_name).expect("ca");
    let (cert, key) = ca.valid().expect("leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp().await.expect("backend ports");
    let backend_port = tcp.port;
    let h2 = spawn_h2_bridge_backend(tcp.into_listener(), &cert, &key, b"fallback");
    let h3 = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .steps(h3_steps)
        .spawn()
        .expect("h3 backend");
    let mut config: Value =
        serde_yaml::from_str(&file_mode_yaml_for_h3(backend_port)).expect("fixture config");
    if let Some(retry) = retry {
        config["proxies"][0]["retry"] = retry;
    }
    let (harness, _, https_port) = spawn_h3_harness_with_explicit_https_port_config_and_env(
        to_file_mode_yaml(&config),
        true,
        None,
        &[("FERRUM_HTTP3_CONNECTIONS_PER_BACKEND", "1")],
    )
    .await;
    let entry = wait_for_h3_class(&harness, "supported", Duration::from_secs(15))
        .await
        .expect("capability probe")
        .expect("native H3 must be selected");
    assert_eq!(
        entry["plain_http"]["h2_tls"].as_str(),
        Some("supported"),
        "the TCP fallback must be proven, or no failure could downgrade HTTP/3: {entry:#?}"
    );
    (harness, https_port, h3, h2)
}

/// Send one complete request through the `h2` (cleartext) or `h3` frontend.
async fn request_through(
    frontend: &str,
    harness: &GatewayHarness,
    https_port: u16,
    method: http::Method,
    path: &str,
    body: &'static [u8],
) -> (u16, String) {
    if frontend == "h2" {
        let response = raw_h2c_request_with_body(
            &harness.proxy_url(path),
            method.as_str(),
            &[],
            Bytes::from_static(body),
        )
        .await
        .unwrap_or_else(|error| panic!("{frontend} {path}: {error}"));
        return (
            response.status,
            String::from_utf8_lossy(&response.body).into_owned(),
        );
    }
    let response = Http3Client::insecure()
        .expect("h3 client")
        .get_with_options(
            &format!("https://127.0.0.1:{https_port}{path}"),
            GetOptions::default()
                .method(method)
                .header("content-length", body.len().to_string())
                .body(Bytes::from_static(body)),
        )
        .await
        .unwrap_or_else(|error| panic!("{frontend} {path}: {error}"));
    (response.status.as_u16(), response.body_text())
}

async fn assert_h3_still_supported(harness: &GatewayHarness, context: &str) {
    let entry = fetch_capability_entry(harness)
        .await
        .expect("capability lookup")
        .expect("capability entry");
    assert_eq!(
        entry["plain_http"]["h3"].as_str(),
        Some("supported"),
        "{context} must not downgrade the backend's HTTP/3 capability: {entry:#?}\n\
         --- gateway logs ---\n{}",
        harness.captured_combined().unwrap_or_default()
    );
}

/// `H3_REQUEST_REJECTED` proves the backend did not process the request (RFC
/// 9114 §4.1.1), so the connect-failure retry policy sends it again, a `POST`
/// included, on the same connection. A request rejected on every attempt fails
/// on its own and leaves the backend on HTTP/3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_rejected_request_is_replayed_without_a_capability_downgrade() {
    const H3_REQUEST_REJECTED: u64 = 0x10b;
    const PAYLOAD: &[u8] = b"replayed-request-body";

    for frontend in ["h2", "h3"] {
        let (harness, https_port, h3, _h2) = spawn_h3_backend_with_proven_tcp_fallback(
            "h3-request-rejected",
            vec![
                H3Step::AcceptStream,
                H3Step::TerminateStream(H3_REQUEST_REJECTED),
                H3Step::AcceptStream,
                H3Step::ReadRequestData,
                H3Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "text/plain".into()),
                ]),
                H3Step::RespondData(Bytes::from_static(b"replayed")),
                H3Step::RespondTrailers(vec![]),
                H3Step::AcceptStream,
                H3Step::TerminateStream(H3_REQUEST_REJECTED),
                H3Step::AcceptStream,
                H3Step::TerminateStream(H3_REQUEST_REJECTED),
                H3Step::StallFor(Duration::from_secs(30)),
            ],
            // Only the connect-failure rule can replay a POST here.
            Some(json!({
                "max_retries": 1,
                "retryable_status_codes": [],
                "retryable_methods": ["GET"],
                "retry_on_connect_failure": true
            })),
        )
        .await;
        let connections = h3.accepted_handshakes();

        let (status, body) = request_through(
            frontend,
            &harness,
            https_port,
            http::Method::POST,
            "/api/rejected-once",
            PAYLOAD,
        )
        .await;
        assert_eq!(
            (status, body.as_str()),
            (200, "replayed"),
            "{frontend}: the rejected request must be sent again over HTTP/3; gateway logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        let requests = h3.received_requests().await;
        assert_eq!(requests.len(), 2, "{frontend}: {requests:?}");
        assert_eq!(requests[1].method, "POST");
        assert_eq!(
            requests[1].body, PAYLOAD,
            "{frontend}: the retry must replay the retained request body"
        );

        let (status, _) = request_through(
            frontend,
            &harness,
            https_port,
            http::Method::POST,
            "/api/rejected-twice",
            PAYLOAD,
        )
        .await;
        assert_eq!(
            status, 502,
            "{frontend}: a request rejected on every attempt fails"
        );
        assert_eq!(h3.received_requests().await.len(), 4, "{frontend}");
        assert_h3_still_supported(&harness, "a rejected request").await;
        assert_eq!(
            h3.accepted_handshakes(),
            connections,
            "{frontend}: a rejected request must leave the pooled connection in place"
        );
        assert!(
            h3.step_errors().await.is_empty(),
            "{frontend}: {:?}",
            h3.step_errors().await
        );
    }
}

/// A backend may answer before it has read the whole request and then stop the
/// upload with `H3_NO_ERROR` (RFC 9114 §4.1). The client gets that response, and
/// the next request still goes to the backend over HTTP/3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_early_response_to_an_unfinished_upload_is_delivered_without_a_downgrade() {
    const H3_NO_ERROR: u64 = 0x100;
    // More than the scripted backend's flow-control window, so the upload
    // cannot end before the backend stops it.
    const UPLOAD_BYTES: usize = 4 * 1024 * 1024;

    for frontend in ["h2", "h3"] {
        let (harness, https_port, h3, _h2) = spawn_h3_backend_with_proven_tcp_fallback(
            "h3-early-response",
            vec![
                H3Step::AcceptStream,
                H3Step::RespondHeaders(vec![
                    (":status", "413".into()),
                    ("content-type", "text/plain".into()),
                ]),
                H3Step::RespondData(Bytes::from_static(b"too large")),
                H3Step::StopRequestBody(H3_NO_ERROR),
                H3Step::RespondTrailers(vec![]),
                H3Step::AcceptStream,
                H3Step::RespondHeaders(vec![
                    (":status", "200".into()),
                    ("content-type", "text/plain".into()),
                ]),
                H3Step::RespondData(Bytes::from_static(b"next")),
                H3Step::RespondTrailers(vec![]),
                H3Step::StallFor(Duration::from_secs(30)),
            ],
            None,
        )
        .await;

        let (status, body) = if frontend == "h2" {
            let response = raw_h2c_request_with_body(
                &harness.proxy_url("/api/upload"),
                "POST",
                &[],
                Bytes::from(vec![b'u'; UPLOAD_BYTES]),
            )
            .await
            .unwrap_or_else(|error| panic!("{frontend} upload: {error}"));
            assert_eq!(response.body_error, None, "{frontend}");
            (response.status, response.body)
        } else {
            let mut upload = Http3Client::insecure()
                .expect("h3 client")
                .open_request_stream_with_content_type(
                    &format!("https://127.0.0.1:{https_port}/api/upload"),
                    "application/octet-stream",
                    &[],
                )
                .await
                .expect("open upload");
            // An upload with no end of its own: the gateway must end it.
            let chunk = Bytes::from(vec![b'u'; 64 * 1024]);
            let stopped = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if let Err(error) = upload.send_raw_data(chunk.clone()).await {
                        break error.to_string();
                    }
                }
            })
            .await
            .expect("the gateway must stop the client's upload");
            assert!(
                stopped.contains("H3_NO_ERROR"),
                "the client must learn that its request was answered, not failed: {stopped}"
            );
            let (status, _) = upload.recv_response().await.expect("early response");
            let (body, _) = upload
                .recv_body_and_trailers()
                .await
                .expect("early response body");
            (status.as_u16(), body.to_vec())
        };
        assert_eq!(
            (status, body.as_slice()),
            (413, b"too large".as_slice()),
            "{frontend}: the backend's early response must reach the client; gateway logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );

        let (status, body) = request_through(
            frontend,
            &harness,
            https_port,
            http::Method::GET,
            "/api/next",
            b"",
        )
        .await;
        assert_eq!(
            (status, body.as_str()),
            (200, "next"),
            "{frontend}: the next request must still use HTTP/3"
        );
        assert_h3_still_supported(&harness, "an early response").await;
        assert!(
            h3.step_errors().await.is_empty(),
            "{frontend}: {:?}",
            h3.step_errors().await
        );
    }
}
