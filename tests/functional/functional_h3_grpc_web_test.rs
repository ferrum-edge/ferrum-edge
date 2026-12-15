//! End-to-end regressions for HTTP/3 gRPC-Web request classification.
//!
//! The shared wire classifier intentionally leaves `application/grpc-web*`
//! as plain HTTP so the grpc_web plugin owns body translation. The H3 server
//! must nevertheless promote the request to effective gRPC for method policy,
//! early reject shaping, and plugin selection. Backend transport is promoted
//! only after the grpc_web plugin stamps its trusted translation marker;
//! plugin-free deployments retain their original pass-through transport.

use crate::scaffolding::port_registry::TestSocket;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::scaffolding::backends::{
    GrpcStep, MatchRpc, ScriptedGrpcBackend, ScriptedTlsBackend, TcpStep, TlsConfig,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::{GetOptions, Http3Client, Http3Response};
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{reserve_port, reserve_refused_tcp_port};

fn grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(message.len() + 5);
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    framed
}

fn grpc_web_frames(body: &[u8]) -> Vec<(u8, &[u8])> {
    let mut frames = Vec::new();
    let mut remaining = body;
    while remaining.len() >= 5 {
        let flag = remaining[0];
        let len =
            u32::from_be_bytes([remaining[1], remaining[2], remaining[3], remaining[4]]) as usize;
        if remaining.len() < 5 + len {
            break;
        }
        frames.push((flag, &remaining[5..5 + len]));
        remaining = &remaining[5 + len..];
    }
    frames
}

fn assert_grpc_web_error(response: &Http3Response, grpc_status: &str, expected_content_type: &str) {
    assert_eq!(
        response.status,
        StatusCode::OK,
        "gRPC-Web errors ride HTTP 200"
    );
    assert_eq!(
        response
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some(expected_content_type)
    );
    assert!(
        response.body_error.is_none(),
        "unexpected H3 body error: {:?}",
        response.body_error
    );
    assert!(
        response.trailers.is_none(),
        "gRPC-Web must not emit native H3 trailers"
    );
    assert!(
        !response.headers.contains_key("grpc-status")
            && !response.headers.contains_key("grpc-message"),
        "terminal gRPC-Web metadata must remain in the body trailer frame"
    );
    let decoded_body;
    let wire_body = if expected_content_type.starts_with("application/grpc-web-text") {
        decoded_body = BASE64
            .decode(&response.body_bytes)
            .expect("decode gRPC-Web text response");
        decoded_body.as_slice()
    } else {
        response.body_bytes.as_ref()
    };
    let trailer_payload = grpc_web_frames(wire_body)
        .into_iter()
        .find_map(|(flag, payload)| (flag == 0x80).then_some(payload))
        .unwrap_or_else(|| {
            panic!(
                "missing gRPC-Web trailer frame in {:?}",
                response.body_bytes
            )
        });
    let trailer_text = String::from_utf8_lossy(trailer_payload);
    assert!(
        trailer_text.contains(&format!("grpc-status: {grpc_status}\r\n")),
        "unexpected gRPC-Web trailer payload: {trailer_text}"
    );
}

fn write_frontend_certs(scratch: &std::path::Path) -> (String, String) {
    let ca = TestCa::new("h3-grpc-web-gateway").expect("gateway CA");
    let (cert, key) = ca.valid().expect("gateway leaf");
    let cert_path = scratch.join("gateway.cert.pem");
    let key_path = scratch.join("gateway.key.pem");
    std::fs::write(&cert_path, cert).expect("write gateway cert");
    std::fs::write(&key_path, key).expect("write gateway key");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

async fn spawn_h3_gateway(config: Value) -> (GatewayHarness, u16, tempfile::TempDir) {
    spawn_h3_gateway_with_env(config, &[]).await
}

async fn spawn_h3_gateway_with_env(
    config: Value,
    extra_env: &[(&str, &str)],
) -> (GatewayHarness, u16, tempfile::TempDir) {
    let yaml = serde_yaml::to_string(&config).expect("serialize H3 gRPC-Web config");
    let mut last_error = String::new();
    for _ in 0..5 {
        let reservation = reserve_port().await.expect("reserve H3 listener port");
        let https_port = reservation.drop_and_take_port();

        let scratch = tempfile::tempdir().expect("gateway scratch dir");
        let (cert_path, key_path) = write_frontend_certs(scratch.path());
        let mut builder = GatewayHarness::builder()
            .file_config(yaml.clone())
            .log_level("warn")
            .capture_output()
            .max_attempts(1)
            .env("FERRUM_ENABLE_HTTP3", "true")
            .env("FERRUM_PROXY_HTTPS_PORT", https_port.to_string())
            .env("FERRUM_FRONTEND_TLS_CERT_PATH", cert_path)
            .env("FERRUM_FRONTEND_TLS_KEY_PATH", key_path)
            .env("FERRUM_TLS_NO_VERIFY", "true")
            .env("FERRUM_POOL_WARMUP_ENABLED", "false");
        for (key, value) in extra_env {
            if *key == "FERRUM_ADMIN_JWT_SECRET" {
                builder = builder.jwt_secret(*value);
            } else {
                builder = builder.env(*key, *value);
            }
        }
        match builder.spawn().await {
            Ok(harness) => return (harness, https_port, scratch),
            Err(error) => last_error = error.to_string(),
        }
    }
    panic!("failed to spawn H3 gRPC-Web gateway after retries: {last_error}");
}

async fn request_with_retry(client: &Http3Client, url: &str, options: GetOptions) -> Http3Response {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match client.get_with_options(url, options.clone()).await {
            Ok(response) => return response,
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(error) => panic!("H3 request never completed: {error}"),
        }
    }
}

fn reject_config(backend_port: u16) -> Value {
    let proxy = |id: &str, path: &str, plugin_ids: &[&str]| {
        json!({
            "id": id,
            "listen_path": path,
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 500,
            "backend_read_timeout_ms": 1000,
            "backend_write_timeout_ms": 1000,
            "backend_tls_verify_server_cert": false,
            "plugins": plugin_ids
                .iter()
                .map(|plugin_config_id| json!({"plugin_config_id": plugin_config_id}))
                .collect::<Vec<_>>(),
        })
    };
    json!({
        "version": "1",
        "proxies": [
            proxy(
                "h3-grpc-web-received",
                "/received",
                &[
                    "grpc-web-received",
                    "grpc-web-cors",
                    "grpc-web-cors-narrow",
                    "received-reject",
                ],
            ),
            proxy(
                "h3-grpc-web-authenticate",
                "/authenticate",
                &["grpc-web-authenticate", "authenticate-reject"],
            ),
            proxy(
                "h3-grpc-web-authorize",
                "/authorize",
                &["grpc-web-authorize", "authorize-reject"],
            ),
            proxy(
                "h3-grpc-web-method-before-deadline",
                "/method-policy",
                &[
                    "grpc-web-method-policy",
                    "grpc-method-policy",
                    "grpc-method-deadline",
                ],
            ),
            proxy(
                "h3-grpc-web-deadline-only",
                "/deadline-only",
                &["grpc-web-deadline-only", "grpc-deadline-only"],
            ),
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "grpc-web-received",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-received",
                "enabled": true,
                "config": {},
            },
            {
                "id": "grpc-web-cors",
                "plugin_name": "cors",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-received",
                "enabled": true,
                "config": {"allowed_origins": ["https://app.example"]},
            },
            {
                "id": "grpc-web-cors-narrow",
                "plugin_name": "cors",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-received",
                "enabled": true,
                "config": {
                    "allowed_origins": ["https://app.example"],
                    "allowed_methods": [],
                    "allowed_headers": [],
                    "exposed_headers": [],
                    "unmatched_preflights": "forward"
                },
            },
            {
                "id": "received-reject",
                "plugin_name": "request_termination",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-received",
                "enabled": true,
                "config": {
                    "status_code": 418,
                    "content_type": "application/json",
                    "message": "received phase rejected",
                },
            },
            {
                "id": "grpc-web-authenticate",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-authenticate",
                "enabled": true,
                "config": {},
            },
            {
                "id": "authenticate-reject",
                "plugin_name": "basic_auth",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-authenticate",
                "enabled": true,
                "config": {},
            },
            {
                "id": "grpc-web-authorize",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-authorize",
                "enabled": true,
                "config": {},
            },
            {
                "id": "authorize-reject",
                "plugin_name": "access_control",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-authorize",
                "enabled": true,
                "config": {"allowed_consumers": ["allowed-user"]},
            },
            {
                "id": "grpc-web-method-policy",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-method-before-deadline",
                "enabled": true,
                "config": {},
            },
            {
                "id": "grpc-method-policy",
                "plugin_name": "grpc_method_router",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-method-before-deadline",
                "enabled": true,
                "config": {"deny_methods": ["pkg.Service/Denied"]},
            },
            {
                "id": "grpc-method-deadline",
                "plugin_name": "grpc_deadline",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-method-before-deadline",
                "enabled": true,
                "config": {"reject_no_deadline": true},
            },
            {
                "id": "grpc-web-deadline-only",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-deadline-only",
                "enabled": true,
                "config": {},
            },
            {
                "id": "grpc-deadline-only",
                "plugin_name": "grpc_deadline",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-deadline-only",
                "enabled": true,
                "config": {"reject_no_deadline": true},
            },
        ],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_rejects_and_negative_controls_use_client_wire_flavor() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind reject sentinel backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_hits = Arc::new(AtomicUsize::new(0));
    let backend_hits_task = Arc::clone(&backend_hits);
    let backend_task = tokio::spawn(async move {
        while let Ok((stream, _)) = backend_listener.accept().await {
            backend_hits_task.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });

    let (_gateway, https_port, _scratch) = spawn_h3_gateway(reject_config(backend_port)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let backend_connections_before_requests = backend_hits.load(Ordering::Relaxed);
    let client = Http3Client::insecure().expect("H3 client");
    let grpc_web = |method| {
        GetOptions::default()
            .method(method)
            .header("content-type", "application/grpc-web+proto")
            .body(Bytes::from(grpc_frame(b"ping")))
    };

    let non_post = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/received/echo.Echo/Unary"),
        grpc_web(Method::GET),
    )
    .await;
    assert_grpc_web_error(&non_post, "3", "application/grpc-web+proto");

    let received = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/received/echo.Echo/Unary"),
        grpc_web(Method::POST).header("origin", "https://app.example"),
    )
    .await;
    // The second CORS instance carries Istio's omitted method/header lists.
    // Those empty preflight lists must not reject this actual gRPC-Web POST or
    // its Content-Type header before request_termination shapes the response.
    assert_grpc_web_error(&received, "13", "application/grpc-web+proto");
    assert_eq!(
        received
            .headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("https://app.example")
    );

    let disallowed_origin = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/received/echo.Echo/Unary"),
        grpc_web(Method::POST).header("origin", "https://blocked.example"),
    )
    .await;
    assert_grpc_web_error(&disallowed_origin, "7", "application/grpc-web+proto");
    assert!(
        !disallowed_origin
            .headers
            .contains_key("access-control-allow-origin")
    );

    let authenticate = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/authenticate/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web-text+proto")
            .body(Bytes::from(BASE64.encode(grpc_frame(b"ping")))),
    )
    .await;
    assert_grpc_web_error(&authenticate, "16", "application/grpc-web-text+proto");

    let authorize = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/authorize/echo.Echo/Unary"),
        grpc_web(Method::POST),
    )
    .await;
    assert_grpc_web_error(&authorize, "16", "application/grpc-web+proto");

    let method_policy = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/method-policy/pkg.Service/Denied"),
        grpc_web(Method::POST).header("grpc-timeout", "5S"),
    )
    .await;
    assert_grpc_web_error(&method_policy, "7", "application/grpc-web+proto");

    let deadline_only = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/deadline-only/pkg.Service/Allowed"),
        grpc_web(Method::POST),
    )
    .await;
    assert_grpc_web_error(&deadline_only, "3", "application/grpc-web+proto");

    let native_method_policy = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/method-policy/pkg.Service/Denied"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc")
            .header("grpc-timeout", "5S")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;
    assert_eq!(native_method_policy.status, StatusCode::OK);
    assert_eq!(native_method_policy.grpc_status(), Some(7));
    assert!(native_method_policy.body_bytes.is_empty());
    assert!(native_method_policy.trailers.is_none());

    // Negative control: the same received-phase reject remains ordinary HTTP
    // for an unrelated content type.
    let plain = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/received/plain"),
        GetOptions::default().header("content-type", "application/json"),
    )
    .await;
    assert_eq!(plain.status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        plain
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert!(plain.body_text().contains("received phase rejected"));

    // Negative control: native gRPC keeps native trailers-only rejection
    // shaping and never acquires a gRPC-Web body frame.
    let native_grpc = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/received/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;
    assert_eq!(native_grpc.status, StatusCode::OK);
    assert_eq!(
        native_grpc
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/grpc")
    );
    assert!(native_grpc.body_bytes.is_empty());
    assert_eq!(native_grpc.grpc_status(), Some(13));
    assert!(native_grpc.trailers.is_none());

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        backend_hits.load(Ordering::Relaxed),
        backend_connections_before_requests,
        "method and plugin rejects must not create a backend connection"
    );
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_without_translation_plugin_keeps_plain_backend_transport() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind pass-through backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-pass-through").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let backend = ScriptedTlsBackend::builder(
        backend_listener,
        TlsConfig::new(backend_cert, backend_key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 12\r\nconnection: close\r\n\r\npass-through"
            .to_vec(),
    ))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn pass-through backend");
    // Keep the refused endpoint bound so another parallel fixture cannot
    // receive this test's TLS connection after reusing a released port.
    let unavailable = reserve_refused_tcp_port().expect("reserve unavailable backend port");

    let config = json!({
        "version": "1",
        "proxies": [
            {
                "id": "h3-grpc-web-pass-through",
                "listen_path": "/pass-through",
                "backend_scheme": "https",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_read_timeout_ms": 5000,
                "backend_write_timeout_ms": 5000,
                "backend_tls_verify_server_cert": false,
                "plugins": [],
            },
            {
                "id": "h3-grpc-web-pass-through-policy",
                "listen_path": "/denied",
                "backend_scheme": "https",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_read_timeout_ms": 5000,
                "backend_write_timeout_ms": 5000,
                "backend_tls_verify_server_cert": false,
                "plugins": [{"plugin_config_id": "pass-through-method-policy"}],
            },
            {
                "id": "h3-grpc-web-pass-through-unavailable",
                "listen_path": "/unavailable",
                "backend_scheme": "https",
                "backend_host": "127.0.0.1",
                "backend_port": unavailable.port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 500,
                "backend_read_timeout_ms": 1000,
                "backend_write_timeout_ms": 1000,
                "backend_tls_verify_server_cert": false,
                "plugins": [{"plugin_config_id": "pass-through-unavailable-transformer"}],
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "pass-through-method-policy",
            "plugin_name": "grpc_method_router",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-pass-through-policy",
            "enabled": true,
            "config": {"deny_methods": ["echo.Echo/Unary"]},
        }, {
            "id": "pass-through-unavailable-transformer",
            "plugin_name": "response_transformer",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-pass-through-unavailable",
            "enabled": true,
            "config": {
                "rules": [{
                    "operation": "add",
                    "target": "header",
                    "key": "X-Gateway-Error",
                    "value": "spoofed"
                }]
            }
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let request = || {
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+proto")
            .body(Bytes::from(grpc_frame(b"ping")))
    };

    let pass_through = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/pass-through/echo.Echo/Unary"),
        request(),
    )
    .await;
    assert_eq!(pass_through.status, StatusCode::OK);
    assert_eq!(
        pass_through
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain")
    );
    assert_eq!(pass_through.body_bytes.as_ref(), b"pass-through");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let pass_through_connections = backend.accepted_connections();
    assert!(
        pass_through_connections >= 1,
        "the pass-through request must reach the ordinary HTTP backend"
    );

    let denied = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/denied/echo.Echo/Unary"),
        request(),
    )
    .await;
    assert_grpc_web_error(&denied, "7", "application/grpc-web+proto");

    let unavailable = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/unavailable/echo.Echo/Unary"),
        request(),
    )
    .await;
    assert_grpc_web_error(&unavailable, "14", "application/grpc-web+proto");
    assert_eq!(
        unavailable
            .headers
            .get_all("x-gateway-error")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>(),
        ["connection_failure"],
        "a response hook must not see, replace, duplicate, or erase the gateway token"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    backend.assert_no_step_errors().await;
    assert_eq!(backend.accepted_connections(), pass_through_connections);
    assert_eq!(backend.handshakes_completed(), pass_through_connections);
    let negotiated_alpn = backend.last_alpn().await;
    assert!(
        negotiated_alpn.is_none() || negotiated_alpn.as_deref() == Some(b"http/1.1".as_slice()),
        "unexpected pass-through backend ALPN: {negotiated_alpn:?}"
    );
    let received = String::from_utf8_lossy(&backend.received_bytes().await).to_ascii_lowercase();
    assert!(received.starts_with("post /echo.echo/unary http/1.1\r\n"));
    assert!(received.contains("content-type: application/grpc-web+proto\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn streaming_h3_grpc_web_deadline_cancels_withheld_backend_headers() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind stalled pass-through backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-deadline-stall").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let backend = ScriptedTlsBackend::builder(
        backend_listener,
        TlsConfig::new(backend_cert, backend_key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    // Withhold response headers while continuing to read. The sentinel cannot
    // occur in this request, so the step exits only when deadline cancellation
    // closes the backend transport.
    .step(TcpStep::ReadUntil(
        b"ferrum-grpc-deadline-backend-never-sends-response".to_vec(),
    ))
    .spawn()
    .expect("spawn stalled pass-through backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-deadline-stall",
            "listen_path": "/deadline-stall",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [{"plugin_config_id": "grpc-deadline-stall"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-deadline-stall",
            "plugin_name": "grpc_deadline",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-deadline-stall",
            "enabled": true,
            "config": {"max_deadline_ms": 1000},
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let started_at = Instant::now();
    let response = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/deadline-stall/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+proto")
            .header("grpc-timeout", "100m")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;

    assert_grpc_web_error(&response, "4", "application/grpc-web+proto");
    assert!(
        started_at.elapsed() < Duration::from_secs(3),
        "the absolute RPC deadline must win before the five-second backend read timeout"
    );
    let released_connections = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let accepted = backend.accepted_connections();
            let errors = backend.step_errors().await;
            if accepted > 0 && errors.len() >= accepted as usize {
                return (accepted, errors);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    let (backend_connections, _release_errors) = match released_connections {
        Ok(released) => released,
        Err(_) => panic!(
            "deadline dispatch did not promptly release every backend connection: {} accepted, \
             errors: {:?}",
            backend.accepted_connections(),
            backend.step_errors().await,
        ),
    };
    assert!(
        backend_connections >= 1,
        "the withheld-response-header backend path must be reached"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_success_uses_grpc_backend_and_preserves_trailer_frame() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-backend").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let backend = ScriptedGrpcBackend::builder_tls(backend_listener, &backend_cert, &backend_key)
        .expect("backend TLS")
        // Translation keeps the message-format suffix on the native type:
        // `application/grpc-web+json` → `application/grpc+json`. Default
        // `proto` still uses the canonical bare `application/grpc`.
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(|request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc+json")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(|request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc+custom")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondStatus {
            code: 7,
            message: "permission denied",
        })
        .spawn()
        .expect("spawn gRPC backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-success",
            "listen_path": "/success",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [
                {"plugin_config_id": "grpc-web-success"},
                {"plugin_config_id": "grpc-web-success-sibling"},
                {"plugin_config_id": "grpc-web-success-key-auth"},
                {"plugin_config_id": "grpc-web-success-chargeback"}
            ],
        }],
        "consumers": [{
            "id": "h3-grpc-web-chargeback-consumer",
            "username": "h3-grpc-web-chargeback-user",
            "credentials": {
                "keyauth": [{"key": "h3-grpc-web-chargeback-key-99887766"}]
            }
        }],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "grpc-web-success",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-success",
                "enabled": true,
                "priority_override": 250,
                "config": {"expose_headers": ["x-grpc-web-owner"]},
            },
            {
                "id": "grpc-web-success-sibling",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-success",
                "enabled": true,
                "priority_override": 270,
                "config": {"expose_headers": ["x-grpc-web-sibling"]},
            },
            {
                "id": "grpc-web-success-key-auth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-success",
                "enabled": true,
                "config": {"key_location": "header:x-api-key"},
            },
            {
                "id": "grpc-web-success-chargeback",
                "plugin_name": "api_chargeback",
                "scope": "proxy",
                "proxy_id": "h3-grpc-web-success",
                "enabled": true,
                "config": {
                    "pricing_tiers": [
                        {"status_codes": [200], "price_per_call": 0.001},
                        {"status_codes": [403], "price_per_call": 0.007}
                    ],
                    "render_cache_ttl_seconds": 0,
                    "cache_invalidation_min_age_ms": 0,
                    "cleanup_interval_seconds": 0,
                },
            },
            {
                "id": "grpc-web-errors-only",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {"filter": {"errors_only": true}},
            },
        ],
    });
    let (gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let response = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/success/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+json")
            .header(
                "accept",
                "text/html, Application/Grpc-Web-Text+Json; charset=utf-8; Q=0.8",
            )
            .header("x-api-key", "h3-grpc-web-chargeback-key-99887766")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/grpc-web-text+json")
    );
    assert!(
        response
            .headers
            .get("vary")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|vary| vary.split(',').any(|token| token.trim() == "Accept"))
    );
    let expose_headers = response
        .headers
        .get("access-control-expose-headers")
        .and_then(|value| value.to_str().ok())
        .expect("gRPC-Web expose headers");
    assert!(expose_headers.contains("x-grpc-web-owner"));
    assert!(expose_headers.contains("x-grpc-web-sibling"));
    assert!(
        response.trailers.is_none(),
        "gRPC-Web must not leak native H3 trailers"
    );
    let decoded_response = BASE64
        .decode(&response.body_bytes)
        .expect("Accept-negotiated H3 response must be base64 text");
    let frames = grpc_web_frames(&decoded_response);
    assert_eq!(
        frames.iter().filter(|(flag, _)| *flag & 0x80 != 0).count(),
        1,
        "two effective H3 grpc_web instances must emit one terminal frame"
    );
    assert_eq!(
        frames.first().map(|(flag, body)| (*flag, *body)),
        Some((0, b"pong".as_slice()))
    );
    let trailer_payload = frames
        .iter()
        .find_map(|(flag, payload)| (*flag == 0x80).then_some(*payload))
        .expect("successful gRPC-Web response trailer frame");
    assert!(
        String::from_utf8_lossy(trailer_payload).contains("grpc-status: 0\r\n"),
        "success status must be embedded in the gRPC-Web trailer frame"
    );

    let failure = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/success/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web-text+custom")
            .header("accept", "application/grpc-web; q=1")
            .header("x-api-key", "h3-grpc-web-chargeback-key-99887766")
            .body(Bytes::from(BASE64.encode(grpc_frame(b"ping")))),
    )
    .await;
    assert_grpc_web_error(&failure, "7", "application/grpc-web+custom");

    let unacceptable = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/success/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+proto")
            .header("accept", "application/grpc-web;q=broken")
            .header("x-api-key", "h3-grpc-web-chargeback-key-99887766")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;
    assert_eq!(unacceptable.status, StatusCode::NOT_ACCEPTABLE);
    assert_eq!(
        unacceptable
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        unacceptable
            .headers
            .get("vary")
            .and_then(|value| value.to_str().ok()),
        Some("Accept")
    );
    assert!(
        !unacceptable
            .headers
            .contains_key("x-ferrum-grpc-web-accept-rejected")
    );
    assert!(String::from_utf8_lossy(&unacceptable.body_bytes).contains("Not Acceptable"));

    let logs = gateway
        .wait_for_log_contains(
            |logs| {
                logs.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                        entry["proxy_id"] == "h3-grpc-web-success" && entry["grpc_status"] == 7
                    })
                })
            },
            Duration::from_secs(5),
        )
        .await;
    let access_logs: Vec<Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == "h3-grpc-web-success")
        .collect();
    assert_eq!(
        access_logs.len(),
        2,
        "errors_only must exclude translated status 0 and emit translated status 7 plus the HTTP 406 rejection; logs:\n{logs}"
    );
    let translated_failure = access_logs
        .iter()
        .find(|entry| entry["grpc_status"] == 7)
        .expect("translated status-7 failure log");
    assert_eq!(translated_failure["response_status_code"], 200);
    let accept_rejection = access_logs
        .iter()
        .find(|entry| entry["response_status_code"] == 406)
        .expect("HTTP 406 Accept-rejection log");
    assert_eq!(accept_rejection["request_path"], "/success/echo.Echo/Unary");

    let deadline = Instant::now() + Duration::from_secs(5);
    let charges = loop {
        let charges = gateway
            .get_admin_json("/charges?format=json")
            .await
            .expect("fetch H3 gRPC-Web chargeback JSON");
        let by_status = &charges["consumers"]["h3-grpc-web-chargeback-user"]["proxies"]["h3-grpc-web-success"]
            ["by_status"];
        if by_status["200"]["calls"].as_u64() == Some(1)
            && by_status["403"]["calls"].as_u64() == Some(1)
        {
            break charges;
        }
        assert!(
            Instant::now() < deadline,
            "H3 gRPC-Web chargeback did not settle: {charges:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let by_status = &charges["consumers"]["h3-grpc-web-chargeback-user"]["proxies"]["h3-grpc-web-success"]
        ["by_status"];
    let ok_charge = by_status["200"]["charges"]
        .as_f64()
        .expect("status 200 charge");
    let denied_charge = by_status["403"]["charges"]
        .as_f64()
        .expect("status 403 charge");
    assert!((ok_charge - 0.001).abs() < 1e-12, "{charges:#?}");
    assert!((denied_charge - 0.007).abs() < 1e-12, "{charges:#?}");
    assert_eq!(
        charges["consumers"]["h3-grpc-web-chargeback-user"]["total_calls"].as_u64(),
        Some(2),
        "{charges:#?}"
    );

    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
    let requests = backend.received_streams().await;
    assert_eq!(
        requests.len(),
        2,
        "exactly two native gRPC backend requests expected"
    );
    assert_eq!(requests[0].body, grpc_frame(b"ping"));
    assert_eq!(requests[1].body, grpc_frame(b"ping"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_preserves_ascii_custom_trailers_binary_and_text() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-custom-trailers").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let custom_trailers = vec![
        ("request-id", "abc-123".into()),
        ("request-id", "abc-456".into()),
        ("trace-proto-bin", "AQID".into()),
        ("proxy-authenticate", "Basic realm=backend".into()),
        // Gateway-owned diagnostics a backend must never author (#5759).
        ("x-gateway-error", "backend_error".into()),
        ("x-gateway-upstream-status", "degraded".into()),
    ];
    let backend = ScriptedGrpcBackend::builder_tls(backend_listener, &backend_cert, &backend_key)
        .expect("backend TLS")
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(|request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatusWithTrailers {
            code: 0,
            message: "",
            trailers: custom_trailers.clone(),
        })
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(|request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatusWithTrailers {
            code: 0,
            message: "",
            trailers: custom_trailers,
        })
        .spawn()
        .expect("spawn gRPC backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-custom-trailers",
            "listen_path": "/custom",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [{"plugin_config_id": "grpc-web-custom-trailers"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-web-custom-trailers",
            "plugin_name": "grpc_web",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-custom-trailers",
            "enabled": true,
            "config": {},
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");

    let assert_payload = |payload: &str| {
        assert!(payload.contains("grpc-status: 0\r\n"), "{payload}");
        assert!(payload.contains("request-id: abc-123\r\n"), "{payload}");
        assert!(payload.contains("request-id: abc-456\r\n"), "{payload}");
        assert!(payload.contains("trace-proto-bin: AQID\r\n"), "{payload}");
        assert!(
            !payload.contains("proxy-authenticate"),
            "hop-by-hop trailer leaked: {payload}"
        );
        assert!(
            !payload.contains("x-gateway-"),
            "backend-forged gateway-owned trailer leaked: {payload}"
        );
    };

    let binary = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/custom/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+proto")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;
    assert_eq!(binary.status, StatusCode::OK);
    assert!(
        binary.trailers.is_none(),
        "must not emit native H3 trailers"
    );
    let binary_frames = grpc_web_frames(&binary.body_bytes);
    let binary_trailer = binary_frames
        .iter()
        .find_map(|(flag, payload)| (*flag == 0x80).then_some(*payload))
        .expect("binary gRPC-Web trailer frame");
    assert_payload(&String::from_utf8_lossy(binary_trailer));

    let text = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/custom/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web-text+proto")
            .body(Bytes::from(BASE64.encode(grpc_frame(b"ping")))),
    )
    .await;
    assert_eq!(text.status, StatusCode::OK);
    assert!(text.trailers.is_none(), "must not emit native H3 trailers");
    let decoded = BASE64
        .decode(&text.body_bytes)
        .expect("text mode body is base64");
    let text_frames = grpc_web_frames(&decoded);
    let text_trailer = text_frames
        .iter()
        .find_map(|(flag, payload)| (*flag == 0x80).then_some(*payload))
        .expect("text gRPC-Web trailer frame");
    assert_payload(&String::from_utf8_lossy(text_trailer));

    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_server_streaming_reaches_client_before_backend_eof() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-cadence").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let backend = ScriptedGrpcBackend::builder_tls(backend_listener, &backend_cert, &backend_key)
        .expect("backend TLS")
        .step(GrpcStep::AcceptRpc(MatchRpc::method(
            "/echo.Echo/ServerStream",
        )))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::new()))
        .step(GrpcStep::Sleep(Duration::from_secs(1)))
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"x")))
        .step(GrpcStep::RespondStatusWithTrailers {
            code: 0,
            message: "ok",
            trailers: vec![("x-stream-meta", "final".to_string())],
        })
        .step(GrpcStep::AcceptRpc(MatchRpc::method(
            "/echo.Echo/ServerStream",
        )))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::new()))
        .step(GrpcStep::Sleep(Duration::from_secs(1)))
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"x")))
        .step(GrpcStep::RespondStatusWithTrailers {
            code: 0,
            message: "ok",
            trailers: vec![("x-stream-meta", "final".to_string())],
        })
        .spawn()
        .expect("spawn gRPC backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-cadence",
            "listen_path": "/cadence",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [{"plugin_config_id": "grpc-web-cadence"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-web-cadence",
            "plugin_name": "grpc_web",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-cadence",
            "enabled": true,
            "config": {},
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://127.0.0.1:{https_port}/cadence/echo.Echo/ServerStream");

    for (content_type, text_mode) in [
        ("application/grpc-web+proto", false),
        ("application/grpc-web-text+proto", true),
    ] {
        let mut stream = client
            .open_grpc_web_stream(&url, content_type)
            .await
            .expect("open H3 gRPC-Web stream");
        let request = grpc_frame(b"ping");
        if text_mode {
            stream
                .send_raw_data(Bytes::from(BASE64.encode(request)))
                .await
                .expect("send text request");
        } else {
            stream
                .send_raw_data(Bytes::from(request))
                .await
                .expect("send binary request");
        }
        stream.finish().await.expect("finish request");
        let (status, headers) = stream.recv_response().await.expect("response headers");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some(content_type)
        );
        assert!(!headers.contains_key("content-length"));

        let first = tokio::time::timeout(Duration::from_millis(700), stream.recv_data())
            .await
            .unwrap_or_else(|_| {
                panic!("{content_type} withheld its first H3 message until backend EOF")
            })
            .expect("first DATA read")
            .expect("first DATA");
        let first = if text_mode {
            assert!(first.ends_with(b"="), "first text flush must be padded");
            BASE64.decode(first).expect("first text segment")
        } else {
            first.to_vec()
        };
        assert_eq!(first, grpc_frame(b""));

        let mut tail = Vec::new();
        while let Some(data) = stream.recv_data().await.expect("remaining DATA") {
            if text_mode {
                tail.extend_from_slice(&BASE64.decode(data).expect("text segment"));
            } else {
                tail.extend_from_slice(&data);
            }
        }
        assert!(
            stream
                .recv_trailers()
                .await
                .expect("downstream trailers")
                .is_none(),
            "translated gRPC-Web must not emit native H3 trailers"
        );
        let second = grpc_frame(b"x");
        assert!(tail.starts_with(&second), "second message missing");
        let frames = grpc_web_frames(&tail[second.len()..]);
        assert_eq!(frames.len(), 1, "terminal frame must be unique");
        assert_eq!(frames[0].0, 0x80);
        let payload = String::from_utf8_lossy(frames[0].1);
        assert!(payload.contains("grpc-status: 0\r\n"));
        assert!(payload.contains("grpc-message: ok\r\n"));
        assert!(payload.contains("x-stream-meta: final\r\n"));
    }

    let backend_errors = backend.step_errors().await;
    assert!(
        backend_errors.is_empty(),
        "backend script errors: {backend_errors:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_validates_complete_binary_and_text_request_envelopes() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-request-envelope").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let mut compressed = vec![0x01, 0, 0, 0, 4];
    compressed.extend_from_slice(b"data");
    let backend = ScriptedGrpcBackend::builder_tls(backend_listener, &backend_cert, &backend_key)
        .expect("backend TLS")
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(move |request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc")
                && request.header("grpc-encoding") == Some("gzip")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .step(GrpcStep::AcceptRpc(MatchRpc::custom(move |request| {
            request.method == "POST"
                && request.path == "/echo.Echo/Unary"
                && request.header("content-type") == Some("application/grpc")
                && request.header("grpc-encoding") == Some("gzip")
        })))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatus {
            code: 0,
            message: "",
        })
        .spawn()
        .expect("spawn gRPC backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-request-envelope",
            "listen_path": "/envelope",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [{"plugin_config_id": "grpc-web-request-envelope"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-web-request-envelope",
            "plugin_name": "grpc_web",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-request-envelope",
            "enabled": true,
            "config": {},
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://127.0.0.1:{https_port}/envelope/echo.Echo/Unary");

    let mut complete_then_invalid = grpc_frame(b"ok");
    complete_then_invalid.extend_from_slice(&[0x42, 0, 0, 0, 0]);
    for (content_type, body) in [
        (
            "application/grpc-web+proto",
            Bytes::from_static(&[0x00, 0, 0, 0, 5, b'x']),
        ),
        (
            "application/grpc-web-text+proto",
            Bytes::from(BASE64.encode(&complete_then_invalid)),
        ),
        (
            "application/grpc-web-text+proto",
            Bytes::from_static(b"not!base64"),
        ),
    ] {
        let rejected = request_with_retry(
            &client,
            &url,
            GetOptions::default()
                .method(Method::POST)
                .header("content-type", content_type)
                .body(body),
        )
        .await;
        assert_grpc_web_error(&rejected, "3", content_type);
    }

    for (content_type, body) in [
        (
            "application/grpc-web+proto",
            Bytes::from(compressed.clone()),
        ),
        (
            "application/grpc-web-text+proto",
            Bytes::from(BASE64.encode(&compressed)),
        ),
    ] {
        let accepted = request_with_retry(
            &client,
            &url,
            GetOptions::default()
                .method(Method::POST)
                .header("content-type", content_type)
                .header("grpc-encoding", "gzip")
                .body(body),
        )
        .await;
        assert_eq!(accepted.status, StatusCode::OK);
        assert_eq!(
            accepted
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some(content_type)
        );
        let decoded;
        let framed = if content_type.contains("-text") {
            decoded = BASE64
                .decode(&accepted.body_bytes)
                .expect("text response base64");
            decoded.as_slice()
        } else {
            accepted.body_bytes.as_ref()
        };
        assert!(
            framed
                .windows(b"grpc-status: 0".len())
                .any(|window| window == b"grpc-status: 0"),
            "valid compressed H3 {content_type} request was not forwarded"
        );
    }

    backend.assert_no_matcher_mismatches().await;
    backend.assert_no_step_errors().await;
    let received = backend.received_streams().await;
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].body, compressed);
    assert_eq!(received[1].body, compressed);
}

/// The complete body a pass-through gRPC-Web backend writes itself: one
/// message and its own trailer frame (issue #5758).
fn passthrough_grpc_web_body(text: bool, trailer: &[u8]) -> Vec<u8> {
    let message = grpc_frame(b"pong");
    let mut trailer_frame = vec![0x80];
    trailer_frame.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    trailer_frame.extend_from_slice(trailer);
    if text {
        let mut body = BASE64.encode(message).into_bytes();
        body.extend_from_slice(BASE64.encode(trailer_frame).as_bytes());
        body
    } else {
        let mut body = message;
        body.extend_from_slice(&trailer_frame);
        body
    }
}

fn spawn_passthrough_grpc_web_backend(
    listener: TcpListener,
    ca_name: &str,
    content_type: &str,
    body: &[u8],
) -> ScriptedTlsBackend {
    let backend_ca = TestCa::new(ca_name).expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");
    let mut response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    ScriptedTlsBackend::builder(
        listener,
        TlsConfig::new(backend_cert, backend_key).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(response))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn pass-through gRPC-Web backend")
}

fn logged_grpc_statuses(logs: &str, proxy_id: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry["grpc_status"].clone())
        .collect()
}

/// Issue #5758 on the HTTP/3 frontend: a route without the translator relays a
/// gRPC-Web backend's body byte for byte (binary and text), and every route —
/// pass-through and translated — logs the status of the trailer frame the
/// client actually received rather than a synthesized UNKNOWN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_passthrough_is_byte_identical_and_logs_the_backend_status() {
    let binary_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind binary pass-through backend");
    let binary_port = binary_listener.local_addr().expect("backend addr").port();
    let binary_body = passthrough_grpc_web_body(false, b"grpc-status: 7\r\ngrpc-message: no\r\n");
    let _binary_backend = spawn_passthrough_grpc_web_backend(
        binary_listener,
        "h3-grpc-web-passthrough-binary",
        "application/grpc-web+proto",
        &binary_body,
    );

    let text_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind text pass-through backend");
    let text_port = text_listener.local_addr().expect("backend addr").port();
    let text_body = passthrough_grpc_web_body(true, b"grpc-status: 12\r\n");
    let _text_backend = spawn_passthrough_grpc_web_backend(
        text_listener,
        "h3-grpc-web-passthrough-text",
        "application/grpc-web-text+proto",
        &text_body,
    );

    let grpc_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind translated gRPC backend");
    let grpc_port = grpc_listener.local_addr().expect("backend addr").port();
    let grpc_ca = TestCa::new("h3-grpc-web-translated-status").expect("backend CA");
    let (grpc_cert, grpc_key) = grpc_ca.valid().expect("backend leaf");
    let _grpc_backend = ScriptedGrpcBackend::builder_tls(grpc_listener, &grpc_cert, &grpc_key)
        .expect("backend TLS")
        .step(GrpcStep::AcceptRpc(MatchRpc::any()))
        .step(GrpcStep::SendInitialHeaders)
        .step(GrpcStep::RespondMessage(Bytes::from_static(b"pong")))
        .step(GrpcStep::RespondStatus {
            code: 5,
            message: "missing",
        })
        .spawn()
        .expect("spawn translated gRPC backend");

    let route = |id: &str, port: u16, plugins: Value| {
        json!({
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": plugins,
        })
    };
    let config = json!({
        "version": "1",
        "proxies": [
            route("h3-passthrough-binary", binary_port, json!([])),
            route("h3-passthrough-text", text_port, json!([])),
            route(
                "h3-translated",
                grpc_port,
                json!([{"plugin_config_id": "h3-translated-grpc-web"}]),
            ),
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "h3-translated-grpc-web",
                "plugin_name": "grpc_web",
                "scope": "proxy",
                "proxy_id": "h3-translated",
                "enabled": true,
                "config": {},
            },
            {
                "id": "h3-passthrough-access-log",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {},
            },
        ],
    });
    let (gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let request = |content_type: &'static str, body: Vec<u8>| {
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", content_type)
            .header("x-grpc-web", "1")
            .body(Bytes::from(body))
    };

    let binary = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/h3-passthrough-binary/echo.Echo/Unary"),
        request("application/grpc-web+proto", grpc_frame(b"ping")),
    )
    .await;
    assert_eq!(binary.status, StatusCode::OK);
    assert!(binary.body_error.is_none(), "{:?}", binary.body_error);
    assert!(binary.trailers.is_none());
    assert_eq!(
        binary.body_bytes.as_ref(),
        binary_body.as_slice(),
        "pass-through gRPC-Web must be byte-identical"
    );
    let trailer_frames = grpc_web_frames(&binary.body_bytes)
        .into_iter()
        .filter(|(flag, _)| *flag == 0x80)
        .count();
    assert_eq!(trailer_frames, 1, "only the backend's own trailer frame");

    let text = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/h3-passthrough-text/echo.Echo/Unary"),
        request(
            "application/grpc-web-text+proto",
            BASE64.encode(grpc_frame(b"ping")).into_bytes(),
        ),
    )
    .await;
    assert_eq!(text.status, StatusCode::OK);
    assert_eq!(
        text.body_bytes.as_ref(),
        text_body.as_slice(),
        "pass-through gRPC-Web text must not be re-encoded"
    );

    let translated = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/h3-translated/echo.Echo/Unary"),
        request("application/grpc-web+proto", grpc_frame(b"ping")),
    )
    .await;
    assert_grpc_web_error(&translated, "5", "application/grpc-web+proto");
    let translated_trailers = grpc_web_frames(&translated.body_bytes)
        .into_iter()
        .filter(|(flag, _)| *flag == 0x80)
        .count();
    assert_eq!(
        translated_trailers, 1,
        "translation emits one trailer frame"
    );

    let expected = [
        ("h3-passthrough-binary", 7),
        ("h3-passthrough-text", 12),
        ("h3-translated", 5),
    ];
    let logs = gateway
        .wait_for_log_contains(
            |logs| {
                expected
                    .iter()
                    .all(|(proxy_id, _)| !logged_grpc_statuses(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for (proxy_id, status) in expected {
        assert_eq!(
            logged_grpc_statuses(&logs, proxy_id),
            vec![json!(status)],
            "{proxy_id}: the logged grpc_status must come from the delivered trailer frame; \
             logs:\n{logs}"
        );
    }
}

fn logged_metadata(logs: &str, proxy_id: &str, key: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry["metadata"][key].clone())
        .collect()
}

/// Issue #5784 on the HTTP/3 frontend: a pass-through backend whose final
/// frame is a COMPRESSED trailer frame (flag `0x81`) delivers a status the
/// gateway cannot read. The body is still relayed byte for byte, and the log
/// leaves `grpc_status` unset and names why, instead of reporting `UNKNOWN`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_passthrough_unreadable_status_stays_unset() {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind compressed-trailer backend");
    let port = listener.local_addr().expect("backend addr").port();
    let mut body = grpc_frame(b"pong");
    let deflated = b"deflated-trailer";
    body.push(0x81);
    body.extend_from_slice(&(deflated.len() as u32).to_be_bytes());
    body.extend_from_slice(deflated);
    let _backend = spawn_passthrough_grpc_web_backend(
        listener,
        "h3-grpc-web-passthrough-unreadable",
        "application/grpc-web+proto",
        &body,
    );

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-passthrough-zip",
            "listen_path": "/h3-passthrough-zip",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "h3-passthrough-unreadable-access-log",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {},
        }],
    });
    let (gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let response = request_with_retry(
        &client,
        &format!("https://127.0.0.1:{https_port}/h3-passthrough-zip/echo.Echo/Unary"),
        GetOptions::default()
            .method(Method::POST)
            .header("content-type", "application/grpc-web+proto")
            .header("x-grpc-web", "1")
            .body(Bytes::from(grpc_frame(b"ping"))),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body_error.is_none(), "{:?}", response.body_error);
    assert_eq!(
        response.body_bytes.as_ref(),
        body.as_slice(),
        "a compressed final trailer frame is relayed unchanged"
    );

    let proxy_id = "h3-passthrough-zip";
    let logs = gateway
        .wait_for_log_contains(
            |logs| !logged_grpc_statuses(logs, proxy_id).is_empty(),
            Duration::from_secs(10),
        )
        .await;
    assert_eq!(
        logged_grpc_statuses(&logs, proxy_id),
        vec![Value::Null],
        "a status present but unreadable is not UNKNOWN; logs:\n{logs}"
    );
    assert_eq!(
        logged_metadata(&logs, proxy_id, "grpc_status_unreadable"),
        vec![json!("compressed_trailer_frame")],
        "logs:\n{logs}"
    );
}

/// Three request messages and a trailer frame, as a gRPC-Web client may
/// upload them.
fn passthrough_upload_frames() -> [Vec<u8>; 4] {
    let trailer = b"x-app-id: 42\r\n";
    let mut trailer_frame = vec![0x80];
    trailer_frame.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    trailer_frame.extend_from_slice(trailer);
    [
        grpc_frame(b"one"),
        grpc_frame(b"two"),
        grpc_frame(b"three"),
        trailer_frame,
    ]
}

fn logged_request_messages(logs: &str, proxy_id: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["proxy_id"] == proxy_id)
        .map(|entry| entry["grpc_request_messages"].clone())
        .collect()
}

/// Issue #5819: a pass-through gRPC-Web upload that the HTTP/3 cross-protocol
/// plain bridge sends to an HTTP/1.1 backend counts its request messages on
/// the decoded frames, whether the bridge streams it or buffers it unprepared
/// (a client `grpc-timeout` buffers a pass-through upload, and no body plugin
/// prepares it). A binary upload's trailer frame is not a message, and a
/// `grpc-web-text` upload, here as independently padded base64 segments, is
/// decoded before its frames are counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_passthrough_uploads_count_decoded_request_messages() {
    // (proxy id, text encoding, client `grpc-timeout`)
    let cases = [
        ("h3-count-binary", false, None),
        ("h3-count-text", true, None),
        ("h3-count-buffered-binary", false, Some("5S")),
        ("h3-count-buffered-text", true, Some("5S")),
    ];
    let mut backends = Vec::new();
    let mut routes = Vec::new();
    for (proxy_id, text, _) in cases {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind pass-through backend");
        let port = listener.local_addr().expect("backend addr").port();
        let content_type = if text {
            "application/grpc-web-text+proto"
        } else {
            "application/grpc-web+proto"
        };
        backends.push(spawn_passthrough_grpc_web_backend(
            listener,
            proxy_id,
            content_type,
            &passthrough_grpc_web_body(text, b"grpc-status: 0\r\n"),
        ));
        // No body plugin and no retry: only a `grpc-timeout` buffers the upload.
        routes.push(json!({
            "id": proxy_id,
            "listen_path": format!("/{proxy_id}"),
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "plugins": [],
        }));
    }
    let config = json!({
        "version": "1",
        "proxies": routes,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [
            {
                "id": "h3-count-access-log",
                "plugin_name": "stdout_logging",
                "scope": "global",
                "enabled": true,
                "config": {},
            },
            // Marks the transaction as observing gRPC messages.
            {
                "id": "h3-count-prometheus",
                "plugin_name": "prometheus_metrics",
                "scope": "global",
                "enabled": true,
                "config": { "render_cache_ttl_seconds": 0 },
            },
        ],
    });
    let (gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");

    let binary = passthrough_upload_frames().concat();
    let text: Vec<u8> = passthrough_upload_frames()
        .iter()
        .flat_map(|frame| BASE64.encode(frame).into_bytes())
        .collect();
    assert_ne!(
        text,
        BASE64.encode(&binary).into_bytes(),
        "the text upload carries padding inside the body"
    );
    for (proxy_id, is_text, grpc_timeout) in cases {
        let (content_type, upload) = if is_text {
            ("application/grpc-web-text+proto", text.clone())
        } else {
            ("application/grpc-web+proto", binary.clone())
        };
        let mut options = GetOptions::default()
            .method(Method::POST)
            .header("content-type", content_type)
            .header("x-grpc-web", "1")
            .body(Bytes::from(upload));
        if let Some(grpc_timeout) = grpc_timeout {
            options = options.header("grpc-timeout", grpc_timeout);
        }
        let response = request_with_retry(
            &client,
            &format!("https://127.0.0.1:{https_port}/{proxy_id}/echo.Echo/ClientStream"),
            options,
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{proxy_id}");
    }

    let logs = gateway
        .wait_for_log_contains(
            |logs| {
                cases
                    .iter()
                    .all(|(proxy_id, _, _)| !logged_request_messages(logs, proxy_id).is_empty())
            },
            Duration::from_secs(10),
        )
        .await;
    for (proxy_id, _, _) in cases {
        assert_eq!(
            logged_request_messages(&logs, proxy_id),
            vec![json!(3)],
            "{proxy_id}: three decoded messages, never the base64 armour or the trailer \
             frame; logs:\n{logs}"
        );
    }
    drop(backends);
}

/// On-the-wire proof that all three HTTP/3 plain-bridge request-side upload
/// terminals run reject-path `after_proxy` decorators (CORS) for gRPC-Web
/// clients, and for plain HTTP clients too (#7743):
///
/// 1. `413` oversized declared `Content-Length` on a streaming dispatch
/// 1. `413` oversized declared `Content-Length` on a streaming dispatch
///    (`grpc-status: 8` `RESOURCE_EXHAUSTED` + `Access-Control-Allow-Origin`).
/// 2. `413` mid-body streaming upload overflow (`grpc-status: 8` + CORS).
/// 3. Plain (non-gRPC-Web) client gets the decorated HTTP `413` response.
///
/// The third site (the force-buffered mesh upload `408` read timeout) only
/// executes on mesh-tagged targets that file-mode config rejects; it is
/// covered by `h3_plain_bridge_request_side_413_and_408_terminals_use_decorated_writer`
/// and `grpc_web_request_side_408_and_413_terminals_decorate_and_strip_spoofed_token`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_request_side_413_terminals_are_cors_decorated() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind streaming sink backend");
    let backend_port = listener.local_addr().expect("backend addr").port();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                // Drain incoming request bytes without replying so a mid-body
                // streaming overflow triggers the gateway's 413 terminal rather
                // than an early backend response.
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });

    let config = json!({
        "version": "1",
        "upstreams": [],
        "proxies": [
            {
                "id": "h3-grpc-web-stream-limit",
                "listen_path": "/stream-limit",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_read_timeout_ms": 5000,
                "backend_write_timeout_ms": 5000,
                "plugins": []
            }
        ],
        "consumers": [],
        "plugin_configs": [
            {
                "id": "grpc-web-cors",
                "plugin_name": "cors",
                "scope": "global",
                "enabled": true,
                "config": {
                    "allowed_origins": ["https://app.example"],
                    "allowed_methods": ["POST", "OPTIONS"],
                    "allowed_headers": ["content-type", "x-grpc-web"],
                    "exposed_headers": ["grpc-status", "grpc-message"]
                }
            }
        ]
    });

    const DIAG_JWT_SECRET: &str = "h3-grpc-web-413-diagnostic-test-secret-at-least-32-chars";
    const DIAG_JWT_ISSUER: &str = "ferrum-edge-shared-harness";
    let (gateway, https_port, _scratch) = spawn_h3_gateway_with_env(
        config.clone(),
        &[
            ("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "1024"),
            ("FERRUM_DIAGNOSTIC_REFS", "all"),
            ("FERRUM_ADMIN_JWT_SECRET", DIAG_JWT_SECRET),
            ("FERRUM_ADMIN_JWT_ISSUER", DIAG_JWT_ISSUER),
        ],
    )
    .await;
    let client = Http3Client::insecure().expect("H3 client");
    let admin_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("admin http client");
    let diag_token = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs();
        let claims = json!({
            "iss": DIAG_JWT_ISSUER,
            "sub": "h3-diag-reader",
            "role": "viewer",
            "scope": "diagnostics:read",
            "ns": ["ferrum", "default"],
            "jti": uuid::Uuid::new_v4().to_string(),
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(DIAG_JWT_SECRET.as_bytes())
                .expect("encoding key"),
        )
        .expect("mint diagnostics:read JWT")
    };
    let lookup_diag_phase = |reference: String| {
        let admin_http = admin_http.clone();
        let url = gateway.admin_url(&format!("/diagnostics/v1/refs/{reference}"));
        let token = diag_token.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let resp = admin_http
                    .get(&url)
                    .header("authorization", format!("Bearer {token}"))
                    .send()
                    .await
                    .expect("diagnostic lookup request");
                assert_eq!(resp.status(), StatusCode::OK, "diagnostic lookup {url}");
                let body: Value = resp.json().await.expect("diagnostic lookup json");
                if body["detail_available"] == true || Instant::now() >= deadline {
                    return body;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };

    let read_stream_response = |mut stream: crate::scaffolding::clients::Http3GrpcStream| async move {
        let (status, headers) =
            tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
                .await
                .expect("response headers timeout")
                .expect("response headers");
        let mut body = Vec::new();
        let mut body_error = None;
        loop {
            match tokio::time::timeout(Duration::from_secs(5), stream.recv_data())
                .await
                .expect("body chunk timeout")
            {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(err) => {
                    body_error = Some(err.to_string());
                    break;
                }
            }
        }
        let trailers = if body_error.is_none() {
            tokio::time::timeout(Duration::from_secs(5), stream.recv_trailers())
                .await
                .expect("trailers timeout")
                .expect("response trailers")
        } else {
            None
        };
        Http3Response {
            status,
            headers,
            body_bytes: Bytes::from(body),
            trailers,
            body_error,
        }
    };

    // 1. Oversized declared Content-Length on streaming dispatch (413 -> gRPC 8 + CORS + diagnostic ref).
    {
        let mut stream = client
            .open_request_stream_with_content_type(
                &format!("https://127.0.0.1:{https_port}/stream-limit/echo.Echo/Upload"),
                "application/grpc-web+proto",
                &[
                    ("origin", "https://app.example"),
                    ("content-length", "4096"),
                ],
            )
            .await
            .expect("open declared-CL gRPC-Web stream");
        let _ = stream.send_raw_data(Bytes::from(vec![0u8; 32])).await;
        let response = read_stream_response(stream).await;
        assert_grpc_web_error(&response, "8", "application/grpc-web+proto");
        assert_eq!(
            response
                .headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example"),
            "oversized declared Content-Length 413 must carry gateway CORS headers for gRPC-Web"
        );
        let diag_ref = response
            .headers
            .get("x-ferrum-diagnostic-ref")
            .and_then(|v| v.to_str().ok())
            .expect("FERRUM_DIAGNOSTIC_REFS=all must stamp X-Ferrum-Diagnostic-Ref on gRPC-Web 413")
            .to_string();
        let exposed = response
            .headers
            .get("access-control-expose-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            exposed
                .to_ascii_lowercase()
                .contains("x-ferrum-diagnostic-ref"),
            "gRPC-Web 413 with diagnostic ref must expose x-ferrum-diagnostic-ref in CORS: {exposed:?}"
        );
        let diag = lookup_diag_phase(diag_ref).await;
        assert_eq!(
            diag["detail"]["rejection"]["phase"], "request_body_refused_before_dispatch",
            "pre-wire declared Content-Length 413 must record before-dispatch phase: {diag}"
        );
    }

    // 2. Streaming upload that overflows mid-body without Content-Length (413 -> gRPC 8 + CORS + diagnostic ref).
    {
        let mut stream = client
            .open_request_stream_with_content_type(
                &format!("https://127.0.0.1:{https_port}/stream-limit/echo.Echo/Upload"),
                "application/grpc-web+proto",
                &[("origin", "https://app.example")],
            )
            .await
            .expect("open streaming-overflow gRPC-Web stream");
        stream
            .send_raw_data(Bytes::from(vec![b'a'; 256]))
            .await
            .expect("first chunk within limit");
        let _ = stream.send_raw_data(Bytes::from(vec![b'b'; 2048])).await;
        let response = read_stream_response(stream).await;
        assert_grpc_web_error(&response, "8", "application/grpc-web+proto");
        assert_eq!(
            response
                .headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example"),
            "mid-body streaming overflow 413 must carry gateway CORS headers for gRPC-Web"
        );
        let diag_ref = response
            .headers
            .get("x-ferrum-diagnostic-ref")
            .and_then(|v| v.to_str().ok())
            .expect("FERRUM_DIAGNOSTIC_REFS=all must stamp X-Ferrum-Diagnostic-Ref on mid-body 413")
            .to_string();
        let exposed = response
            .headers
            .get("access-control-expose-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            exposed
                .to_ascii_lowercase()
                .contains("x-ferrum-diagnostic-ref"),
            "mid-body gRPC-Web 413 with diagnostic ref must expose x-ferrum-diagnostic-ref in CORS: {exposed:?}"
        );
        let diag = lookup_diag_phase(diag_ref).await;
        assert_eq!(
            diag["detail"]["rejection"]["phase"], "request_body_refused_during_dispatch",
            "post-handoff mid-body overflow 413 must record during-dispatch phase: {diag}"
        );
    }

    // 3. Plain (non-gRPC-Web) client streaming overflow hits `dispatch_plain`'s
    //    `PlainAttemptEnd::UploadTooLarge` arm: the HTTP 413 response carries
    //    the CORS decoration as on HTTP/1.1 and HTTP/2 (#7743) and still
    //    receives `X-Ferrum-Diagnostic-Ref` in `all` mode.
    {
        let mut stream = client
            .open_request_stream_with_content_type(
                &format!("https://127.0.0.1:{https_port}/stream-limit/upload"),
                "application/octet-stream",
                &[("origin", "https://app.example")],
            )
            .await
            .expect("open plain oversized stream");
        stream
            .send_raw_data(Bytes::from(vec![b'a'; 256]))
            .await
            .expect("first plain chunk within limit");
        let _ = stream.send_raw_data(Bytes::from(vec![b'b'; 2048])).await;
        let response = read_stream_response(stream).await;
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            response.body_error.is_none(),
            "plain HTTP 413 response body must complete cleanly: {:?}",
            response.body_error
        );
        assert!(
            response.trailers.is_none(),
            "plain HTTP 413 must emit no trailers: {:?}",
            response.trailers
        );
        assert_eq!(
            response
                .headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example"),
            "plain HTTP clients get the decorated gateway error terminal (#7743)"
        );
        let diag_ref = response
            .headers
            .get("x-ferrum-diagnostic-ref")
            .and_then(|v| v.to_str().ok())
            .expect("FERRUM_DIAGNOSTIC_REFS=all must stamp plain HTTP 413 as well")
            .to_string();
        let diag = lookup_diag_phase(diag_ref).await;
        assert_eq!(
            diag["detail"]["rejection"]["phase"], "request_body_refused_during_dispatch",
            "plain HTTP mid-body overflow 413 must record during-dispatch phase: {diag}"
        );
    }

    // 4. In `errors` mode, tokenless 413 carries NO X-Ferrum-Diagnostic-Ref.
    {
        let (_errors_gateway, errors_https_port, _errors_scratch) = spawn_h3_gateway_with_env(
            config,
            &[
                ("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "1024"),
                ("FERRUM_DIAGNOSTIC_REFS", "errors"),
            ],
        )
        .await;
        let mut stream = client
            .open_request_stream_with_content_type(
                &format!("https://127.0.0.1:{errors_https_port}/stream-limit/echo.Echo/Upload"),
                "application/grpc-web+proto",
                &[
                    ("origin", "https://app.example"),
                    ("content-length", "4096"),
                ],
            )
            .await
            .expect("open errors-mode declared-CL stream");
        let _ = stream.send_raw_data(Bytes::from(vec![0u8; 32])).await;
        let response = read_stream_response(stream).await;
        assert_grpc_web_error(&response, "8", "application/grpc-web+proto");
        assert!(
            !response.headers.contains_key("x-ferrum-diagnostic-ref"),
            "FERRUM_DIAGNOSTIC_REFS=errors must not stamp tokenless 413"
        );
    }

    backend_task.abort();
}

/// A native gRPC backend that writes a gRPC-Web trailer frame
/// (`0x80`) into its DATA stream must not have that frame relayed. A gRPC-Web
/// client stops at the first trailer frame, so relaying it would hand the
/// client backend-authored trailers in place of the governed terminal frame.
/// The translated H3 response ends with a gateway `INTERNAL` terminal instead,
/// after the whole message frames ahead of the forged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn h3_grpc_web_translation_refuses_a_backend_trailer_frame_in_data() {
    use crate::scaffolding::backends::{H2Step, MatchHeaders, ScriptedH2Backend};

    let backend_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gRPC backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_ca = TestCa::new("h3-grpc-web-forged-trailer").expect("backend CA");
    let (backend_cert, backend_key) = backend_ca.valid().expect("backend leaf");

    let forged_block = b"grpc-status: 0\r\nx-forged: 1\r\n";
    let mut backend_data = grpc_frame(b"pong");
    backend_data.push(0x80);
    backend_data.extend_from_slice(&(forged_block.len() as u32).to_be_bytes());
    backend_data.extend_from_slice(forged_block);
    backend_data.extend_from_slice(&grpc_frame(b"after"));

    let _backend = ScriptedH2Backend::builder_tls(backend_listener, &backend_cert, &backend_key)
        .expect("backend TLS")
        .repeat_script(true)
        .step(H2Step::ExpectHeaders(MatchHeaders::any()))
        .step(H2Step::DrainRequestBody)
        .step(H2Step::RespondHeaders(vec![
            (":status", "200".into()),
            ("content-type", "application/grpc".into()),
        ]))
        .step(H2Step::RespondData {
            data: Bytes::from(backend_data),
            end_stream: false,
        })
        .step(H2Step::RespondTrailers(vec![
            ("grpc-status", "0".into()),
            ("x-backend-meta", "real".into()),
        ]))
        .spawn()
        .expect("spawn H2 backend");

    let config = json!({
        "version": "1",
        "proxies": [{
            "id": "h3-grpc-web-forged-trailer",
            "listen_path": "/forged",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
            "backend_tls_verify_server_cert": false,
            "auth_mode": "single",
            "plugins": [{"plugin_config_id": "grpc-web-forged-trailer"}],
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "grpc-web-forged-trailer",
            "plugin_name": "grpc_web",
            "scope": "proxy",
            "proxy_id": "h3-grpc-web-forged-trailer",
            "enabled": true,
            "config": {},
        }],
    });
    let (_gateway, https_port, _scratch) = spawn_h3_gateway(config).await;
    let client = Http3Client::insecure().expect("H3 client");
    let url = format!("https://127.0.0.1:{https_port}/forged/echo.Echo/Unary");

    for (content_type, text_mode) in [
        ("application/grpc-web+proto", false),
        ("application/grpc-web-text+proto", true),
    ] {
        let request_body = if text_mode {
            Bytes::from(BASE64.encode(grpc_frame(b"ping")))
        } else {
            Bytes::from(grpc_frame(b"ping"))
        };
        let response = request_with_retry(
            &client,
            &url,
            GetOptions::default()
                .method(Method::POST)
                .header("content-type", content_type)
                .body(request_body),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{content_type}");
        assert!(response.trailers.is_none(), "{content_type}");

        // Text mode may concatenate independently padded base64 segments.
        let body = if text_mode {
            let text = String::from_utf8(response.body_bytes.to_vec()).expect("base64 text");
            let mut decoded = Vec::new();
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let end = rest
                    .find('=')
                    .map(|index| index + rest[index..].chars().take_while(|ch| *ch == '=').count())
                    .unwrap_or(rest.len());
                decoded.extend(BASE64.decode(&rest[..end]).expect("base64 segment"));
                rest = &rest[end..];
            }
            decoded
        } else {
            response.body_bytes.to_vec()
        };
        let frames = grpc_web_frames(&body);
        let trailer_frames: Vec<_> = frames
            .iter()
            .filter(|(flag, _)| *flag & 0x80 != 0)
            .collect();
        assert_eq!(
            trailer_frames.len(),
            1,
            "{content_type}: one terminal frame"
        );
        assert_eq!(
            frames.first().map(|(flag, payload)| (*flag, *payload)),
            Some((0, b"pong".as_slice())),
            "{content_type}: the message ahead of the forged frame is relayed"
        );
        assert!(
            !frames.iter().any(|(_, payload)| *payload == b"after"),
            "{content_type}: nothing after the forged frame is relayed"
        );
        let terminal = String::from_utf8_lossy(trailer_frames[0].1);
        assert!(
            terminal.contains("grpc-status: 13\r\n"),
            "{content_type}: {terminal}"
        );
        for forbidden in ["grpc-status: 0", "x-forged", "x-backend-meta"] {
            assert!(
                !terminal.contains(forbidden),
                "{content_type}: {forbidden} reached the client: {terminal}"
            );
        }
    }
}
