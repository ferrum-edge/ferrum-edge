//! Functional Tests for Circuit Breaker and Retry Logic (E2E)
//!
//! Tests that were previously only covered by unit tests:
//! - Circuit breaker opens after consecutive failures, then half-opens and recovers
//! - Retry logic retries on connect failure and retryable status codes
//! - Retry respects max_retries and retryable_methods
//!
//! Uses database mode with SQLite via the shared `TestGateway` harness. A
//! controllable backend simulates failures.
//!
//! Run with: cargo test --test functional_tests -- --ignored --nocapture functional_circuit_breaker

use crate::scaffolding::port_registry::TestSocket;

use crate::common::TestGateway;
use crate::scaffolding::ports::reserve_refused_tcp_port;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// Database-mode admin writes are observed by the proxy through the poller.
/// Ten seconds proved too tight when the hosted application shard ran 578
/// tests concurrently; keep the wait bounded but allow scheduler contention.
const PROXY_ROUTE_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// Controllable backend (specific to these tests — the shared echo helpers
// return fixed responses; circuit-breaker/retry coverage needs a backend
// that can toggle between 200 and 500 at runtime and count requests).
// Listener is held inside the spawned task (no bind-drop-rebind race).
// ============================================================================

async fn start_controllable_backend(
    fail_flag: Arc<AtomicBool>,
    request_count: Arc<AtomicU32>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let fail = fail_flag.clone();
            let count = request_count.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
                let (reader, mut writer) = socket.into_split();
                let mut buf_reader = tokio::io::BufReader::new(reader);
                let mut line = String::new();

                if buf_reader.read_line(&mut line).await.is_err() {
                    return;
                }

                loop {
                    line.clear();
                    if buf_reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }

                count.fetch_add(1, Ordering::SeqCst);

                let (status, body) = if fail.load(Ordering::SeqCst) {
                    (
                        "500 Internal Server Error",
                        r#"{"error":"backend failure"}"#,
                    )
                } else {
                    ("200 OK", r#"{"status":"ok"}"#)
                };

                let response = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = writer.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, handle)
}

async fn spawn_gateway() -> TestGateway {
    TestGateway::builder()
        .mode_database_sqlite()
        .log_level("debug")
        .db_poll_interval_seconds(2)
        .capture_output()
        .spawn()
        .await
        .expect("start gateway")
}

async fn wait_for_proxy_route(
    client: &reqwest::Client,
    gateway: &mut TestGateway,
    path: &str,
    timeout: Duration,
) -> reqwest::Response {
    let url = gateway.proxy_url(path);
    let deadline = Instant::now() + timeout;
    let mut last_status = None;
    loop {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().as_u16() != 404 => return resp,
            Ok(resp) => {
                last_status = Some(resp.status());
            }
            Err(err) => {
                eprintln!("waiting for proxy route {url}: {err}");
            }
        }

        if !gateway.is_running() {
            panic!(
                "gateway exited while waiting for proxy route {url}; last status: \
                 {last_status:?}\n--- captured gateway output ---\n{}",
                gateway.diagnostic_captured_output()
            );
        }
        if Instant::now() >= deadline {
            panic!(
                "proxy route {url} did not load within {timeout:?}; last status: \
                 {last_status:?}\n--- captured gateway output ---\n{}",
                gateway.diagnostic_captured_output()
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// ============================================================================
// Circuit Breaker Test
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_circuit_breaker_opens_and_recovers() {
    let fail_flag = Arc::new(AtomicBool::new(false));
    let request_count = Arc::new(AtomicU32::new(0));
    let (backend_port, _backend) =
        start_controllable_backend(fail_flag.clone(), request_count.clone()).await;

    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();

    // Create proxy with circuit breaker: opens after 3 failures, 3s timeout
    let proxy_data = json!({
        "id": "proxy-cb",
        "listen_path": "/cb",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "circuit_breaker": {
            "failure_threshold": 3,
            "timeout_seconds": 3,
            "success_threshold": 1,
            "failure_status_codes": [500, 502, 503]
        }
    });

    let resp = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&proxy_data)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "Failed to create proxy");

    // Phase 1: Verify normal operation
    let resp = wait_for_proxy_route(
        &client,
        &mut gateway,
        "/cb/test",
        PROXY_ROUTE_PROPAGATION_TIMEOUT,
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "Should work normally initially"
    );

    // Phase 2: Start failing backend
    fail_flag.store(true, Ordering::SeqCst);

    // Send failures to trip the circuit breaker (need 3+ failures)
    for i in 1..=5 {
        let resp = client
            .get(gateway.proxy_url("/cb/test"))
            .send()
            .await
            .unwrap();
        println!("Failure request {}: status={}", i, resp.status().as_u16());
    }

    // Phase 3: Circuit should be open — requests should be rejected immediately (503)
    // without reaching the backend
    let count_before = request_count.load(Ordering::SeqCst);
    let resp = client
        .get(gateway.proxy_url("/cb/test"))
        .send()
        .await
        .unwrap();
    let count_after = request_count.load(Ordering::SeqCst);

    assert_eq!(
        resp.status().as_u16(),
        503,
        "Circuit breaker should return 503 when open"
    );
    assert_eq!(
        resp.headers()
            .get("x-gateway-error")
            .and_then(|v| v.to_str().ok()),
        Some("circuit_breaker_open"),
        "open-breaker 503 must be distinguishable from a backend 5xx"
    );
    assert_eq!(
        count_before, count_after,
        "No request should reach backend when circuit is open"
    );

    // Phase 4: Fix backend and wait for recovery timeout (3s + margin)
    fail_flag.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;

    // Phase 5: After recovery timeout, circuit should be half-open — allow one request
    let resp = client
        .get(gateway.proxy_url("/cb/test"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        200,
        "Circuit should recover after timeout and successful probe"
    );
}

#[tokio::test]
#[ignore]
async fn stalled_buffered_upload_releases_half_open_probe_neutrally() {
    let fail_flag = Arc::new(AtomicBool::new(false));
    let request_count = Arc::new(AtomicU32::new(0));
    let (backend_port, _backend) =
        start_controllable_backend(fail_flag.clone(), request_count).await;

    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();
    let proxy_id = "proxy-cb-stalled-buffer";
    let proxy_data = json!({
        "id": proxy_id,
        "listen_path": "/cb-stalled-buffer",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "backend_read_timeout_ms": 100,
        "retry": {
            "max_retries": 1,
            "retry_on_connect_failure": true,
            "retryable_methods": ["POST"]
        },
        "circuit_breaker": {
            "failure_threshold": 1,
            "timeout_seconds": 1,
            "success_threshold": 2,
            "half_open_max_requests": 1,
            "failure_status_codes": [500]
        }
    });

    let create = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&proxy_data)
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success(), "Failed to create proxy");

    let ready = wait_for_proxy_route(
        &client,
        &mut gateway,
        "/cb-stalled-buffer/test",
        PROXY_ROUTE_PROPAGATION_TIMEOUT,
    )
    .await;
    assert_eq!(ready.status().as_u16(), 200);

    fail_flag.store(true, Ordering::SeqCst);
    let trip = client
        .get(gateway.proxy_url("/cb-stalled-buffer/test"))
        .send()
        .await
        .unwrap();
    assert_eq!(trip.status().as_u16(), 500);
    let open = client
        .get(gateway.proxy_url("/cb-stalled-buffer/test"))
        .send()
        .await
        .unwrap();
    assert_eq!(open.status().as_u16(), 503);

    fail_flag.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A retry-enabled POST reaches proxy_to_backend's buffered Streaming
    // catch-all after claiming the sole HALF_OPEN probe slot. Send only one of
    // ten promised bytes so the real collector, not a helper-only unit test,
    // must enforce backend_read_timeout_ms.
    let mut stalled = tokio::net::TcpStream::connect(("127.0.0.1", gateway.proxy_port))
        .await
        .unwrap();
    stalled
        .write_all(
            b"POST /cb-stalled-buffer/test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stalled.read_to_end(&mut response))
        .await
        .expect("stalled upload should receive a bounded response")
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 408"),
        "stalled buffered upload should receive 408, got: {response}"
    );

    let status: serde_json::Value = client
        .get(gateway.admin_url("/admin/metrics"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let breaker = status["circuit_breakers"]
        .as_array()
        .and_then(|breakers| {
            breakers
                .iter()
                .find(|breaker| breaker["proxy_id"] == proxy_id)
        })
        .expect("circuit breaker status entry");
    assert_eq!(
        breaker["state"], "half_open",
        "client upload timeout must neither heal nor reopen the breaker"
    );

    // Immediate backend success proves the timeout released the only probe
    // slot; a leaked slot would make this request a 503.
    let next_probe = client
        .get(gateway.proxy_url("/cb-stalled-buffer/test"))
        .send()
        .await
        .unwrap();
    assert_eq!(next_probe.status().as_u16(), 200);
}

/// Read one chunked request body to its terminal chunk. `false` when the
/// connection ended (or the framing broke) before the body was complete.
async fn read_chunked_request_body<R>(reader: &mut R) -> bool
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    loop {
        let mut size_line = String::new();
        match reader.read_line(&mut size_line).await {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        let size_hex = size_line.trim().split(';').next().unwrap_or("");
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return false;
        };
        if size == 0 {
            loop {
                let mut trailer = String::new();
                match reader.read_line(&mut trailer).await {
                    Ok(0) | Err(_) => return false,
                    Ok(_) if trailer == "\r\n" || trailer == "\n" => return true,
                    Ok(_) => {}
                }
            }
        }
        // The chunk and its CRLF.
        let mut chunk = vec![0u8; size + 2];
        if reader.read_exact(&mut chunk).await.is_err() {
            return false;
        }
    }
}

/// Read one HTTP/1.1 response from a raw client socket: its head plus the
/// `Content-Length` body (the head alone when it declares no length). Unlike
/// `read_to_end`, it does not wait for the gateway to close the connection.
/// Panics when the connection ends before a complete response.
async fn read_one_http1_response(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let content_length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let end = head_end + 4 + content_length;
            if buf.len() >= end {
                return String::from_utf8_lossy(&buf[..end]).into_owned();
            }
        }
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(
            read > 0,
            "connection closed before a complete response: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// A healthy backend that, like most real servers, reads the complete request
/// body (`Content-Length` or chunked) before it answers `200`. A request for
/// `/fail` is answered `503` instead, after its body: the stall tests use it to
/// seed one charged breaker failure.
async fn start_complete_body_backend(
    request_count: Arc<AtomicU32>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let count = request_count.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let (reader, mut writer) = socket.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    let failing = line.contains(" /fail ");
                    let mut content_length = 0usize;
                    let mut chunked = false;
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.is_err() {
                            return;
                        }
                        if line == "\r\n" || line == "\n" || line.is_empty() {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            let name = name.trim();
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse().unwrap_or(0);
                            } else if name.eq_ignore_ascii_case("transfer-encoding")
                                && value.to_ascii_lowercase().contains("chunked")
                            {
                                chunked = true;
                            }
                        }
                    }
                    if chunked {
                        if !read_chunked_request_body(&mut reader).await {
                            return;
                        }
                    } else {
                        let mut body = vec![0u8; content_length];
                        if reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = if failing {
                        ("503 Service Unavailable", r#"{"status":"failing"}"#)
                    } else {
                        ("200 OK", r#"{"status":"ok"}"#)
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if writer.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, handle)
}

/// A response-header timeout on a request whose upload the client has not
/// finished is attributed to the client, not the backend: the backend is
/// correctly waiting for the rest of the request, so the outcome is the
/// client's timeout (`408`, health-neutral). One charged `503` is seeded first
/// under `failure_threshold: 2`; the stall must leave that failure streak
/// exactly as it was (a failure would open the breaker, a success would reset
/// the streak to zero), and the next request still reaches the backend. Covers
/// both HTTP/1.1 dispatchers
/// (the direct pool and reqwest), each with the gateway-owned upload pump
/// (a live `backend_write_timeout_ms`) and without one
/// (`backend_write_timeout_ms: 0` and no authorization lifetime, where the
/// body adapter carries the stall evidence).
#[tokio::test]
#[ignore]
async fn stalled_streaming_upload_does_not_open_the_circuit_breaker() {
    for (direct_h1, write_timeout_ms) in [
        ("true", 30_000u64),
        ("false", 30_000),
        ("true", 0),
        ("false", 0),
    ] {
        let request_count = Arc::new(AtomicU32::new(0));
        let (backend_port, _backend) = start_complete_body_backend(request_count.clone()).await;
        let mut gateway = TestGateway::builder()
            .mode_database_sqlite()
            .log_level("debug")
            .db_poll_interval_seconds(2)
            .env("FERRUM_POOL_HTTP1_DIRECT", direct_h1)
            .capture_output()
            .spawn()
            .await
            .expect("start gateway");
        let client = reqwest::Client::new();
        let auth = gateway.auth_header();
        let proxy_id = "proxy-cb-stalled-stream";
        let create = client
            .post(gateway.admin_url("/proxies"))
            .header("Authorization", &auth)
            .json(&json!({
                "id": proxy_id,
                "listen_path": "/cb-stalled-stream",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": true,
                "backend_read_timeout_ms": 1000,
                "backend_write_timeout_ms": write_timeout_ms,
                "circuit_breaker": {
                    "failure_threshold": 2,
                    "timeout_seconds": 60,
                    "success_threshold": 1
                }
            }))
            .send()
            .await
            .unwrap();
        assert!(create.status().is_success(), "Failed to create proxy");
        let ready = wait_for_proxy_route(
            &client,
            &mut gateway,
            "/cb-stalled-stream/ready",
            PROXY_ROUTE_PROPAGATION_TIMEOUT,
        )
        .await;
        assert_eq!(ready.status().as_u16(), 200);

        // One charged failure: the breaker stays closed with a streak of one.
        let seeded = client
            .post(gateway.proxy_url("/cb-stalled-stream/fail"))
            .body("0123456789")
            .send()
            .await
            .unwrap();
        assert_eq!(seeded.status().as_u16(), 503);
        assert_eq!(
            breaker_streak(&client, &gateway, proxy_id).await,
            ("closed".to_string(), 1),
            "direct_h1={direct_h1} write_timeout_ms={write_timeout_ms}: the seeded 503 is one charged failure"
        );

        // Declare ten bytes, send one, and stop: the request reaches dispatch
        // (no retry, so it streams: through the upload pump when the write
        // timeout is live, straight through the body adapter when it is `0`)
        // and the backend waits for the other nine.
        let mut stalled = tokio::net::TcpStream::connect(("127.0.0.1", gateway.proxy_port))
            .await
            .unwrap();
        stalled
            .write_all(
                b"POST /cb-stalled-stream/upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx",
            )
            .await
            .unwrap();
        // Read the one response, not to EOF: without an upload pump the
        // backend transport still owns the unfinished client body after the
        // response is written, so the frontend connection can stay open until
        // the client closes it (the same on main before this change).
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            read_one_http1_response(&mut stalled),
        )
        .await
        .expect("stalled upload should receive a bounded response");
        drop(stalled);
        assert!(
            response.starts_with("HTTP/1.1 408"),
            "direct_h1={direct_h1} write_timeout_ms={write_timeout_ms}: a client-stalled upload is the client's timeout, got: {response}"
        );

        // Neutral: neither a failure (which would open the breaker) nor a
        // success (which would reset the streak). `breaker_streak` fails when
        // the metrics list no breaker for the proxy.
        assert_eq!(
            breaker_streak(&client, &gateway, proxy_id).await,
            ("closed".to_string(), 1),
            "direct_h1={direct_h1} write_timeout_ms={write_timeout_ms}: a client-stalled upload must neither open the breaker nor count as a backend success"
        );

        let before = request_count.load(Ordering::SeqCst);
        let next = client
            .post(gateway.proxy_url("/cb-stalled-stream/upload"))
            .body("0123456789")
            .send()
            .await
            .unwrap();
        assert_eq!(
            next.status().as_u16(),
            200,
            "direct_h1={direct_h1} write_timeout_ms={write_timeout_ms}: the healthy backend must keep serving"
        );
        assert_eq!(request_count.load(Ordering::SeqCst), before + 1);
    }
}

/// The HTTP/3 streaming bridge carries the same rule as the HTTP/1.1 and
/// HTTP/2 dispatchers: an HTTP/3 client that opens an upload, sends one DATA
/// frame and stops is answered `408` (health-neutral) when the response-header
/// bound fires. A seeded charged `503` under `failure_threshold: 2` shows the
/// stall is neither a failure nor a success, and the next request is served.
#[tokio::test]
#[ignore]
async fn stalled_h3_streaming_upload_does_not_open_the_circuit_breaker() {
    let request_count = Arc::new(AtomicU32::new(0));
    let (backend_port, _backend) = start_complete_body_backend(request_count.clone()).await;
    let proxy_id = "proxy-cb-stalled-h3";
    let config = json!({
        "version": "1",
        "proxies": [{
            "id": proxy_id,
            "listen_path": "/cb-stalled-h3",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_read_timeout_ms": 1000,
            "circuit_breaker": {
                "failure_threshold": 2,
                "timeout_seconds": 60,
                "success_threshold": 1
            }
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": []
    });
    let mut gateway = TestGateway::builder()
        .mode_file(serde_yaml::to_string(&config).expect("serialize h3 stall config"))
        .log_level("debug")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .capture_output()
        .spawn()
        .await
        .expect("start h3 gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");
    let h3 = crate::scaffolding::clients::Http3Client::insecure().expect("h3 client");
    let url = format!("https://localhost:{https_port}/cb-stalled-h3/upload");

    // Bounded readiness: the first complete upload proves the QUIC listener
    // and the route are live.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let outcome = h3
            .post_bytes(&url, bytes::Bytes::from_static(b"ready"))
            .await;
        if matches!(&outcome, Ok(response) if response.status.as_u16() == 200) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the HTTP/3 route never became ready: {outcome:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // One charged failure: the breaker stays closed with a streak of one.
    let client = reqwest::Client::new();
    let seeded = h3
        .post_bytes(
            &format!("https://localhost:{https_port}/cb-stalled-h3/fail"),
            bytes::Bytes::from_static(b"0123456789"),
        )
        .await
        .expect("seeded failing h3 upload");
    assert_eq!(seeded.status.as_u16(), 503);
    assert_eq!(
        breaker_streak(&client, &gateway, proxy_id).await,
        ("closed".to_string(), 1),
        "the seeded 503 is one charged failure"
    );

    // One DATA frame, never finished: the bridge forwards it and the healthy
    // backend waits for the rest of the (chunked) body.
    let mut stalled = h3
        .open_request_stream_with_content_type(&url, "application/octet-stream", &[])
        .await
        .expect("open stalled h3 upload");
    stalled
        .send_raw_data(bytes::Bytes::from_static(b"x"))
        .await
        .expect("first DATA frame");
    let (status, _headers) = stalled
        .recv_response()
        .await
        .expect("stalled h3 upload should receive a bounded response");
    assert_eq!(
        status.as_u16(),
        408,
        "a client-stalled HTTP/3 upload is the client's timeout, not a backend 504"
    );
    stalled.cancel_request_upload();

    // Neutral: neither a failure (which would open the breaker) nor a success
    // (which would reset the streak).
    assert_eq!(
        breaker_streak(&client, &gateway, proxy_id).await,
        ("closed".to_string(), 1),
        "a client-stalled HTTP/3 upload must neither open the breaker nor count as a backend success"
    );

    let before = request_count.load(Ordering::SeqCst);
    let next = h3
        .post_bytes(&url, bytes::Bytes::from_static(b"0123456789"))
        .await
        .expect("follow-up h3 upload");
    assert_eq!(
        next.status.as_u16(),
        200,
        "the healthy backend must keep serving after a client-stalled HTTP/3 upload"
    );
    assert_eq!(request_count.load(Ordering::SeqCst), before + 1);
    gateway.shutdown();
}

/// A client upload to a native HTTP/3 backend takes the same rule on every
/// client protocol: one that sends a frame and stops is answered `408` at the
/// response-header bound, its backend stream is reset rather than finished,
/// and neither the breaker (which here opens on one charged failure, `408`
/// included) nor the pooled QUIC connection pays for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn stalled_upload_to_an_http3_backend_does_not_open_the_circuit_breaker() {
    use super::functional_h3_drain_refusal_hooks_test::{
        UPLOAD_PATH, base_proxy, gateway_yaml, open_upload_stream_with_headers, proxy_url,
        spawn_h3_gateway, spawn_native_h3_backend, wait_for_h3_supported,
    };
    use crate::scaffolding::backends::H3Step;
    use futures_util::StreamExt;

    const HEADER_BOUND: Duration = Duration::from_millis(1_500);
    const ANSWER_LIMIT: Duration = Duration::from_secs(10);

    for frontend in ["http/1.1", "h2c", "h3"] {
        let (backend_port, backend) = spawn_native_h3_backend(
            "stalled-upload-native-h3",
            vec![
                H3Step::AcceptStream,
                H3Step::ReadRequestData,
                H3Step::ExpectRequestReset,
                // The follow-up request, on this same QUIC connection.
                H3Step::AcceptStream,
                H3Step::RespondHeadersEndStream(vec![(":status", "200".to_string())]),
                H3Step::StallFor(Duration::from_secs(30)),
            ],
        )
        .await;
        let mut proxy = base_proxy("https", backend_port);
        proxy["backend_read_timeout_ms"] = json!(HEADER_BOUND.as_millis() as u64);
        proxy["pool_http3_connections_per_backend"] = json!(1);
        proxy["circuit_breaker"] = json!({
            "failure_threshold": 1,
            "timeout_seconds": 60,
            "success_threshold": 1,
            "failure_status_codes": [408, 502, 503, 504],
        });
        let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
        wait_for_h3_supported(&harness).await;

        // One frame, then silence on an open connection.
        let started = Instant::now();
        let (status, body) = match frontend {
            "http/1.1" => {
                let address = harness.proxy_base_url().trim_start_matches("http://");
                let mut stream = tokio::net::TcpStream::connect(address)
                    .await
                    .expect("HTTP/1.1 client");
                let request = format!(
                    "POST {UPLOAD_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
                );
                stream
                    .write_all(request.as_bytes())
                    .await
                    .expect("first chunk");
                let response =
                    tokio::time::timeout(ANSWER_LIMIT, read_one_http1_response(&mut stream))
                        .await
                        .expect("a stalled HTTP/1.1 upload must get a bounded answer");
                let status = response
                    .split_whitespace()
                    .nth(1)
                    .and_then(|status| status.parse::<u16>().ok())
                    .expect("HTTP/1.1 status line");
                (status, response)
            }
            "h2c" => {
                let client = reqwest::Client::builder()
                    .http2_prior_knowledge()
                    .build()
                    .expect("h2c client");
                let upload = futures_util::stream::once(async {
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"hello"))
                })
                .chain(futures_util::stream::pending());
                let response = tokio::time::timeout(
                    ANSWER_LIMIT,
                    client
                        .post(harness.proxy_url(UPLOAD_PATH))
                        .header("content-type", "application/octet-stream")
                        .body(reqwest::Body::wrap_stream(upload))
                        .send(),
                )
                .await
                .expect("a stalled HTTP/2 upload must get a bounded answer")
                .expect("HTTP/2 response");
                let status = response.status().as_u16();
                (status, response.text().await.expect("HTTP/2 body"))
            }
            _ => {
                let mut stream = open_upload_stream_with_headers(
                    &proxy_url(https_port, UPLOAD_PATH),
                    "application/octet-stream",
                    &[],
                )
                .await;
                stream
                    .send_raw_data(bytes::Bytes::from_static(b"hello"))
                    .await
                    .expect("first DATA frame");
                let (status, _headers) = tokio::time::timeout(ANSWER_LIMIT, stream.recv_response())
                    .await
                    .expect("a stalled HTTP/3 upload must get a bounded answer")
                    .expect("HTTP/3 response");
                let (body, _trailers) = stream
                    .recv_body_and_trailers()
                    .await
                    .expect("HTTP/3 response body");
                (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
            }
        };
        let elapsed = started.elapsed();
        let logs = harness.captured_combined().unwrap_or_default();
        assert_eq!(
            status, 408,
            "{frontend}: a stalled upload is the client's timeout, got {body:?}; logs:\n{logs}"
        );
        assert!(
            body.contains(r#"{"error":"Request body read timed out"}"#),
            "{frontend}: {body:?}"
        );
        assert!(
            elapsed >= HEADER_BOUND.saturating_sub(Duration::from_millis(100)),
            "{frontend}: ended before the response-header bound: {elapsed:?}"
        );

        // The backend saw the partial upload reset, never a clean end.
        let deadline = Instant::now() + Duration::from_secs(10);
        while backend.request_resets() == 0 {
            let errors = backend.step_errors().await;
            assert!(
                errors.is_empty() && Instant::now() < deadline,
                "{frontend}: the backend stream was not reset: {errors:?}; logs:\n{logs}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            backend.received_requests().await[0].body,
            b"hello",
            "{frontend}"
        );

        // The breaker is still closed and the connection still pooled.
        let connections = backend.accepted_connections();
        let next = reqwest::Client::new()
            .get(harness.proxy_url("/api/next"))
            .send()
            .await
            .expect("follow-up request");
        assert_eq!(
            next.status().as_u16(),
            200,
            "{frontend}: the healthy backend must keep serving; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
        assert_eq!(
            backend.accepted_connections(),
            connections,
            "{frontend}: a stalled upload must not cost the shared QUIC connection"
        );
    }
}

/// The response-header bound covers a native HTTP/3 upload and the head wait
/// after it separately: an upload that used most of the bound still leaves the
/// backend all of it to answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn slow_upload_to_an_http3_backend_keeps_the_full_response_head_wait() {
    use super::functional_h3_drain_refusal_hooks_test::{
        UPLOAD_PATH, base_proxy, gateway_yaml, open_upload_stream_with_headers, proxy_url,
        spawn_h3_gateway, spawn_native_h3_backend, wait_for_h3_supported,
    };
    use crate::scaffolding::backends::H3Step;

    // Upload 2 s of a 3 s bound; the head arrives 4 s after the first frame.
    const HEADER_BOUND_MS: u64 = 3_000;
    const UPLOAD_PAUSE: Duration = Duration::from_secs(2);
    const HEAD_DELAY: Duration = Duration::from_secs(4);

    for frontend in ["http/1.1", "h3"] {
        let (backend_port, _backend) = spawn_native_h3_backend(
            "slow-upload-native-h3",
            vec![
                H3Step::AcceptStream,
                H3Step::ReadRequestData,
                H3Step::StallFor(HEAD_DELAY),
                H3Step::RespondHeadersEndStream(vec![(":status", "200".to_string())]),
                H3Step::StallFor(Duration::from_secs(30)),
            ],
        )
        .await;
        let mut proxy = base_proxy("https", backend_port);
        proxy["backend_read_timeout_ms"] = json!(HEADER_BOUND_MS);
        let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
        wait_for_h3_supported(&harness).await;

        let status = if frontend == "h3" {
            let mut stream = open_upload_stream_with_headers(
                &proxy_url(https_port, UPLOAD_PATH),
                "application/octet-stream",
                &[],
            )
            .await;
            stream
                .send_raw_data(bytes::Bytes::from_static(b"hello"))
                .await
                .expect("first DATA frame");
            tokio::time::sleep(UPLOAD_PAUSE).await;
            stream.finish().await.expect("request end");
            let (status, _headers) =
                tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
                    .await
                    .expect("bounded HTTP/3 answer")
                    .expect("HTTP/3 response");
            status.as_u16()
        } else {
            let address = harness.proxy_base_url().trim_start_matches("http://");
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("HTTP/1.1 client");
            let request = format!(
                "POST {UPLOAD_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("first chunk");
            tokio::time::sleep(UPLOAD_PAUSE).await;
            stream.write_all(b"0\r\n\r\n").await.expect("request end");
            let response = tokio::time::timeout(
                Duration::from_secs(15),
                read_one_http1_response(&mut stream),
            )
            .await
            .expect("bounded HTTP/1.1 answer");
            response
                .split_whitespace()
                .nth(1)
                .and_then(|status| status.parse::<u16>().ok())
                .expect("HTTP/1.1 status line")
        };
        assert_eq!(
            status,
            200,
            "{frontend}: a finished upload must not shorten the response-head wait; logs:\n{}",
            harness.captured_combined().unwrap_or_default()
        );
    }
}

// ============================================================================
// Retry Logic Test
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_retry_on_backend_failure() {
    // Backend always fails with 500
    let fail_flag = Arc::new(AtomicBool::new(true));
    let request_count = Arc::new(AtomicU32::new(0));
    let (backend_port, _backend) =
        start_controllable_backend(fail_flag.clone(), request_count.clone()).await;

    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();

    // Create proxy with retry: max 2 retries on 500
    let proxy_data = json!({
        "id": "proxy-retry",
        "listen_path": "/retry",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "retry": {
            "max_retries": 2,
            "retryable_status_codes": [500, 502, 503],
            "retryable_methods": ["GET", "HEAD"],
            "backoff": {"fixed": {"delay_ms": 100}}
        }
    });

    let resp = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&proxy_data)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "Failed to create proxy");

    let _ = wait_for_proxy_route(
        &client,
        &mut gateway,
        "/retry/test",
        PROXY_ROUTE_PROPAGATION_TIMEOUT,
    )
    .await;

    request_count.store(0, Ordering::SeqCst);

    let resp = client
        .get(gateway.proxy_url("/retry/test"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status().as_u16(),
        500,
        "Should return 500 after all retries exhausted"
    );

    let total_requests = request_count.load(Ordering::SeqCst);
    assert_eq!(
        total_requests, 3,
        "Backend should receive 1 original + 2 retries = 3 requests, got {}",
        total_requests
    );
}

#[tokio::test]
#[ignore]
async fn test_retry_succeeds_on_second_attempt() {
    let fail_flag = Arc::new(AtomicBool::new(true));
    let request_count = Arc::new(AtomicU32::new(0));
    let (backend_port, _backend) =
        start_controllable_backend(fail_flag.clone(), request_count.clone()).await;

    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();

    let proxy_data = json!({
        "id": "proxy-retry-recover",
        "listen_path": "/retry-recover",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": backend_port,
        "strip_listen_path": true,
        "retry": {
            "max_retries": 3,
            "retryable_status_codes": [500],
            "retryable_methods": ["GET"],
            "backoff": {"fixed": {"delay_ms": 200}}
        }
    });

    let resp = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&proxy_data)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let _ = wait_for_proxy_route(
        &client,
        &mut gateway,
        "/retry-recover/test",
        PROXY_ROUTE_PROPAGATION_TIMEOUT,
    )
    .await;

    // Fix backend after a short delay (during retry window)
    request_count.store(0, Ordering::SeqCst);
    let fail_clone = fail_flag.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        fail_clone.store(false, Ordering::SeqCst);
    });

    let resp = client
        .get(gateway.proxy_url("/retry-recover/test"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status().as_u16(),
        200,
        "Should succeed after backend recovers during retry, got {}",
        resp.status()
    );

    let total = request_count.load(Ordering::SeqCst);
    assert!(
        total >= 2,
        "Should have made at least 2 requests (original + retry), got {}",
        total
    );
}

// ============================================================================
// Retry + Connect Failure Test
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_retry_on_connect_failure() {
    // Bound-but-not-listening port: kernel ECONNREFUSED and parallel tests
    // cannot steal the port while this reservation is held.
    let dead_port_reservation = reserve_refused_tcp_port().expect("reserve refused backend port");
    let dead_port = dead_port_reservation.port;

    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();

    let proxy_data = json!({
        "id": "proxy-retry-connect",
        "listen_path": "/retry-connect",
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": dead_port,
        "strip_listen_path": true,
        "retry": {
            "max_retries": 2,
            "retry_on_connect_failure": true,
            "retryable_methods": ["GET"],
            "backoff": {"fixed": {"delay_ms": 100}}
        }
    });

    let resp = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&proxy_data)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let _ = wait_for_proxy_route(
        &client,
        &mut gateway,
        "/retry-connect/test",
        PROXY_ROUTE_PROPAGATION_TIMEOUT,
    )
    .await;

    let start = std::time::Instant::now();
    let resp = client
        .get(gateway.proxy_url("/retry-connect/test"))
        .send()
        .await
        .unwrap();
    let elapsed = start.elapsed();

    assert!(
        resp.status().as_u16() >= 500,
        "Should return 5xx when backend unreachable: got {}",
        resp.status()
    );

    assert!(
        elapsed >= Duration::from_millis(150),
        "Should have waited for retries, elapsed: {:?}",
        elapsed
    );

    let _keep_dead_port = dead_port_reservation;
}

// ============================================================================
// Client abort during a HALF_OPEN probe (GHSA-4cq4-3f3f-mq76)
//
// A probe slot used to be released only by the explicit `record_*` call sites
// on each dispatch path. A client that disconnects while its probe is still in
// flight runs none of them — the transport drops the whole service future — so
// the packed breaker state stayed `(HALF_OPEN, count = 1)`. Nothing times out
// of HALF_OPEN, so the gateway then shed EVERY later request to that backend
// with `503 circuit_breaker_open` for the rest of the process lifetime, healthy
// backend or not. The window is widest exactly when the backend is slow, which
// is when a client is most likely to give up.
//
// Both tests below fail against the pre-fix gateway — the recovery request
// stays 503 until the poll deadline — and pass once every dispatch path owns
// its probe slot through the shared RAII guard.
// ============================================================================

/// Backend that can fail on demand, stall before answering, and complete a real
/// WebSocket upgrade, plus the handles a test drives it with.
struct ProbeBackend {
    port: u16,
    fail: Arc<AtomicBool>,
    delay_ms: Arc<AtomicU64>,
    /// Incremented as soon as a request head is read — BEFORE the stall — so a
    /// test can tell "the probe reached the backend" from "the probe is still
    /// being routed".
    requests: Arc<AtomicU32>,
    _task: tokio::task::JoinHandle<()>,
}

async fn start_probe_backend() -> ProbeBackend {
    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let fail = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(0));
    let requests = Arc::new(AtomicU32::new(0));

    let task_fail = Arc::clone(&fail);
    let task_delay = Arc::clone(&delay_ms);
    let task_requests = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let fail = Arc::clone(&task_fail);
            let delay = Arc::clone(&task_delay);
            let requests = Arc::clone(&task_requests);
            tokio::spawn(async move {
                serve_probe_connection(socket, fail, delay, requests).await;
            });
        }
    });

    ProbeBackend {
        port,
        fail,
        delay_ms,
        requests,
        _task: task,
    }
}

async fn serve_probe_connection(
    socket: tokio::net::TcpStream,
    fail: Arc<AtomicBool>,
    delay: Arc<AtomicU64>,
    requests: Arc<AtomicU32>,
) {
    use tokio::io::AsyncBufReadExt;

    let (reader, mut writer) = socket.into_split();
    let mut reader = tokio::io::BufReader::new(reader);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() {
        return;
    }

    let mut websocket_key: Option<String> = None;
    loop {
        line.clear();
        if reader.read_line(&mut line).await.is_err() {
            return;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("sec-websocket-key")
        {
            websocket_key = Some(value.trim().to_string());
        }
    }

    requests.fetch_add(1, Ordering::SeqCst);
    let delay_ms = delay.load(Ordering::SeqCst);
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }

    if let Some(key) = websocket_key {
        let accept = derive_accept_key(key.as_bytes());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        let _ = writer.write_all(response.as_bytes()).await;
        // Hold the upgraded carrier open until the peer goes away.
        let mut drain = Vec::new();
        let _ = reader.read_to_end(&mut drain).await;
        return;
    }

    let (status, body) = if fail.load(Ordering::SeqCst) {
        ("500 Internal Server Error", r#"{"error":"failed"}"#)
    } else {
        ("200 OK", r#"{"status":"ok"}"#)
    };
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = writer.write_all(response.as_bytes()).await;
}

fn probe_abort_proxy(proxy_id: &str, listen_path: &str, backend_port: u16) -> serde_json::Value {
    json!({
        "id": proxy_id,
        "listen_path": listen_path,
        "backend_scheme": "http",
        "backend_host": "localhost",
        "backend_port": backend_port,
        "strip_listen_path": true,
        // The client abort must beat every gateway-side deadline: a backend
        // read timeout would settle the breaker itself and prove nothing about
        // the dropped-future path.
        "backend_read_timeout_ms": 60000,
        "circuit_breaker": {
            "failure_threshold": 1,
            "timeout_seconds": 1,
            "success_threshold": 1,
            "half_open_max_requests": 1,
            "failure_status_codes": [500]
        }
    })
}

/// Trip the proxy's breaker to OPEN and wait out its 1s recovery timeout,
/// leaving it HALF_OPEN with its single probe slot free.
async fn drive_breaker_to_half_open(
    client: &reqwest::Client,
    gateway: &TestGateway,
    path: &str,
    fail: &Arc<AtomicBool>,
) {
    fail.store(true, Ordering::SeqCst);
    let url = gateway.proxy_url(path);
    let tripped = client.get(&url).send().await.unwrap();
    assert_eq!(
        tripped.status().as_u16(),
        500,
        "the tripping request must reach the failing backend"
    );
    let shed = client.get(&url).send().await.unwrap();
    assert_eq!(
        shed.status().as_u16(),
        503,
        "the breaker must be OPEN after its failure threshold"
    );
    fail.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
}

/// The named proxy's breaker state and closed-state failure streak
/// (`failure_count`) as the admin metrics report them, from a snapshot built
/// after this call started. Fails when the metrics list no breaker for the
/// proxy.
///
/// The gateway serves one cached `/admin/metrics` body for five seconds
/// (`METRICS_CACHE_TTL` in `src/admin/mod.rs`, answered with `X-Cache: hit`),
/// so a read shortly after an earlier one would show the streak as it was at
/// that earlier read and a "streak unchanged" assertion would pass whatever
/// the gateway did. Poll until the gateway builds a fresh snapshot
/// (`X-Cache: miss`).
async fn breaker_streak(
    client: &reqwest::Client,
    gateway: &TestGateway,
    proxy_id: &str,
) -> (String, u64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let metrics: serde_json::Value = loop {
        let response = client
            .get(gateway.admin_url("/admin/metrics"))
            .header("Authorization", gateway.auth_header())
            .send()
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "GET /admin/metrics answered {}",
            response.status()
        );
        let fresh = response
            .headers()
            .get("x-cache")
            .is_some_and(|value| value == "miss");
        let metrics: serde_json::Value = response.json().await.unwrap();
        if fresh {
            break metrics;
        }
        assert!(
            Instant::now() < deadline,
            "/admin/metrics never served a fresh snapshot"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let entry = metrics["circuit_breakers"]
        .as_array()
        .expect("admin metrics must carry a circuit_breakers array")
        .iter()
        .find(|breaker| breaker["proxy_id"] == proxy_id)
        .unwrap_or_else(|| panic!("no circuit-breaker entry for {proxy_id}"));
    (
        entry["state"]
            .as_str()
            .expect("circuit-breaker state must be a string")
            .to_string(),
        entry["failure_count"]
            .as_u64()
            .expect("circuit-breaker failure_count must be a number"),
    )
}

/// The named proxy's breaker state as the admin metrics report it.
async fn breaker_state(client: &reqwest::Client, gateway: &TestGateway, proxy_id: &str) -> String {
    let metrics: serde_json::Value = client
        .get(gateway.admin_url("/admin/metrics"))
        .header("Authorization", gateway.auth_header())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let breakers = metrics["circuit_breakers"]
        .as_array()
        .expect("admin metrics must carry a circuit_breakers array")
        .clone();
    let entry = breakers
        .iter()
        .find(|breaker| breaker["proxy_id"] == proxy_id)
        .unwrap_or_else(|| panic!("no circuit-breaker entry for {proxy_id}"));
    entry["state"]
        .as_str()
        .expect("circuit-breaker state must be a string")
        .to_string()
}

/// Wait until the backend observes one more request than `baseline`, proving
/// the probe is genuinely in flight rather than still being routed.
async fn wait_for_backend_request(requests: &Arc<AtomicU32>, baseline: u32, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while requests.load(Ordering::SeqCst) == baseline {
        assert!(
            Instant::now() < deadline,
            "{what} never reached the backend"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Poll until the proxy answers 200 again. Only a 503 is tolerated while
/// waiting: a leaked probe slot is exactly what keeps that 503 coming, so the
/// deadline expiring is the pre-fix failure.
async fn wait_for_probe_admission(client: &reqwest::Client, gateway: &TestGateway, path: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let url = gateway.proxy_url(path);
    loop {
        let status = client.get(&url).send().await.unwrap().status().as_u16();
        if status == 200 {
            return;
        }
        assert_eq!(status, 503, "unexpected status while waiting for a probe");
        assert!(
            Instant::now() < deadline,
            "the aborted HALF_OPEN probe leaked its slot: the breaker still sheds every \
             request to a healthy backend with 503 circuit_breaker_open"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Send `request` on a raw connection, wait for the backend to receive it, then
/// abort the client with an RST so the gateway sees the disconnect at once.
async fn abort_probe_after_backend_receives(
    gateway: &TestGateway,
    backend: &ProbeBackend,
    request: &[u8],
    what: &str,
) {
    backend.delay_ms.store(10_000, Ordering::SeqCst);
    let baseline = backend.requests.load(Ordering::SeqCst);
    let addr = ("127.0.0.1", gateway.proxy_port);
    let mut aborted = tokio::net::TcpStream::connect(addr).await.unwrap();
    aborted.write_all(request).await.unwrap();
    wait_for_backend_request(&backend.requests, baseline, what).await;
    // RST rather than a lingering FIN: a half-closed socket can sit in the
    // kernel long enough to make the assertions below race the abort.
    // `SO_LINGER = 0` is exactly the RST this test needs and the socket is
    // dropped on the next line, so the blocking-drop caveat behind the
    // deprecation does not apply here.
    #[allow(deprecated)]
    let _ = aborted.set_linger(Some(Duration::ZERO));
    drop(aborted);
    backend.delay_ms.store(0, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::test]
#[ignore]
async fn http1_client_abort_during_a_half_open_probe_releases_the_slot() {
    let backend = start_probe_backend().await;
    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();
    let proxy_id = "proxy-cb-h1-abort";
    let path = "/cb-h1-abort/test";

    let create = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&probe_abort_proxy(proxy_id, "/cb-h1-abort", backend.port))
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success(), "Failed to create proxy");

    let ready =
        wait_for_proxy_route(&client, &mut gateway, path, PROXY_ROUTE_PROPAGATION_TIMEOUT).await;
    assert_eq!(ready.status().as_u16(), 200);

    drive_breaker_to_half_open(&client, &gateway, path, &backend.fail).await;

    // Claim the single probe slot with a request the backend will sit on, then
    // abort the client before any response header is written.
    let request = b"GET /cb-h1-abort/test HTTP/1.1\r\nHost: localhost\r\n\r\n";
    abort_probe_after_backend_receives(&gateway, &backend, request, "the HALF_OPEN probe").await;

    assert_eq!(
        breaker_state(&client, &gateway, proxy_id).await,
        "half_open",
        "a client disconnect is neither a backend success nor a backend failure, so \
         releasing its probe slot must leave breaker health exactly where it was"
    );

    wait_for_probe_admission(&client, &gateway, path).await;
}

#[tokio::test]
#[ignore]
async fn websocket_client_abort_during_a_half_open_probe_releases_the_slot() {
    let backend = start_probe_backend().await;
    let mut gateway = spawn_gateway().await;
    let client = reqwest::Client::new();
    let auth = gateway.auth_header();
    let proxy_id = "proxy-cb-ws-abort";
    let path = "/cb-ws-abort/test";

    let create = client
        .post(gateway.admin_url("/proxies"))
        .header("Authorization", &auth)
        .json(&probe_abort_proxy(proxy_id, "/cb-ws-abort", backend.port))
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success(), "Failed to create proxy");

    let ready =
        wait_for_proxy_route(&client, &mut gateway, path, PROXY_ROUTE_PROPAGATION_TIMEOUT).await;
    assert_eq!(ready.status().as_u16(), 200);

    drive_breaker_to_half_open(&client, &gateway, path, &backend.fail).await;

    // WebSocket is a runtime flavor of the same HTTP proxy, so this upgrade
    // claims the same single probe slot the plain requests above used. It is
    // aborted while the dedicated WebSocket handler still awaits the backend
    // handshake — before the successful-upgrade hop records its success.
    let request = b"GET /cb-ws-abort/test HTTP/1.1\r\n\
                    Host: localhost\r\n\
                    Upgrade: websocket\r\n\
                    Connection: Upgrade\r\n\
                    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                    Sec-WebSocket-Version: 13\r\n\r\n";
    let what = "the HALF_OPEN WebSocket probe";
    abort_probe_after_backend_receives(&gateway, &backend, request, what).await;

    assert_eq!(
        breaker_state(&client, &gateway, proxy_id).await,
        "half_open",
        "an abandoned WebSocket upgrade must return its probe slot without moving \
         breaker health"
    );

    wait_for_probe_admission(&client, &gateway, path).await;
}
