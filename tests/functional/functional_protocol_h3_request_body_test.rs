//! Functional coverage for HTTP/3 request-body proxying.
//!
//! Run: `cargo test --test functional_tests functional_protocol_h3_request_body -- --ignored --nocapture`

use crate::scaffolding::port_registry::TestSocket;

use super::functional_h3_authority_validation_test::{
    decode_h3_varint, encode_h3_varint, encode_qpack_literal, insecure_h3_endpoint,
};
use super::functional_h3_drain_refusal_hooks_test::{
    GRPC_PATH, UPLOAD_PATH, base_proxy, gateway_yaml, grpc_frame, reserve_native_h3_backend,
    spawn_h3_gateway, wait_for_h3_supported,
};
use crate::common::TestGateway;
use crate::scaffolding::clients::bind_quinn_client_endpoint;

use bytes::{Buf, Bytes};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request as HyperRequest, Response};
use hyper_util::rt::TokioIo;
use quinn::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::time::sleep;

const BODY_BYTES: usize = 10 * 1024 * 1024 + 1024;

fn build_config(backend_port: u16) -> String {
    format!(
        "version: \"1\"\nproxies:\n\
         \x20 - id: \"h3-request-body\"\n\
         \x20   listen_path: \"/\"\n\
         \x20   backend_scheme: http\n\
         \x20   backend_host: \"127.0.0.1\"\n\
         \x20   backend_port: {backend_port}\n\
         \x20   strip_listen_path: false\n\
         \x20   backend_connect_timeout_ms: 60000\n\
         \x20   backend_read_timeout_ms: 60000\n\
         \x20   backend_write_timeout_ms: 60000\n\
         consumers: []\n\
         plugin_configs: []\n",
    )
}

fn build_config_with_stdout_logging(backend_port: u16) -> String {
    format!(
        "version: \"1\"\nproxies:\n\
         \x20 - id: \"h3-request-body\"\n\
         \x20   listen_path: \"/\"\n\
         \x20   backend_scheme: http\n\
         \x20   backend_host: \"127.0.0.1\"\n\
         \x20   backend_port: {backend_port}\n\
         \x20   strip_listen_path: false\n\
         \x20   backend_connect_timeout_ms: 60000\n\
         \x20   backend_read_timeout_ms: 60000\n\
         \x20   backend_write_timeout_ms: 60000\n\
         consumers: []\n\
         plugin_configs:\n\
         \x20 - id: \"access-log\"\n\
         \x20   plugin_name: \"stdout_logging\"\n\
         \x20   scope: \"global\"\n\
         \x20   enabled: true\n\
         \x20   config: {{}}\n",
    )
}

fn build_serverless_redirect_config(backend_port: u16, function_port: u16) -> String {
    format!(
        "version: \"1\"\nproxies:\n\
         \x20 - id: \"h3-serverless-policy\"\n\
         \x20   listen_path: \"/\"\n\
         \x20   backend_scheme: http\n\
         \x20   backend_host: \"127.0.0.1\"\n\
         \x20   backend_port: {backend_port}\n\
         \x20   strip_listen_path: false\n\
         \x20   plugins:\n\
         \x20     - plugin_config_id: \"h3-serverless\"\n\
         consumers: []\n\
         plugin_configs:\n\
         \x20 - id: \"h3-serverless\"\n\
         \x20   plugin_name: \"serverless_function\"\n\
         \x20   scope: \"proxy\"\n\
         \x20   proxy_id: \"h3-serverless-policy\"\n\
         \x20   enabled: true\n\
         \x20   config:\n\
         \x20     provider: \"azure_functions\"\n\
         \x20     function_url: \"http://127.0.0.1:{function_port}/policy\"\n\
         \x20     mode: \"pre_proxy\"\n\
         \x20     forward_query_params: true\n\
         \x20     on_error: \"reject\"\n\
         \x20     error_status_code: 403\n",
    )
}

async fn wait_for_access_log_bytes_sent(gateway: &TestGateway, expected: u64) -> Option<Value> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let latest = gateway.read_combined_captured_output().unwrap_or_default();
        if let Some(entry) = latest
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|entry| {
                entry.get("proxy_id").and_then(Value::as_str) == Some("h3-request-body")
                    && entry.get("bytes_sent").and_then(Value::as_u64) == Some(expected)
            })
        {
            return Some(entry);
        }
        if Instant::now() >= deadline {
            return latest
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|entry| {
                    entry.get("proxy_id").and_then(Value::as_str) == Some("h3-request-body")
                });
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn start_body_count_backend(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let service = service_fn(|req: HyperRequest<Incoming>| async move {
                let body = req
                    .into_body()
                    .collect()
                    .await
                    .map(|collected| collected.to_bytes())
                    .unwrap_or_default();
                let response_body = format!(r#"{{"received_body_bytes":{}}}"#, body.len());
                let response = Response::builder()
                    .status(200)
                    .header(hyper::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(response_body)))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, Infallible>(response)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn start_redirect_function(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let service = service_fn(|_req: HyperRequest<Incoming>| async move {
                let response = Response::builder()
                    .status(302)
                    .header(http::header::LOCATION, "/moved")
                    .body(Full::new(Bytes::new()))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, Infallible>(response)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn h3_post_bytes(
    url: &str,
    body: Bytes,
) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error + Send + Sync>> {
    let parsed: http::Uri = url.parse()?;
    let host = parsed.host().ok_or("missing host in url")?.to_string();
    let port = parsed.port_u16().unwrap_or(443);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

    let provider = crate::ring_provider::provider();
    let verifier = Arc::new(DangerousAcceptAnyServer);
    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|e| format!("QuicClientConfig build failed: {e}"))?;
    let client_config = ClientConfig::new(Arc::new(quic_config));
    let mut endpoint = bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(client_config);

    let conn = tokio::time::timeout(Duration::from_secs(15), endpoint.connect(addr, &host)?)
        .await
        .map_err(|_| "QUIC handshake timed out")??;
    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_request) = h3::client::new(h3_conn)
        .await
        .map_err(|e| format!("h3 new: {e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method(http::Method::POST)
        .uri(url)
        .header(http::header::CONTENT_LENGTH, body.len().to_string())
        .body(())
        .map_err(|e| format!("build request: {e}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(15), send_request.send_request(req))
        .await
        .map_err(|_| "send_request timed out")?
        .map_err(|e| format!("send_request: {e}"))?;

    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + 16 * 1024).min(body.len());
        let chunk = body.slice(offset..end);
        tokio::time::timeout(Duration::from_secs(60), stream.send_data(chunk))
            .await
            .map_err(|_| "send_data timed out")?
            .map_err(|e| format!("send_data: {e}"))?;
        offset = end;
    }
    stream
        .finish()
        .await
        .map_err(|e| format!("finish request body: {e}"))?;

    let resp = tokio::time::timeout(Duration::from_secs(60), stream.recv_response())
        .await
        .map_err(|_| "recv_response timed out")?
        .map_err(|e| format!("recv_response: {e}"))?;
    let status = resp.status();
    let mut body_bytes = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(15), stream.recv_data()).await {
            Ok(Ok(Some(mut chunk))) => {
                while chunk.has_remaining() {
                    let take = chunk.chunk().to_vec();
                    body_bytes.extend_from_slice(&take);
                    chunk.advance(take.len());
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let _ = stream.recv_trailers().await;
    drop(send_request);
    driver_task.abort();
    Ok((status, Bytes::from(body_bytes)))
}

#[ignore]
#[tokio::test]
async fn functional_h3_request_body_zero_limit_forwards_large_post() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_task = tokio::spawn(start_body_count_backend(backend_listener));
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_config(backend_port))
        .log_level("warn")
        .capture_output()
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .spawn()
        .await
        .expect("start gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    let url = format!("https://localhost:{https_port}/upload");
    let body = Bytes::from(vec![b'a'; BODY_BYTES]);
    let mut last_err = None;
    let (status, body_bytes) = {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match h3_post_bytes(&url, body.clone()).await {
                Ok(response) => break response,
                Err(err) if Instant::now() < deadline => {
                    last_err = Some(err.to_string());
                    sleep(Duration::from_millis(100)).await;
                }
                Err(err) => {
                    let logs = gateway.read_combined_captured_output().unwrap_or_default();
                    panic!(
                        "H3 POST did not complete with request body limit disabled; last error={last_err:?}; final error={err}\n--- gateway logs ---\n{logs}"
                    );
                }
            }
        }
    };

    assert_eq!(
        status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&body_bytes)
    );
    let parsed: Value = serde_json::from_slice(&body_bytes).expect("json response");
    assert_eq!(
        parsed["received_body_bytes"].as_u64(),
        Some(BODY_BYTES as u64),
        "backend should receive the full H3 request body when request limit is disabled"
    );

    gateway.shutdown();
    backend_task.abort();
}

#[ignore]
#[tokio::test]
async fn functional_h3_serverless_redirect_is_not_pre_proxy_approval() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_task = tokio::spawn(start_body_count_backend(backend_listener));
    let function_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let function_port = function_listener.local_addr().unwrap().port();
    let function_task = tokio::spawn(start_redirect_function(function_listener));
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_serverless_redirect_config(
            backend_port,
            function_port,
        ))
        .log_level("warn")
        .capture_output()
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    let url = format!("https://localhost:{https_port}/protected?name=alice%20bob");
    let (status, body) = h3_post_bytes(&url, Bytes::new())
        .await
        .unwrap_or_else(|error| {
            let logs = gateway.read_combined_captured_output().unwrap_or_default();
            panic!("H3 serverless request failed: {error}; logs={logs}")
        });
    assert_eq!(status.as_u16(), 403);
    assert!(String::from_utf8_lossy(&body).contains("function_non_success_status"));

    gateway.shutdown();
    backend_task.abort();
    function_task.abort();
}

/// Coverage scope (read before assuming this guards the native H3 byte
/// plumbing): this test uses `backend_scheme: http`, which normalizes to
/// `DispatchKind::HttpPool`, so an H3 frontend request takes the
/// **cross-protocol bridge** to an HTTP/1.1 backend. On that path `bytes_sent`
/// is sourced from the bridge's own counter (`http3/cross_protocol.rs`), so
/// this exercises the bridge's request-byte accounting end to end.
///
/// It does NOT exercise the **native H3 backend pool** path — the
/// `request_body_bytes_seen` / `bytes_seen.fetch_add(...)` plumbing in
/// `http3/client.rs::do_request_streaming_body` and the native streaming block
/// in `http3/server.rs`. That path runs only for `DispatchKind::HttpsPool`
/// against an H3-capable backend (`backend_scheme: https` +
/// `FERRUM_POOL_WARMUP_ENABLED=true` so the capability registry marks H3
/// `Supported`). Adding native-pool byte-count coverage requires a scripted
/// QUIC/H3 backend that consumes the request body and responds — see the
/// `tests/functional/scripted_backend_h3_tests.rs` harness
/// (`spawn_h3_harness_with_explicit_https_port`, `wait_for_capability_entry`)
/// — and is tracked as a follow-up; it needs a body-consuming `ScriptedH3Backend`
/// step the current capability-probe harness does not yet provide.
#[ignore]
#[tokio::test]
async fn functional_h3_streaming_request_logs_request_body_bytes_via_cross_protocol_bridge() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_task = tokio::spawn(start_body_count_backend(backend_listener));
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_config_with_stdout_logging(backend_port))
        .log_level("warn")
        .capture_output()
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .env("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", "0")
        .spawn()
        .await
        .expect("start gateway");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    let url = format!("https://localhost:{https_port}/upload");
    let body = Bytes::from(vec![b'b'; 128 * 1024]);
    let (status, body_bytes) = h3_post_bytes(&url, body.clone()).await.expect("h3 post");

    assert_eq!(status.as_u16(), 200);
    let parsed: Value = serde_json::from_slice(&body_bytes).expect("json response");
    assert_eq!(
        parsed["received_body_bytes"].as_u64(),
        Some(body.len() as u64)
    );

    let access_log = wait_for_access_log_bytes_sent(&gateway, body.len() as u64)
        .await
        .unwrap_or_else(|| {
            let logs = gateway.read_combined_captured_output().unwrap_or_default();
            panic!("stdout_logging did not emit h3 access log; captured logs:\n{logs}")
        });
    assert_eq!(
        access_log.get("bytes_sent").and_then(Value::as_u64),
        Some(body.len() as u64),
        "access log should report the streamed H3 request body bytes"
    );

    gateway.shutdown();
    backend_task.abort();
}

// ────────────────────────────────────────────────────────────────────────────
// Streamed uploads to a native HTTP/3 backend are batched
// ────────────────────────────────────────────────────────────────────────────

/// The stream receive window of [`UploadOrigin`]. While the origin reads
/// nothing, the gateway can relay no more than this plus the write it is
/// blocked on, so the rest of the upload queues at the gateway.
const ORIGIN_WINDOW: usize = 16 * 1024;

/// The most one relayed DATA frame may carry (`H3_UPLOAD_BATCH_MAX_BYTES`).
const MAX_BATCH: usize = 16 * 1024;

/// What the origin received of one upload.
#[derive(Clone, Debug, Default)]
struct ReceivedUpload {
    /// The payload length of each DATA frame.
    frames: Vec<usize>,
    body: Vec<u8>,
    ended: Option<UploadEnd>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadEnd {
    Finished,
    Reset,
}

/// A raw HTTP/3 origin for one upload. h3's receive API does not say where a
/// DATA frame ends, so this parses the request stream itself. It reads the first
/// DATA frame, waits for `release`, and then takes the rest at `pace`: that many
/// bytes, then that long a pause.
struct UploadOrigin {
    port: u16,
    upload: tokio::sync::watch::Receiver<ReceivedUpload>,
    release: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UploadOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl UploadOrigin {
    async fn spawn(pace: Option<(usize, Duration)>) -> Self {
        let (port, udp, tls) = reserve_native_h3_backend("h3-upload-origin").await;
        let tls = tls.build_server_config().expect("origin TLS config");
        let quic_tls =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("origin QUIC TLS");
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window((ORIGIN_WINDOW as u32).into());
        server_config.transport_config(Arc::new(transport));
        let udp = udp.into_std().expect("std udp socket");
        udp.set_nonblocking(true).expect("nonblocking");
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            udp,
            quinn::default_runtime().expect("quinn runtime"),
        )
        .expect("origin endpoint");

        let (upload_tx, upload) = tokio::sync::watch::channel(ReceivedUpload::default());
        let upload_tx = Arc::new(upload_tx);
        let release = Arc::new(tokio::sync::Notify::new());
        let released = release.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let (upload_tx, released) = (upload_tx.clone(), released.clone());
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    // A control stream with an empty SETTINGS frame. Every
                    // header block below is stateless.
                    let mut control = connection.open_uni().await.expect("control stream");
                    let _ = control.write_all(&[0x00, 0x04, 0x00]).await;
                    let mut client_streams = Vec::new();
                    loop {
                        tokio::select! {
                            stream = connection.accept_uni() => match stream {
                                Ok(stream) => client_streams.push(stream),
                                Err(_) => return,
                            },
                            stream = connection.accept_bi() => {
                                let Ok((send, recv)) = stream else { return };
                                let (upload_tx, released) = (upload_tx.clone(), released.clone());
                                tokio::spawn(async move {
                                    receive_upload(send, recv, pace, &upload_tx, &released).await
                                });
                            }
                        }
                    }
                });
            }
        });
        Self {
            port,
            upload,
            release,
            task,
        }
    }

    async fn wait_for(
        &self,
        what: &str,
        ready: impl Fn(&ReceivedUpload) -> bool,
    ) -> ReceivedUpload {
        let mut upload = self.upload.clone();
        let received = tokio::time::timeout(Duration::from_secs(30), upload.wait_for(&ready))
            .await
            .map(|received| received.expect("the origin is running").clone());
        received.unwrap_or_else(|_| {
            let upload = self.upload.borrow();
            panic!(
                "timed out waiting for {what}: {} body bytes, frames {:?}, ended {:?}",
                upload.body.len(),
                upload.frames,
                upload.ended
            )
        })
    }
}

async fn receive_upload(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    pace: Option<(usize, Duration)>,
    upload_tx: &tokio::sync::watch::Sender<ReceivedUpload>,
    release: &tokio::sync::Notify,
) {
    let mut raw = Vec::new();
    let mut held = true;
    let ended = loop {
        let max = pace.map_or(usize::MAX, |(bytes, _)| bytes);
        match recv.read_chunk(max, true).await {
            Ok(Some(chunk)) => raw.extend_from_slice(&chunk.bytes),
            Ok(None) => break UploadEnd::Finished,
            Err(_) => break UploadEnd::Reset,
        }
        let received = parse_upload(&raw);
        let first_frame = !received.body.is_empty();
        upload_tx.send_replace(received);
        if held && first_frame {
            release.notified().await;
            held = false;
        }
        if let Some((_, pause)) = pace {
            sleep(pause).await;
        }
    };
    upload_tx.send_modify(|upload| upload.ended = Some(ended));
    if ended == UploadEnd::Finished {
        // `:status 200` (gRPC reads its own status from the trailers).
        let mut response = Vec::new();
        for fields in [
            &[(":status", "200"), ("content-type", "application/grpc")][..],
            &[("grpc-status", "0")][..],
        ] {
            push_header_section(&mut response, fields);
        }
        let _ = send.write_all(&response).await;
        let _ = send.finish();
        let _ = send.stopped().await;
    }
}

/// The DATA frames of a raw request stream, complete or not.
fn parse_upload(raw: &[u8]) -> ReceivedUpload {
    let mut upload = ReceivedUpload::default();
    let mut offset = 0;
    while let (Some(kind), Some(len)) = (
        decode_h3_varint(raw, &mut offset),
        decode_h3_varint(raw, &mut offset),
    ) {
        let end = offset.saturating_add(len as usize);
        if kind == 0x00 {
            upload.frames.push(len as usize);
            upload
                .body
                .extend_from_slice(&raw[offset..end.min(raw.len())]);
        }
        if end > raw.len() {
            break;
        }
        offset = end;
    }
    upload
}

fn push_header_section(stream: &mut Vec<u8>, fields: &[(&str, &str)]) {
    let mut block = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0.
    for (name, value) in fields {
        encode_qpack_literal(&mut block, name.as_bytes(), value.as_bytes());
    }
    encode_h3_varint(0x01, stream);
    encode_h3_varint(block.len() as u64, stream);
    stream.extend_from_slice(&block);
}

/// A gateway whose native HTTP/3 backend is `origin`.
async fn spawn_upload_gateway(
    origin: &UploadOrigin,
    write_timeout_ms: u64,
) -> (crate::scaffolding::harness::GatewayHarness, u16) {
    let mut proxy = base_proxy("https", origin.port);
    proxy["backend_write_timeout_ms"] = serde_json::json!(write_timeout_ms);
    let (harness, https_port) = spawn_h3_gateway(gateway_yaml(proxy, Vec::new()), &[]).await;
    wait_for_h3_supported(&harness).await;
    (harness, https_port)
}

/// An HTTP/3 upload written straight to QUIC, so that the test can wait until
/// the gateway has received all of it.
struct RawUpload {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _control: quinn::SendStream,
    _connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl RawUpload {
    async fn open(https_port: u16, path: &str, fields: &[(&str, &str)]) -> Self {
        let endpoint = insecure_h3_endpoint().expect("client endpoint");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, https_port));
        let deadline = Instant::now() + Duration::from_secs(20);
        let connection = loop {
            match endpoint.connect(addr, "localhost").expect("connect").await {
                Ok(connection) => break connection,
                Err(error) => assert!(Instant::now() < deadline, "no QUIC connection: {error}"),
            }
            sleep(Duration::from_millis(150)).await;
        };
        let mut control = connection.open_uni().await.expect("control stream");
        control
            .write_all(&[0x00, 0x04, 0x00])
            .await
            .expect("SETTINGS");
        let (mut send, recv) = connection.open_bi().await.expect("request stream");
        let authority = format!("localhost:{https_port}");
        let mut head = vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", authority.as_str()),
            (":path", path),
        ];
        head.extend_from_slice(fields);
        let mut section = Vec::new();
        push_header_section(&mut section, &head);
        send.write_all(&section).await.expect("request HEADERS");
        Self {
            send,
            recv,
            _control: control,
            _connection: connection,
            _endpoint: endpoint,
        }
    }

    /// Send `body` as one DATA frame.
    async fn send_data(&mut self, body: &[u8]) {
        let mut frame = Vec::with_capacity(body.len() + 8);
        encode_h3_varint(0x00, &mut frame);
        encode_h3_varint(body.len() as u64, &mut frame);
        frame.extend_from_slice(body);
        self.send.write_all(&frame).await.expect("request DATA");
    }

    /// End the request, and wait until the gateway's QUIC stack has
    /// acknowledged all of it.
    async fn finish_and_deliver(&mut self) {
        self.send.finish().expect("request FIN");
        let stopped = tokio::time::timeout(Duration::from_secs(20), self.send.stopped())
            .await
            .expect("the gateway must receive the whole upload")
            .expect("the connection stays up");
        assert_eq!(stopped, None, "the gateway refused the upload");
    }

    /// The raw response stream, or how it was reset.
    async fn response(&mut self) -> Result<Vec<u8>, quinn::ReadToEndError> {
        tokio::time::timeout(Duration::from_secs(30), self.recv.read_to_end(64 * 1024))
            .await
            .expect("the gateway must answer the upload")
    }
}

/// A body whose bytes show a lost, repeated or reordered chunk.
fn patterned_body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 7 + i / 251) as u8).collect()
}

/// An upload that arrives as many QUIC packets reaches the backend intact and
/// in far fewer DATA frames, on the plain relay and on the gRPC upload pump. The
/// first bytes are relayed at once, on their own: batching never waits for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn functional_h3_upload_packets_are_batched_without_waiting_for_more() {
    const LEN: usize = 200 * 1024;
    let grpc_message = patterned_body(LEN);
    for (case, path, content_type, body) in [
        (
            "plain",
            UPLOAD_PATH,
            "application/octet-stream",
            patterned_body(LEN),
        ),
        (
            "grpc",
            GRPC_PATH,
            "application/grpc",
            grpc_frame(&grpc_message),
        ),
    ] {
        let origin = UploadOrigin::spawn(None).await;
        let (harness, https_port) = spawn_upload_gateway(&origin, 60_000).await;
        let mut upload = RawUpload::open(
            https_port,
            path,
            &[("content-type", content_type), ("te", "trailers")],
        )
        .await;

        // A lone chunk, with nothing behind it: relayed at once.
        let (first, rest) = body.split_at(5);
        upload.send_data(first).await;
        let received = origin
            .wait_for("the first bytes of an idle upload", |u| u.body.len() >= 5)
            .await;
        assert_eq!(received.frames, [5], "{case}");

        // The origin reads nothing, so the rest of the upload is ready at the
        // gateway before most of it can be relayed.
        upload.send_data(rest).await;
        upload.finish_and_deliver().await;
        origin.release.notify_one();

        let received = origin
            .wait_for("the end of the upload", |u| u.ended.is_some())
            .await;
        let logs = || harness.captured_combined().unwrap_or_default();
        assert_eq!(
            received.ended,
            Some(UploadEnd::Finished),
            "{case}: {}",
            logs()
        );
        assert!(received.body == body, "{case}: the body was changed");
        // A packet carries at most about 1.4 KB, so relaying each one on its own
        // takes over 140 frames.
        assert!(
            received.frames.len() <= 40,
            "{case}: {} frames: {:?}",
            received.frames.len(),
            received.frames
        );
        assert!(
            received.frames.iter().all(|&len| len <= MAX_BATCH),
            "{case}: {:?}",
            received.frames
        );
        upload
            .response()
            .await
            .unwrap_or_else(|error| panic!("{case}: no response: {error}; {}", logs()));
        eprintln!("{case}: {} frames for {} bytes", received.frames.len(), LEN);
    }
}

/// `backend_write_timeout_ms` is an idle bound. A backend that takes the upload
/// slowly but steadily needs far longer than it for one full batch, and must not
/// be timed out for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn functional_h3_upload_to_a_slow_but_progressing_backend_does_not_time_out() {
    const LEN: usize = 48 * 1024;
    const WRITE_TIMEOUT_MS: u64 = 700;
    // 16 KiB takes 1.6s at this pace; the backend is never idle for long.
    let pace = (512, Duration::from_millis(50));

    let body = patterned_body(LEN);
    for frontend in ["h3", "http/1.1"] {
        let origin = UploadOrigin::spawn(Some(pace)).await;
        origin.release.notify_one();
        let (harness, https_port) = spawn_upload_gateway(&origin, WRITE_TIMEOUT_MS).await;
        let started = Instant::now();
        let answered = if frontend == "h3" {
            let mut upload = RawUpload::open(
                https_port,
                UPLOAD_PATH,
                &[("content-type", "application/octet-stream")],
            )
            .await;
            upload.send_data(&body).await;
            upload.send.finish().expect("request FIN");
            upload.response().await.map_err(|error| error.to_string())
        } else {
            reqwest::Client::new()
                .post(harness.proxy_url(UPLOAD_PATH))
                .header("content-type", "application/octet-stream")
                .body(body.clone())
                .send()
                .await
                .and_then(|response| response.error_for_status())
                .map(|_| Vec::new())
                .map_err(|error| error.to_string())
        };
        let received = origin
            .wait_for("the end of the upload", |u| u.ended.is_some())
            .await;
        let logs = harness.captured_combined().unwrap_or_default();
        assert_eq!(
            received.ended,
            Some(UploadEnd::Finished),
            "{frontend}: the slow upload was cut after {:?} and {} bytes; logs:\n{logs}",
            started.elapsed(),
            received.body.len()
        );
        assert!(received.body == body, "{frontend}: the body was changed");
        answered.unwrap_or_else(|error| panic!("{frontend}: {error}; logs:\n{logs}"));
        assert!(
            started.elapsed() > Duration::from_millis(WRITE_TIMEOUT_MS * 3),
            "{frontend}: the backend was not slow enough to test the timeout"
        );
    }
}

/// An upload that overruns its `content-length` in the middle of a batch is
/// refused as before: the backend upload is reset, never finished, and no byte
/// past the declared length is relayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn functional_h3_upload_overrun_inside_a_batch_resets_the_backend_upload() {
    const DECLARED: usize = 100 * 1024 + 700;
    let body = patterned_body(200 * 1024);
    let origin = UploadOrigin::spawn(None).await;
    let (harness, https_port) = spawn_upload_gateway(&origin, 60_000).await;
    let declared = DECLARED.to_string();
    let mut upload = RawUpload::open(
        https_port,
        UPLOAD_PATH,
        &[
            ("content-type", "application/octet-stream"),
            ("content-length", &declared),
        ],
    )
    .await;
    upload.send_data(&body[..5]).await;
    origin
        .wait_for("the first bytes", |u| u.body.len() >= 5)
        .await;
    upload.send_data(&body[5..]).await;
    upload.finish_and_deliver().await;
    origin.release.notify_one();

    let received = origin
        .wait_for("the end of the upload", |u| u.ended.is_some())
        .await;
    let logs = harness.captured_combined().unwrap_or_default();
    assert_eq!(received.ended, Some(UploadEnd::Reset), "logs:\n{logs}");
    assert!(
        received.frames.iter().sum::<usize>() <= DECLARED,
        "bytes past the declared length were relayed: {:?}",
        received.frames
    );
    assert!(
        body.starts_with(&received.body),
        "the relayed prefix changed"
    );
}

#[derive(Debug)]
struct DangerousAcceptAnyServer;

impl rustls::client::danger::ServerCertVerifier for DangerousAcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}
