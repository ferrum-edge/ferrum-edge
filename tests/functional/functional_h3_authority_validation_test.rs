//! Functional tests for HTTP/3 authority validation.
//!
//! Unit tests cover the validator directly; this module verifies the live H3
//! listener rejects conflicting `Host` and `:authority` values, and requests
//! that carry neither, before routing. `:authority`-only remains admitted.
//! It also checks the outbound `Host` the H3 -> HTTP/1.1 bridge sends to a
//! non-default-port backend (issue #7566).

use crate::scaffolding::port_registry::TestSocket;

use crate::common::TestGateway;
use crate::scaffolding::clients::bind_quinn_client_endpoint;

use quinn::{ClientConfig, Endpoint};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::sleep;

fn build_config(backend_port: u16) -> String {
    format!(
        r#"
version: "1"
proxies:
  - id: "h3-authority-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {backend_port}
    strip_listen_path: false

consumers: []
plugin_configs: []
"#
    )
}

fn start_counting_http_backend_on(
    listener: TcpListener,
    accepted: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let accepted = Arc::clone(&accepted);
            tokio::spawn(async move {
                accepted.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = b"backend-ok";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    })
}

/// HTTP/1.1 backend that answers every request with `status` and the `Host`
/// value it received, as `host=<value>` in the body, and records that value.
fn start_host_echo_http_backend_on(
    listener: TcpListener,
    status: u16,
    seen: Arc<std::sync::Mutex<Vec<(String, String)>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                // The gateway may first try an HTTP/2 prior-knowledge preface
                // on a plaintext backend; that probe carries no request, so
                // it is refused here and not recorded as a request.
                if head.starts_with("PRI * HTTP/2.0") {
                    return;
                }
                let hosts: Vec<&str> = head
                    .split("\r\n")
                    .filter_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("host").then(|| value.trim())
                    })
                    .collect();
                let target = head
                    .split("\r\n")
                    .next()
                    .and_then(|line| line.split(' ').nth(1))
                    .unwrap_or_default()
                    .to_string();
                let body = format!("host={}", hosts.join(","));
                seen.lock().unwrap().push((target, hosts.join(",")));
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    })
}

#[derive(Debug)]
pub(super) enum RawH3Outcome {
    Response(Vec<u8>),
    StreamError(String),
}

async fn send_mismatched_host_h3_request(
    url: &str,
    host_header: &str,
) -> Result<RawH3Outcome, Box<dyn std::error::Error + Send + Sync>> {
    send_raw_h3_get(url, true, Some(host_header)).await
}

async fn send_raw_h3_get(
    url: &str,
    include_authority: bool,
    host_header: Option<&str>,
) -> Result<RawH3Outcome, Box<dyn std::error::Error + Send + Sync>> {
    let parsed: http::Uri = url.parse()?;
    let host = parsed.host().ok_or("missing host in url")?.to_string();
    let port = parsed.port_u16().unwrap_or(443);
    let authority = parsed
        .authority()
        .ok_or("missing authority in url")?
        .as_str()
        .to_string();
    let path = parsed.path_and_query().map_or("/", |pq| pq.as_str());

    let endpoint = insecure_h3_endpoint()?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        endpoint.connect(addr, host.as_str())?,
    )
    .await
    .map_err(|_| "QUIC handshake timed out")??;

    // Client control stream: stream type 0x00 followed by an empty SETTINGS
    // frame (0x04, length 0). Keep it open for the connection lifetime.
    let mut control = conn.open_uni().await?;
    control.write_all(&[0x00, 0x04, 0x00]).await?;

    // QPACK encoder/decoder streams are empty because this request uses a
    // stateless header block, but opening them mirrors a normal H3 client.
    let mut encoder = conn.open_uni().await?;
    encoder.write_all(&[0x02]).await?;
    let mut decoder = conn.open_uni().await?;
    decoder.write_all(&[0x03]).await?;

    let (mut send, mut recv) = conn.open_bi().await?;
    let header_block = encode_qpack_h3_get_headers(
        include_authority.then_some(authority.as_str()),
        path,
        host_header,
    );
    let mut request = Vec::with_capacity(header_block.len() + 8);
    encode_h3_varint(0x01, &mut request);
    encode_h3_varint(header_block.len() as u64, &mut request);
    request.extend_from_slice(&header_block);
    send.write_all(&request).await?;
    send.finish()?;

    let outcome =
        match tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024)).await {
            Ok(Ok(bytes)) => RawH3Outcome::Response(bytes),
            Ok(Err(err)) => RawH3Outcome::StreamError(err.to_string()),
            Err(_) => return Err("timed out waiting for H3 response/reset".into()),
        };

    drop((control, encoder, decoder));
    conn.close(0u32.into(), b"test complete");
    endpoint.close(0u32.into(), b"test complete");

    Ok(outcome)
}

pub(super) fn insecure_h3_endpoint() -> Result<Endpoint, Box<dyn std::error::Error + Send + Sync>> {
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
    Ok(endpoint)
}

fn encode_qpack_h3_get_headers(authority: Option<&str>, path: &str, host: Option<&str>) -> Vec<u8> {
    let mut block = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0.
    encode_qpack_literal(&mut block, b":method", b"GET");
    encode_qpack_literal(&mut block, b":scheme", b"https");
    if let Some(authority) = authority {
        encode_qpack_literal(&mut block, b":authority", authority.as_bytes());
    }
    encode_qpack_literal(&mut block, b":path", path.as_bytes());
    if let Some(host) = host {
        encode_qpack_literal(&mut block, b"host", host.as_bytes());
    }
    block
}

pub(super) fn encode_qpack_literal(buf: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    encode_qpack_string(buf, 4, 0b0010, name);
    encode_qpack_string(buf, 8, 0, value);
}

fn encode_qpack_string(buf: &mut Vec<u8>, size: u8, flags: u8, value: &[u8]) {
    encode_prefixed_int(buf, size - 1, flags << 1, value.len() as u64);
    buf.extend_from_slice(value);
}

fn encode_prefixed_int(buf: &mut Vec<u8>, size: u8, flags: u8, value: u64) {
    let mask = !(0xffu8 << size);
    let flags = flags << size;
    if value < u64::from(mask) {
        buf.push(flags | value as u8);
        return;
    }

    buf.push(flags | mask);
    let mut remaining = value - u64::from(mask);
    while remaining >= 128 {
        buf.push((remaining as u8 & 0x7f) | 0x80);
        remaining >>= 7;
    }
    buf.push(remaining as u8);
}

pub(super) fn encode_h3_varint(value: u64, buf: &mut Vec<u8>) {
    if value < 64 {
        buf.push(value as u8);
    } else if value < 16_384 {
        buf.extend_from_slice(&((0b01u16 << 14) | value as u16).to_be_bytes());
    } else if value < 1_073_741_824 {
        buf.extend_from_slice(&((0b10u32 << 30) | value as u32).to_be_bytes());
    } else {
        buf.extend_from_slice(&((0b11u64 << 62) | value).to_be_bytes());
    }
}

pub(super) fn h3_data_payload(raw: &[u8]) -> Vec<u8> {
    let mut offset = 0usize;
    let mut body = Vec::new();
    while offset < raw.len() {
        let Some(frame_type) = decode_h3_varint(raw, &mut offset) else {
            break;
        };
        let Some(len) = decode_h3_varint(raw, &mut offset) else {
            break;
        };
        let len = len as usize;
        if raw.len().saturating_sub(offset) < len {
            break;
        }
        let payload = &raw[offset..offset + len];
        if frame_type == 0x00 {
            body.extend_from_slice(payload);
        }
        offset += len;
    }
    body
}

pub(super) fn decode_h3_varint(raw: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *raw.get(*offset)?;
    let width = 1usize << (first >> 6);
    if raw.len().saturating_sub(*offset) < width {
        return None;
    }
    let value = match width {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([raw[*offset] & 0x3f, raw[*offset + 1]])),
        4 => u64::from(u32::from_be_bytes([
            raw[*offset] & 0x3f,
            raw[*offset + 1],
            raw[*offset + 2],
            raw[*offset + 3],
        ])),
        8 => u64::from_be_bytes([
            raw[*offset] & 0x3f,
            raw[*offset + 1],
            raw[*offset + 2],
            raw[*offset + 3],
            raw[*offset + 4],
            raw[*offset + 5],
            raw[*offset + 6],
            raw[*offset + 7],
        ]),
        _ => return None,
    };
    *offset += width;
    Some(value)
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
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// H3 requests that carry a Host header disagreeing with `:authority` must be
/// rejected before route matching or backend connection.
#[ignore]
#[tokio::test]
async fn functional_h3_host_authority_mismatch_rejected_before_backend() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_accepts = Arc::new(AtomicUsize::new(0));
    let backend_task =
        start_counting_http_backend_on(backend_listener, Arc::clone(&backend_accepts));
    sleep(Duration::from_millis(150)).await;

    // The HTTPS port must participate in the harness's per-attempt fresh-port
    // contract: a bind-drop reservation taken here would stay fixed across all
    // spawn retries, so one parallel test stealing it fails every attempt
    // (observed as 3/3 "exited with exit status: 1 before proving ownership").
    let mut gateway = TestGateway::builder()
        .mode_file(build_config(backend_port))
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway with h3");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    sleep(Duration::from_millis(250)).await;
    backend_accepts.store(0, Ordering::Relaxed);

    let url = format!("https://localhost:{https_port}/");

    let mut last_err = None;
    let outcome = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match send_mismatched_host_h3_request(&url, "evil.example:443").await {
                Ok(outcome) => break outcome,
                Err(err) if std::time::Instant::now() < deadline => {
                    last_err = Some(err.to_string());
                    sleep(Duration::from_millis(100)).await;
                }
                Err(err) => {
                    panic!(
                        "H3 Host/:authority mismatch request did not complete; last startup error={last_err:?}; final error={err}"
                    );
                }
            }
        }
    };

    match outcome {
        RawH3Outcome::StreamError(err) => {
            assert!(
                err.to_ascii_lowercase().contains("reset"),
                "unexpected raw H3 stream error: {err}"
            );
        }
        RawH3Outcome::Response(raw) => {
            let body = String::from_utf8_lossy(&h3_data_payload(&raw)).to_string();
            assert!(
                body.contains("authority disagree"),
                "unexpected raw H3 response bytes: {raw:?}, body: {body}"
            );
        }
    }
    assert_eq!(
        backend_accepts.load(Ordering::Relaxed),
        0,
        "mismatched Host/:authority request must be rejected before backend connect"
    );

    gateway.shutdown();
    backend_task.abort();
}

/// An H3 GET with neither `:authority` nor Host is malformed (RFC 9114 §4.3.1).
/// The vendored h3 crate fails closed at parse time with `H3_MESSAGE_ERROR`;
/// `check_host_authority_consistency` is defence in depth if a Request is
/// ever materialized. Either way the request must not reach the backend.
#[ignore]
#[tokio::test]
async fn functional_h3_missing_authority_and_host_rejected_before_backend() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_accepts = Arc::new(AtomicUsize::new(0));
    let backend_task =
        start_counting_http_backend_on(backend_listener, Arc::clone(&backend_accepts));
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_config(backend_port))
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway with h3");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    sleep(Duration::from_millis(250)).await;
    backend_accepts.store(0, Ordering::Relaxed);

    let url = format!("https://localhost:{https_port}/");

    let mut last_err = None;
    let outcome = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match send_raw_h3_get(&url, false, None).await {
                Ok(outcome) => break outcome,
                Err(err) if std::time::Instant::now() < deadline => {
                    last_err = Some(err.to_string());
                    sleep(Duration::from_millis(100)).await;
                }
                Err(err) => {
                    panic!(
                        "H3 neither-:authority-nor-Host request did not complete; last startup error={last_err:?}; final error={err}"
                    );
                }
            }
        }
    };

    match outcome {
        RawH3Outcome::StreamError(err) => {
            assert!(
                err.to_ascii_lowercase().contains("reset"),
                "unexpected raw H3 stream error: {err}"
            );
        }
        RawH3Outcome::Response(raw) => {
            let body = String::from_utf8_lossy(&h3_data_payload(&raw)).to_string();
            assert!(
                body.contains("missing both :authority and Host"),
                "unexpected raw H3 response bytes: {raw:?}, body: {body}"
            );
        }
    }
    assert_eq!(
        backend_accepts.load(Ordering::Relaxed),
        0,
        "H3 request with neither :authority nor Host must be rejected before backend connect"
    );

    gateway.shutdown();
    backend_task.abort();
}

/// Negative case: `:authority` without Host is the usual H3 client shape and
/// must still reach the backend after the both-absent reject landed.
#[ignore]
#[tokio::test]
async fn functional_h3_authority_only_still_reaches_backend() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_accepts = Arc::new(AtomicUsize::new(0));
    let backend_task =
        start_counting_http_backend_on(backend_listener, Arc::clone(&backend_accepts));
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_config(backend_port))
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway with h3");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    sleep(Duration::from_millis(250)).await;
    backend_accepts.store(0, Ordering::Relaxed);

    let url = format!("https://localhost:{https_port}/");

    let mut last_err = None;
    let outcome = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match send_raw_h3_get(&url, true, None).await {
                Ok(outcome) => break outcome,
                Err(err) if std::time::Instant::now() < deadline => {
                    last_err = Some(err.to_string());
                    sleep(Duration::from_millis(100)).await;
                }
                Err(err) => {
                    panic!(
                        "H3 :authority-only request did not complete; last startup error={last_err:?}; final error={err}"
                    );
                }
            }
        }
    };

    match outcome {
        RawH3Outcome::StreamError(err) => {
            panic!(":authority-only H3 request must not be reset: {err}");
        }
        RawH3Outcome::Response(raw) => {
            let body = String::from_utf8_lossy(&h3_data_payload(&raw)).to_string();
            assert!(
                body.contains("backend-ok"),
                "unexpected raw H3 response bytes: {raw:?}, body: {body}"
            );
        }
    }
    assert!(
        backend_accepts.load(Ordering::Relaxed) >= 1,
        ":authority-only H3 request must reach the backend"
    );

    gateway.shutdown();
    backend_task.abort();
}

/// Issue #7566: an HTTP/3 request bridged to an HTTP/1.1 backend on a
/// non-default port must carry the selected target's full authority in `Host`
/// (`127.0.0.1:<port>`), as HTTP/1.1 and HTTP/2 frontends do, not the bare host.
#[ignore]
#[tokio::test]
async fn functional_h3_plain_bridge_sends_target_authority_as_host() {
    let backend_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_task = start_host_echo_http_backend_on(
        backend_listener,
        200,
        Arc::new(std::sync::Mutex::new(Vec::new())),
    );
    sleep(Duration::from_millis(150)).await;

    let mut gateway = TestGateway::builder()
        .mode_file(build_config(backend_port))
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway with h3");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    let body = h3_get_body(&format!("https://localhost:{https_port}/hostcheck")).await;
    assert_eq!(
        body,
        format!("host=127.0.0.1:{backend_port}"),
        "the backend must receive the selected target's full authority as Host"
    );

    gateway.shutdown();
    backend_task.abort();
}

/// Send one HTTP/3 GET, retrying while the listener starts, and return the
/// response body.
async fn h3_get_body(url: &str) -> String {
    let mut last_err = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let outcome = loop {
        match send_raw_h3_get(url, true, None).await {
            Ok(outcome) => break outcome,
            Err(err) if std::time::Instant::now() < deadline => {
                last_err = Some(err.to_string());
                sleep(Duration::from_millis(100)).await;
            }
            Err(err) => {
                panic!(
                    "H3 request did not complete; last startup error={last_err:?}; final error={err}"
                );
            }
        }
    };
    match outcome {
        RawH3Outcome::StreamError(err) => panic!("H3 request must not be reset: {err}"),
        RawH3Outcome::Response(raw) => String::from_utf8_lossy(&h3_data_payload(&raw)).to_string(),
    }
}

/// Issue #7566: on an upstream, `Host` carries the port of the target that
/// was actually dialed — not the proxy's own `backend_port` — and a retry to
/// another target sends that target's port.
#[ignore]
#[tokio::test]
async fn functional_h3_plain_bridge_host_follows_the_dialed_upstream_target() {
    let failing_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let failing_port = failing_listener.local_addr().unwrap().port();
    let live_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let live_port = live_listener.local_addr().unwrap().port();
    // The proxy's own backend port: never dialed, and different from both
    // targets, so a Host built from it would be caught.
    let template_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let template_port = template_listener.local_addr().unwrap().port();
    assert!(template_port != failing_port && template_port != live_port);

    let failing_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let live_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failing_task =
        start_host_echo_http_backend_on(failing_listener, 503, Arc::clone(&failing_seen));
    let live_task = start_host_echo_http_backend_on(live_listener, 200, Arc::clone(&live_seen));
    sleep(Duration::from_millis(150)).await;

    // Weighted so the failing target is almost always picked first; its 503
    // is retried once, and retry exclusion leaves the live target.
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "h3-host-upstream-proxy"
    listen_path: "/"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {template_port}
    strip_listen_path: false
    upstream_id: "h3-host-upstream"
    retry:
      max_retries: 1
      retryable_status_codes: [503]
      retryable_methods: ["GET"]
      retry_on_connect_failure: true
      backoff: !fixed
        delay_ms: 1
upstreams:
  - id: "h3-host-upstream"
    algorithm: weighted_round_robin
    targets:
      - host: "127.0.0.1"
        port: {failing_port}
        weight: 100
      - host: "127.0.0.1"
        port: {live_port}
        weight: 1
consumers: []
plugin_configs: []
"#
    );

    let mut gateway = TestGateway::builder()
        .mode_file(config)
        .log_level("warn")
        .env("FERRUM_ENABLE_HTTP3", "true")
        .env_ephemeral_port("FERRUM_PROXY_HTTPS_PORT")
        .env("FERRUM_FRONTEND_TLS_CERT_PATH", "tests/certs/server.crt")
        .env("FERRUM_FRONTEND_TLS_KEY_PATH", "tests/certs/server.key")
        .spawn()
        .await
        .expect("start gateway with h3");
    let https_port = gateway
        .env_port("FERRUM_PROXY_HTTPS_PORT")
        .expect("harness-allocated HTTPS port");

    // Each request carries its own id, so every backend observation is tied
    // to the client request that caused it: the failing target answers 503,
    // the retry reaches the live target, and the client sees the live
    // target's answer.
    let mut retried = 0;
    for id in 0..4 {
        let body = h3_get_body(&format!("https://localhost:{https_port}/hostcheck?id={id}")).await;
        let target = format!("/hostcheck?id={id}");
        let failing_hosts: Vec<String> = failing_seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(seen_target, _)| *seen_target == target)
            .map(|(_, host)| host.clone())
            .collect();
        let live_hosts: Vec<String> = live_seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(seen_target, _)| *seen_target == target)
            .map(|(_, host)| host.clone())
            .collect();
        assert_eq!(
            live_hosts,
            vec![format!("127.0.0.1:{live_port}")],
            "request {id} must reach the live target once with its own authority"
        );
        assert_eq!(
            body,
            format!("host=127.0.0.1:{live_port}"),
            "request {id} must return the live target's answer"
        );
        for host in &failing_hosts {
            assert_eq!(host, &format!("127.0.0.1:{failing_port}"), "request {id}");
        }
        if !failing_hosts.is_empty() {
            retried += 1;
        }
    }
    assert!(
        retried > 0,
        "no request was retried from the failing target to the live one"
    );

    gateway.shutdown();
    failing_task.abort();
    live_task.abort();
    drop(template_listener);
}
