//! A request-scoped failure on a pooled native-HTTP/3 backend connection must
//! not evict that connection.
//!
//! The pool keeps a few QUIC connections per backend and many requests share
//! each one. Only a connection-level failure (the QUIC connection closed, the
//! backend sent `GOAWAY`, or a request stream could not be opened) may drop
//! the shared connection. A fault in one client's own upload (an aborted,
//! malformed, or oversized body) and a request header section larger than the
//! backend's advertised limit end that request only: the next request must
//! reuse the same connection instead of dialing a new QUIC + TLS session.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_streaming_incoming_body_request_for_test,
    h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig, DispatchKind, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::{Http3ConnectionPool, classify_http3_error};
use ferrum_edge::retry::ErrorClass;
use h3::error::Code;
use http::header::{HeaderName, HeaderValue};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::AsyncWriteExt;

use crate::scaffolding::backends::H3TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::ports::reserve_udp_port;

/// The backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`.
const ORIGIN_MAX_FIELD_SECTION_SIZE: u64 = 1024;

/// The origin answers `413` with [`EARLY_RESPONSE_BODY`] without reading the
/// request, then stops the upload with `H3_NO_ERROR` (RFC 9114 §4.1).
pub(super) const STOP_UPLOAD_PATH: &str = "/stop-upload";
pub(super) const EARLY_RESPONSE_BODY: &[u8] = b"too large";
/// The origin ends the request stream unprocessed: `H3_REQUEST_REJECTED`.
pub(super) const REJECT_PATH: &str = "/reject";
/// The origin fails the request stream: `H3_INTERNAL_ERROR`.
pub(super) const FAIL_PATH: &str = "/fail";
/// The origin answers `200`, sends `GOAWAY`, and keeps the connection open.
pub(super) const DRAIN_PATH: &str = "/drain";
/// Like [`DRAIN_PATH`], but the response body never ends, so the request stays
/// open on the draining connection.
pub(super) const DRAIN_BUSY_PATH: &str = "/drain-busy";

/// The origin's receive window for one request stream. An upload larger than
/// this stays unfinished until the origin reads it or stops it.
const ORIGIN_STREAM_RECEIVE_WINDOW: u32 = 64 * 1024;

/// An HTTP/3 origin that counts the QUIC connections it accepts. A request on
/// one of the paths above behaves as documented there; every other request
/// drains its body (ignoring a reset) and answers `200`.
pub(super) struct CountingOrigin {
    pub(super) port: u16,
    pub(super) connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
    pub(super) client_tls: Arc<rustls::ClientConfig>,
}

impl Drop for CountingOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn origin_response(status: u16) -> http::Response<()> {
    http::Response::builder()
        .status(status)
        .body(())
        .expect("response")
}

pub(super) async fn counting_origin() -> CountingOrigin {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new("h3-request-fault-pool").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    let tls = H3TlsConfig::new(&cert, &key)
        .build_server_config()
        .expect("server TLS config");
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(30).try_into().expect("idle timeout"),
    ));
    transport.stream_receive_window(ORIGIN_STREAM_RECEIVE_WINDOW.into());
    server_config.transport_config(Arc::new(transport));

    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let std_udp = udp.into_socket().into_std().expect("std udp socket");
    std_udp.set_nonblocking(true).expect("nonblocking");
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        std_udp,
        quinn::default_runtime().expect("quinn runtime"),
    )
    .expect("quinn endpoint");

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_task = connections.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut h3) = h3::server::builder()
                    .max_field_section_size(ORIGIN_MAX_FIELD_SECTION_SIZE)
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    let path = request.uri().path().to_string();
                    if path == DRAIN_PATH || path == DRAIN_BUSY_PATH {
                        let _ = stream.send_response(origin_response(200)).await;
                        if path == DRAIN_PATH {
                            let _ = stream.finish().await;
                        }
                        let _ = h3.shutdown(0).await;
                        // Hold the connection, and a response that has not
                        // ended, until the test is over.
                        return std::future::pending().await;
                    }
                    tokio::spawn(async move {
                        match path.as_str() {
                            STOP_UPLOAD_PATH => {
                                let _ = stream.send_response(origin_response(413)).await;
                                let _ = stream
                                    .send_data(Bytes::from_static(EARLY_RESPONSE_BODY))
                                    .await;
                                let _ = stream.finish().await;
                                stream.stop_sending(Code::H3_NO_ERROR);
                            }
                            REJECT_PATH => {
                                stream.stop_sending(Code::H3_REQUEST_REJECTED);
                                stream.stop_stream(Code::H3_REQUEST_REJECTED);
                            }
                            FAIL_PATH => {
                                stream.stop_sending(Code::H3_INTERNAL_ERROR);
                                stream.stop_stream(Code::H3_INTERNAL_ERROR);
                            }
                            _ => {
                                while let Ok(Some(_)) = stream.recv_data().await {}
                                let response = http::Response::builder()
                                    .status(200)
                                    .header("content-length", "0")
                                    .body(())
                                    .expect("response");
                                let _ = stream.send_response(response).await;
                                let _ = stream.finish().await;
                            }
                        }
                    });
                }
            });
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    for cert_der in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()).filter_map(|c| c.ok()) {
        roots.add(cert_der).expect("add CA cert");
    }
    let mut client_tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    CountingOrigin {
        port,
        connections,
        task,
        client_tls: Arc::new(client_tls),
    }
}

/// One pooled connection per backend, so every request uses the same pool
/// entry.
pub(super) fn proxy(port: u16) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-request-fault-pool",
        "namespace": "default",
        "listen_path": "/fault",
        "backend_scheme": "https",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_tls_verify_server_cert": true,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "pool_http3_connections_per_backend": 1
    }))
    .expect("proxy");
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.resolved_tls = BackendTlsConfig::from_proxy(&proxy);
    proxy
}

pub(super) fn host_header(port: u16) -> Vec<(HeaderName, HeaderValue)> {
    vec![(
        http::header::HOST,
        HeaderValue::from_str(&format!("127.0.0.1:{port}")).expect("host"),
    )]
}

pub(super) fn new_pool() -> Arc<Http3ConnectionPool> {
    Arc::new(Http3ConnectionPool::new(
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    ))
}

/// A plain request on the pool's buffered entry point (proxy backend or the
/// explicit target), which must succeed.
pub(super) async fn plain_request(
    pool: &Http3ConnectionPool,
    proxy: &Proxy,
    origin: &CountingOrigin,
    explicit_target: bool,
) {
    let port = origin.port;
    let target = explicit_target.then_some(("127.0.0.1", port, port));
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        h3_pool_buffered_request_for_test(
            pool,
            proxy,
            target,
            "GET",
            &format!("https://127.0.0.1:{port}/plain"),
            &host_header(port),
            Bytes::new(),
            std::future::ready(Ok(origin.client_tls.clone())),
        ),
    )
    .await
    .expect("plain request finished")
    .unwrap_or_else(|e| panic!("plain request must succeed: {e}"));
    assert_eq!(response.status, 200);
}

/// One HTTP/1.1 client upload and how the gateway forwards it.
pub(super) struct Upload {
    /// The backend path.
    pub(super) path: &'static str,
    /// The client's request, written verbatim.
    pub(super) raw_request: Vec<u8>,
    /// End the client's write side right after the bytes, as when the client
    /// goes away mid-upload.
    pub(super) close_client: bool,
    pub(super) max_request_body_size: usize,
}

/// Why forwarding an upload failed.
#[derive(Debug, PartialEq)]
pub(super) struct UploadFailure {
    pub(super) on_wire: bool,
    pub(super) class: ErrorClass,
    pub(super) message: String,
}

/// Forward an HTTP/1.1 client's upload to the native-H3 backend through the
/// pool's `Incoming` streaming entry point. Returns the dispatch outcome.
pub(super) async fn incoming_upload(
    pool: Arc<Http3ConnectionPool>,
    proxy: Arc<Proxy>,
    origin: &CountingOrigin,
    explicit_target: bool,
    upload: Upload,
) -> Result<u16, UploadFailure> {
    let Upload {
        path,
        raw_request,
        close_client,
        max_request_body_size,
    } = upload;
    let port = origin.port;
    let tls = origin.client_tls.clone();
    let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::unbounded_channel();
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let service = service_fn(move |req: Request<Incoming>| {
            let (pool, proxy, tls, outcome_tx) =
                (pool.clone(), proxy.clone(), tls.clone(), outcome_tx.clone());
            async move {
                let target = explicit_target.then_some(("127.0.0.1", port, port));
                let outcome = h3_pool_streaming_incoming_body_request_for_test(
                    &pool,
                    &proxy,
                    target,
                    "POST",
                    &format!("https://127.0.0.1:{port}{path}"),
                    &host_header(port),
                    req.into_body(),
                    max_request_body_size,
                    std::future::ready(Ok(tls)),
                )
                .await
                .map(|response| response.status)
                .map_err(|error| UploadFailure {
                    on_wire: error.request_on_wire(),
                    class: classify_http3_error(&error),
                    message: error.to_string(),
                });
                let _ = outcome_tx.send(outcome);
                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::new())))
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });
    // Concurrent with the dispatch: the gateway may answer without reading the
    // rest of the request, and then this write never completes or fails.
    let client = async {
        let _ = client_io.write_all(&raw_request).await;
        if close_client {
            let _ = client_io.shutdown().await;
        }
        std::future::pending::<()>().await
    };
    let outcome = tokio::select! {
        outcome = tokio::time::timeout(Duration::from_secs(10), outcome_rx.recv()) => outcome,
        () = client => unreachable!("the client keeps its connection open"),
    };
    outcome
        .expect("upload dispatch finished")
        .expect("upload outcome")
}

pub(super) fn upload_head(extra: &str) -> Vec<u8> {
    format!("POST /upload HTTP/1.1\r\nhost: client.test\r\n{extra}\r\n").into_bytes()
}

/// A client that stops mid-upload (declared length not reached).
fn aborted_upload() -> Upload {
    let mut raw_request = upload_head("content-length: 4096\r\n");
    raw_request.extend_from_slice(&[b'a'; 64]);
    Upload {
        path: "/upload",
        raw_request,
        close_client: true,
        max_request_body_size: 0,
    }
}

/// A client whose chunked framing is invalid.
fn malformed_upload() -> Upload {
    let mut raw_request = upload_head("transfer-encoding: chunked\r\n");
    raw_request.extend_from_slice(b"4\r\nabcd\r\nzz\r\n");
    Upload {
        path: "/upload",
        raw_request,
        close_client: false,
        max_request_body_size: 0,
    }
}

/// A client upload over the request body limit.
fn oversized_upload() -> Upload {
    let mut raw_request = upload_head("content-length: 256\r\n");
    raw_request.extend_from_slice(&[b'b'; 256]);
    Upload {
        path: "/upload",
        raw_request,
        close_client: false,
        max_request_body_size: 32,
    }
}

async fn assert_upload_fault_keeps_connection(explicit_target: bool, case: &str, upload: Upload) {
    let origin = counting_origin().await;
    let proxy = Arc::new(proxy(origin.port));
    let pool = new_pool();

    plain_request(&pool, &proxy, &origin, explicit_target).await;
    assert_eq!(origin.connections.load(Ordering::SeqCst), 1);

    let outcome = incoming_upload(
        pool.clone(),
        proxy.clone(),
        &origin,
        explicit_target,
        upload,
    )
    .await;
    assert!(
        outcome.is_err(),
        "{case}: the faulty upload must fail, got {outcome:?}"
    );

    plain_request(&pool, &proxy, &origin, explicit_target).await;
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "{case}: a fault in the client's own upload must leave the pooled backend \
         connection in place, so the next request reuses it instead of dialing again"
    );
}

#[tokio::test]
async fn aborted_client_upload_keeps_pooled_connection() {
    assert_upload_fault_keeps_connection(false, "aborted upload", aborted_upload()).await;
    assert_upload_fault_keeps_connection(true, "aborted upload (target)", aborted_upload()).await;
}

#[tokio::test]
async fn malformed_client_upload_keeps_pooled_connection() {
    assert_upload_fault_keeps_connection(false, "malformed upload", malformed_upload()).await;
    assert_upload_fault_keeps_connection(true, "malformed upload (target)", malformed_upload())
        .await;
}

#[tokio::test]
async fn oversized_client_upload_keeps_pooled_connection() {
    assert_upload_fault_keeps_connection(false, "oversized upload", oversized_upload()).await;
    assert_upload_fault_keeps_connection(true, "oversized upload (target)", oversized_upload())
        .await;
}

/// A complete upload on the same entry point still works and reuses the
/// connection, so the fault cases above are not passing because the entry
/// point never touches the pool.
#[tokio::test]
async fn complete_client_upload_reuses_pooled_connection() {
    let origin = counting_origin().await;
    let proxy = Arc::new(proxy(origin.port));
    let pool = new_pool();

    plain_request(&pool, &proxy, &origin, false).await;
    let mut raw_request = upload_head("content-length: 16\r\n");
    raw_request.extend_from_slice(&[b'c'; 16]);
    let upload = Upload {
        path: "/upload",
        raw_request,
        close_client: false,
        max_request_body_size: 0,
    };
    let outcome = incoming_upload(pool.clone(), proxy.clone(), &origin, false, upload).await;
    assert_eq!(outcome, Ok(200));
    assert_eq!(origin.connections.load(Ordering::SeqCst), 1);
}

/// A request header section over the backend's advertised
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` is refused before it is sent. It ends
/// that request only: the connection stays pooled and no other connection is
/// dialed for it, on the buffered and the streaming-response entry points.
#[tokio::test]
async fn oversized_request_header_section_keeps_pooled_connection() {
    let origin = counting_origin().await;
    let port = origin.port;
    let proxy = proxy(port);
    let pool = new_pool();

    plain_request(&pool, &proxy, &origin, false).await;
    // Let the client's connection driver apply the backend's SETTINGS.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut headers = host_header(port);
    headers.push((
        HeaderName::from_static("x-large"),
        HeaderValue::from_str(&"h".repeat(4 * ORIGIN_MAX_FIELD_SECTION_SIZE as usize))
            .expect("large header"),
    ));
    let url = format!("https://127.0.0.1:{port}/large");

    let buffered = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        Bytes::new(),
        std::future::ready(Ok(origin.client_tls.clone())),
    )
    .await;
    match buffered {
        Ok(response) => panic!(
            "a header section over the backend's limit must be refused, got {}",
            response.status
        ),
        Err(error) => assert!(
            error.is_request_header_section_too_large() && !error.request_on_wire(),
            "expected the typed pre-wire header-section refusal: {error}"
        ),
    }

    let streaming = h3_pool_streaming_request_with_target_for_test(
        &pool,
        &proxy,
        ("127.0.0.1", port, port),
        "GET",
        &url,
        &headers,
        Bytes::new(),
        std::future::ready(Ok(origin.client_tls.clone())),
    )
    .await;
    match streaming {
        Ok(response) => panic!(
            "a header section over the backend's limit must be refused, got {}",
            response.status
        ),
        Err(error) => assert!(
            error.is_request_header_section_too_large(),
            "expected the typed header-section refusal: {error}"
        ),
    }

    plain_request(&pool, &proxy, &origin, false).await;
    plain_request(&pool, &proxy, &origin, true).await;
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "an oversized request header section must not evict the pooled connection \
         or dial another one"
    );
}
