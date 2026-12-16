//! Native HTTP/3 backend at its concurrent-stream limit (issue #7866).
//!
//! The pool keeps a fixed number of QUIC connections per backend, and
//! `send_request` waits for the backend's `MAX_STREAMS` credit when the picked
//! connection is full. That wait used to run under no protocol timeout, so a
//! request queued behind long-lived streams hung until one ended or the client
//! gave up. It is now bounded by the route's `backend_read_timeout_ms` and ends
//! in the typed read timeout (`504`), while the request holding the stream
//! still completes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig, DispatchKind, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::Http3ConnectionPool;
use http::header::{HeaderName, HeaderValue};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::sync::Notify;

use crate::scaffolding::backends::H3TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::ports::reserve_udp_port;

/// An HTTP/3 origin with a fixed concurrent request-stream limit and an
/// optional connection receive window. `/hold` reads nothing until `release`
/// is notified, then drains its request body and answers; every other path
/// answers `200` at once. `accepted` counts request heads the origin has read.
struct OneStreamOrigin {
    port: u16,
    accepted: Arc<AtomicUsize>,
    release: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
    client_tls: Arc<rustls::ClientConfig>,
}

impl Drop for OneStreamOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn one_stream_origin() -> OneStreamOrigin {
    limited_origin(1, None).await
}

async fn limited_origin(max_streams: u32, receive_window: Option<u32>) -> OneStreamOrigin {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new("h3-stream-credit").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    let tls = H3TlsConfig::new(&cert, &key)
        .build_server_config()
        .expect("server TLS config");
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(max_streams.into());
    if let Some(window) = receive_window {
        transport.receive_window(window.into());
        transport.stream_receive_window(window.into());
    }
    transport.max_idle_timeout(Some(
        Duration::from_secs(30).try_into().expect("idle timeout"),
    ));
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

    let accepted = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let (accepted_task, release_task) = (accepted.clone(), release.clone());
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let (accepted, release) = (accepted_task.clone(), release_task.clone());
            tokio::spawn(async move {
                let Ok(mut h3) = h3::server::Connection::<_, bytes::Bytes>::new(
                    h3_quinn::Connection::new(connection),
                )
                .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let release = release.clone();
                    tokio::spawn(async move {
                        if request.uri().path() == "/hold" {
                            release.notified().await;
                            while let Ok(Some(_)) = stream.recv_data().await {}
                        }
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-length", "0")
                            .body(())
                            .expect("response");
                        let _ = stream.send_response(response).await;
                        let _ = stream.finish().await;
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

    OneStreamOrigin {
        port,
        accepted,
        release,
        task,
        client_tls: Arc::new(client_tls),
    }
}

/// One pooled connection, and a read timeout far below the hold.
fn proxy(port: u16) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-stream-credit",
        "namespace": "default",
        "listen_path": "/credit",
        "backend_scheme": "https",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_tls_verify_server_cert": true,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 500,
        "backend_write_timeout_ms": 5000,
        "pool_http3_connections_per_backend": 1
    }))
    .expect("proxy");
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.resolved_tls = BackendTlsConfig::from_proxy(&proxy);
    proxy
}

fn host_header(port: u16) -> Vec<(HeaderName, HeaderValue)> {
    vec![(
        http::header::HOST,
        HeaderValue::from_str(&format!("127.0.0.1:{port}")).expect("host"),
    )]
}

async fn wait_for_accepted(origin: &OneStreamOrigin, count: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while origin.accepted.load(Ordering::SeqCst) < count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the origin never received request {count}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn request_waiting_for_stream_credit_times_out_at_the_read_timeout() {
    let origin = one_stream_origin().await;
    let port = origin.port;
    let proxy = Arc::new(proxy(port));
    let pool = Arc::new(Http3ConnectionPool::new(
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    ));
    let url = format!("https://127.0.0.1:{port}/hold");

    // Request A takes the backend's only stream and holds it. The 500 ms read
    // timeout would end A's own header wait, so A uses a proxy copy with a
    // long one (same pool key: the read timeout is request policy).
    let holder = {
        let (pool, tls) = (pool.clone(), origin.client_tls.clone());
        let mut long_proxy = (*proxy).clone();
        long_proxy.backend_read_timeout_ms = 30_000;
        let headers = host_header(port);
        let url = url.clone();
        tokio::spawn(async move {
            h3_pool_buffered_request_for_test(
                &pool,
                &long_proxy,
                None,
                "GET",
                &url,
                &headers,
                bytes::Bytes::new(),
                std::future::ready(Ok(tls)),
            )
            .await
            .map(|response| response.status)
        })
    };
    wait_for_accepted(&origin, 1).await;

    // Request B (buffered entry point) cannot get a stream. It must fail at
    // its 500 ms read timeout, not wait for A.
    let started = tokio::time::Instant::now();
    let buffered = tokio::time::timeout(
        Duration::from_secs(5),
        h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &format!("https://127.0.0.1:{port}/quick"),
            &host_header(port),
            bytes::Bytes::new(),
            std::future::ready(Ok(origin.client_tls.clone())),
        ),
    )
    .await
    .expect("a request waiting for stream credit must not wait past its read timeout");
    let error = match buffered {
        Ok(response) => panic!(
            "the backend's only stream is held; got status {}",
            response.status
        ),
        Err(error) => error,
    };
    assert!(
        error.is_read_timeout() && error.is_stream_credit_timeout(),
        "the stream-credit wait must end in the typed credit timeout: {error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "bounded by the 500 ms read timeout, took {:?}",
        started.elapsed()
    );

    // Request C (streaming entry point) is bounded the same way.
    let streaming = tokio::time::timeout(
        Duration::from_secs(5),
        h3_pool_streaming_request_with_target_for_test(
            &pool,
            &proxy,
            ("127.0.0.1", port, port),
            "GET",
            &format!("https://127.0.0.1:{port}/quick"),
            &host_header(port),
            bytes::Bytes::new(),
            std::future::ready(Ok(origin.client_tls.clone())),
        ),
    )
    .await
    .expect("a streaming request waiting for stream credit must not wait past its read timeout");
    match streaming {
        Ok(response) => panic!(
            "the backend's only stream is held; got status {}",
            response.status
        ),
        // The typed marker is what keeps the streaming-upload entry points
        // from evicting the healthy connection.
        Err(error) => assert!(
            error.is_read_timeout() && error.is_stream_credit_timeout(),
            "the stream-credit wait must end in the typed credit timeout: {error}"
        ),
    }
    assert_eq!(
        origin.accepted.load(Ordering::SeqCst),
        1,
        "requests that never got a stream must not reach the backend"
    );

    // The holder is unaffected and completes once the origin answers it.
    origin.release.notify_one();
    let status = tokio::time::timeout(Duration::from_secs(10), holder)
        .await
        .expect("the held request must complete")
        .expect("holder task")
        .unwrap_or_else(|e| panic!("the held request must succeed: {e}"));
    assert_eq!(status, 200);
}

/// The credit bound must not cancel a request whose stream is already open
/// and whose HEADERS write is waiting on connection flow control: dropping
/// the stream then would finish it after a truncated frame, a connection
/// error for every request on it. The origin allows two streams but a 16 KiB
/// connection window, which the holder's unread upload fills, so the second
/// request gets a stream and then cannot write its HEADERS. It must outlast
/// its 500 ms read timeout and complete once the window reopens, and the
/// holder must complete on the same connection.
#[tokio::test]
async fn opened_stream_finishes_its_headers_write_past_the_credit_bound() {
    let origin = limited_origin(2, Some(16 * 1024)).await;
    let port = origin.port;
    let proxy = Arc::new(proxy(port));
    let pool = Arc::new(Http3ConnectionPool::new(
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    ));

    let holder = {
        let (pool, tls) = (pool.clone(), origin.client_tls.clone());
        let mut long_proxy = (*proxy).clone();
        long_proxy.backend_read_timeout_ms = 30_000;
        long_proxy.backend_write_timeout_ms = 30_000;
        let headers = host_header(port);
        tokio::spawn(async move {
            h3_pool_buffered_request_for_test(
                &pool,
                &long_proxy,
                None,
                "POST",
                &format!("https://127.0.0.1:{port}/hold"),
                &headers,
                bytes::Bytes::from(vec![b'x'; 64 * 1024]),
                std::future::ready(Ok(tls)),
            )
            .await
            .map(|response| response.status)
        })
    };
    wait_for_accepted(&origin, 1).await;
    // Let the holder's upload exhaust the connection window.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = tokio::time::Instant::now();
    let blocked = {
        let (pool, proxy, tls) = (pool.clone(), proxy.clone(), origin.client_tls.clone());
        let headers = host_header(port);
        tokio::spawn(async move {
            h3_pool_buffered_request_for_test(
                &pool,
                &proxy,
                None,
                "GET",
                &format!("https://127.0.0.1:{port}/quick"),
                &headers,
                bytes::Bytes::new(),
                std::future::ready(Ok(tls)),
            )
            .await
            .map(|response| response.status)
        })
    };
    // Well past the 500 ms bound; the request must still be waiting.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        !blocked.is_finished(),
        "a request whose stream is open must not be cut at the credit bound"
    );

    origin.release.notify_one();
    let status = tokio::time::timeout(Duration::from_secs(10), blocked)
        .await
        .expect("the blocked request completes once the window reopens")
        .expect("request task")
        .unwrap_or_else(|e| panic!("the opened request must succeed: {e}"));
    assert_eq!(status, 200);
    assert!(started.elapsed() >= Duration::from_millis(1_500));
    let holder_status = tokio::time::timeout(Duration::from_secs(10), holder)
        .await
        .expect("the holder completes")
        .expect("holder task")
        .unwrap_or_else(|e| panic!("the holder must succeed on the same connection: {e}"));
    assert_eq!(holder_status, 200);
}
