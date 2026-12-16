//! Backend QUIC keep-alive (issue #7856).
//!
//! QUIC's idle timer runs on packets, not on open streams (RFC 9000 §10.1). A
//! backend connection whose only stream is waiting for a slow response head,
//! or for the next chunk of a quiet body, exchanges nothing, so without
//! keep-alive PINGs it was closed as idle after `FERRUM_HTTP3_IDLE_TIMEOUT`
//! whatever `backend_read_timeout_ms` allowed. These tests use a 2 s idle
//! timeout and a backend that stays silent for 4 s inside a 10 s read timeout.

use std::sync::Arc;
use std::time::Duration;

use ferrum_edge::_test_support::h3_pool_buffered_request_for_test;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig, DispatchKind, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::Http3ConnectionPool;
use http::header::HeaderValue;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::ports::reserve_udp_port;

const IDLE_TIMEOUT_SECONDS: u64 = 2;
const BACKEND_SILENCE: Duration = Duration::from_secs(4);

async fn backend(
    label: &'static str,
    script: Vec<H3Step>,
) -> (ScriptedH3Backend, u16, Arc<rustls::ClientConfig>) {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new(label).expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    // The scripted backend's own idle timeout is 30 s, so the negotiated
    // idle timeout is the gateway's 2 s.
    let backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key))
        .steps(script)
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("spawn scripted H3 backend");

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

    (backend, port, Arc::new(client_tls))
}

fn proxy(port: u16) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-backend-keep-alive",
        "namespace": "default",
        "listen_path": "/keep-alive",
        "backend_scheme": "https",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_tls_verify_server_cert": true,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 10000,
        "backend_write_timeout_ms": 5000,
        "pool_http3_connections_per_backend": 1
    }))
    .expect("proxy");
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.resolved_tls = BackendTlsConfig::from_proxy(&proxy);
    proxy
}

fn pool() -> Http3ConnectionPool {
    Http3ConnectionPool::new(
        Arc::new(EnvConfig {
            http3_idle_timeout: IDLE_TIMEOUT_SECONDS,
            ..Default::default()
        }),
        DnsCache::new(DnsConfig::default()),
    )
}

async fn get(
    pool: &Http3ConnectionPool,
    proxy: &Proxy,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
) -> ferrum_edge::http3::client::H3BufferedResponse {
    let headers = vec![(
        http::header::HOST,
        HeaderValue::from_str(&format!("127.0.0.1:{port}")).expect("host"),
    )];
    h3_pool_buffered_request_for_test(
        pool,
        proxy,
        None,
        "GET",
        &format!("https://127.0.0.1:{port}/keep-alive"),
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    .unwrap_or_else(|e| {
        panic!(
            "a backend silent for {BACKEND_SILENCE:?} inside a 10 s read timeout must not be \
             cut by the {IDLE_TIMEOUT_SECONDS} s QUIC idle timeout: {e}"
        )
    })
}

#[tokio::test]
async fn slow_response_head_outlives_the_quic_idle_timeout() {
    let (backend, port, tls) = backend(
        "h3-keep-alive-head",
        vec![
            H3Step::AcceptStream,
            H3Step::StallFor(BACKEND_SILENCE),
            H3Step::RespondHeadersEndStream(vec![
                (":status", "200".to_string()),
                ("content-length", "0".to_string()),
            ]),
        ],
    )
    .await;

    let response = get(&pool(), &proxy(port), port, tls).await;
    assert_eq!(response.status, 200);
    assert!(backend.step_errors().await.is_empty());
}

#[tokio::test]
async fn quiet_response_body_outlives_the_quic_idle_timeout() {
    let (backend, port, tls) = backend(
        "h3-keep-alive-body",
        vec![
            H3Step::AcceptStream,
            H3Step::RespondHeaders(vec![
                (":status", "200".to_string()),
                ("content-type", "text/event-stream".to_string()),
            ]),
            H3Step::RespondData(bytes::Bytes::from_static(b"data: tick 0\n\n")),
            H3Step::StallFor(BACKEND_SILENCE),
            H3Step::RespondData(bytes::Bytes::from_static(b"data: tick 1\n\n")),
            // Trailers FIN the stream.
            H3Step::RespondTrailers(vec![("x-stream-end", "1".to_string())]),
        ],
    )
    .await;

    let response = get(&pool(), &proxy(port), port, tls).await;
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"data: tick 0\n\ndata: tick 1\n\n");
    assert!(backend.step_errors().await.is_empty());
}
