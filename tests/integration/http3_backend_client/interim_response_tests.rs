//! Interim (1xx) responses from a native HTTP/3 backend (issue #7828).
//!
//! RFC 9114 §4.1 allows any number of interim HEADERS frames (`103 Early
//! Hints`, `100 Continue`, `102 Processing`) before the final response, and
//! `h3`'s `recv_response` hands each of them to the caller. The pool must skip
//! them and return the final response, on the buffered, streaming and
//! full-duplex (native gRPC) entry points, and the response-header wait bound
//! must cover the whole sequence.

use std::sync::Arc;
use std::time::Duration;

use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_open_bidi_with_target_for_test,
    h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig, DispatchKind, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::{Http3ConnectionPool, recv_h3_backend_response_head};
use http::header::{HeaderName, HeaderValue};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::ports::reserve_udp_port;

fn interim(status: &str) -> H3Step {
    H3Step::RespondHeaders(vec![
        (":status", status.to_string()),
        ("link", "</style.css>; rel=preload; as=style".to_string()),
    ])
}

fn final_ok() -> H3Step {
    H3Step::RespondHeadersEndStream(vec![
        (":status", "200".to_string()),
        ("content-length", "0".to_string()),
        ("x-final", "yes".to_string()),
    ])
}

/// A scripted backend running `script` on its one connection, and a client
/// TLS config trusting its CA.
async fn backend(
    label: &'static str,
    script: Vec<H3Step>,
) -> (ScriptedH3Backend, u16, Arc<rustls::ClientConfig>) {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new(label).expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    // Hold the connection open after the script so the end-of-script teardown
    // cannot race the client's response read; the handle aborts it on drop.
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

fn proxy(port: u16, read_timeout_ms: u64) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-interim-response",
        "namespace": "default",
        "listen_path": "/interim",
        "backend_scheme": "https",
        "backend_host": "127.0.0.1",
        "backend_port": port,
        "backend_tls_verify_server_cert": true,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": read_timeout_ms,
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
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    )
}

fn host_header(port: u16) -> Vec<(HeaderName, HeaderValue)> {
    vec![(
        http::header::HOST,
        HeaderValue::from_str(&format!("127.0.0.1:{port}")).expect("host"),
    )]
}

#[tokio::test]
async fn buffered_request_skips_interim_responses() {
    let (backend, port, tls) = backend(
        "h3-interim-buffered",
        vec![
            H3Step::AcceptStream,
            interim("103"),
            interim("100"),
            interim("102"),
            final_ok(),
        ],
    )
    .await;
    let proxy = proxy(port, 5000);
    let pool = pool();

    let response = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &format!("https://127.0.0.1:{port}/interim"),
        &host_header(port),
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    .unwrap_or_else(|e| panic!("the final response must be returned: {e}"));

    assert_eq!(
        response.status, 200,
        "an interim 1xx must never be taken as the final response"
    );
    assert_eq!(
        response.headers.get("x-final").map(String::as_str),
        Some("yes")
    );
    assert!(
        !response.headers.contains_key("link"),
        "interim response fields must not leak into the final response: {:?}",
        response.headers
    );
    assert!(backend.step_errors().await.is_empty());
}

#[tokio::test]
async fn streaming_request_skips_interim_responses() {
    let (backend, port, tls) = backend(
        "h3-interim-streaming",
        vec![
            H3Step::AcceptStream,
            interim("103"),
            interim("103"),
            final_ok(),
        ],
    )
    .await;
    let proxy = proxy(port, 5000);
    let pool = pool();

    let response = h3_pool_streaming_request_with_target_for_test(
        &pool,
        &proxy,
        ("127.0.0.1", port, port),
        "POST",
        &format!("https://127.0.0.1:{port}/interim"),
        &host_header(port),
        bytes::Bytes::from_static(b"payload"),
        std::future::ready(Ok(tls)),
    )
    .await
    .unwrap_or_else(|e| panic!("the final response must be returned: {e}"));

    assert_eq!(response.status, 200);
    assert_eq!(
        response.headers.get("x-final").map(String::as_str),
        Some("yes")
    );
    assert!(!response.headers.contains_key("link"));
    drop(response);
    assert!(backend.step_errors().await.is_empty());
}

#[tokio::test]
async fn full_duplex_response_head_skips_interim_responses() {
    let (backend, port, tls) = backend(
        "h3-interim-bidi",
        vec![H3Step::AcceptStream, interim("103"), final_ok()],
    )
    .await;
    let proxy = proxy(port, 5000);
    let pool = pool();

    let mut bidi = h3_pool_open_bidi_with_target_for_test(
        &pool,
        &proxy,
        ("127.0.0.1", port, port),
        "POST",
        &format!("https://127.0.0.1:{port}/interim"),
        &host_header(port),
        std::future::ready(Ok(tls)),
    )
    .await
    .unwrap_or_else(|e| panic!("the backend stream must open: {e}"));
    let head = tokio::time::timeout(
        Duration::from_secs(10),
        recv_h3_backend_response_head(&mut bidi.recv),
    )
    .await
    .expect("the final response head must arrive")
    .unwrap_or_else(|e| panic!("the final response head must be returned: {e}"));

    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get("x-final").map(String::as_str), Some("yes"));
    assert!(!head.headers.contains_key("link"));
    drop(bidi);
    assert!(backend.step_errors().await.is_empty());
}

/// The header-wait bound covers interim responses too: a backend that keeps
/// sending `102 Processing` every 200 ms does not extend a 500 ms
/// `backend_read_timeout_ms`, and its final response (no earlier than 800 ms)
/// is too late.
#[tokio::test]
async fn interim_responses_do_not_extend_the_header_wait() {
    let gap = || H3Step::StallFor(Duration::from_millis(200));
    let (_backend, port, tls) = backend(
        "h3-interim-deadline",
        vec![
            H3Step::AcceptStream,
            interim("102"),
            gap(),
            interim("102"),
            gap(),
            interim("102"),
            gap(),
            interim("102"),
            gap(),
            final_ok(),
        ],
    )
    .await;
    let proxy = proxy(port, 500);
    let pool = pool();

    let error = match h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &format!("https://127.0.0.1:{port}/interim"),
        &host_header(port),
        bytes::Bytes::new(),
        std::future::ready(Ok(tls)),
    )
    .await
    {
        Ok(response) => panic!(
            "interim responses must not re-arm the header wait; got status {}",
            response.status
        ),
        Err(error) => error,
    };
    assert!(
        error.is_read_timeout(),
        "the header wait must end in a read timeout: {error}"
    );
}

/// A backend that sends a burst of interim heads with no final response is
/// failed after a bounded number of them, rather than holding the request
/// (or a worker, when the frames are already buffered) in the header wait.
#[tokio::test]
async fn an_unbounded_run_of_interim_responses_fails_the_request() {
    let mut script = vec![H3Step::AcceptStream];
    script.extend((0..40).map(|_| interim("102")));
    script.push(final_ok());
    let (_backend, port, tls) = backend("h3-interim-burst", script).await;
    // A read timeout long enough that only the interim-response cap can end
    // the wait inside the test's own bound.
    let proxy = proxy(port, 30_000);
    let pool = pool();

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        h3_pool_buffered_request_for_test(
            &pool,
            &proxy,
            None,
            "GET",
            &format!("https://127.0.0.1:{port}/interim"),
            &host_header(port),
            bytes::Bytes::new(),
            std::future::ready(Ok(tls)),
        ),
    )
    .await
    .expect("a burst of interim responses must end the request promptly");
    let error = match result {
        Ok(response) => panic!(
            "40 interim responses exceed the cap; got status {}",
            response.status
        ),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("interim (1xx) responses"),
        "the request must fail on the interim-response cap: {error}"
    );
    assert!(error.request_on_wire());
}
