//! Native-H3 backend requests carry the outbound `Host` as `:authority`
//! (issue #7827).
//!
//! RFC 9114 §4.3.1: a client that generates HTTP/3 requests directly SHOULD
//! use `:authority` instead of `Host`. Envoy and aioquic / hypercorn origins
//! reject a request whose field section has `host` and no `:authority`, and
//! the `h3` crate emits `:authority` only from the request target's
//! authority. These tests pin the request head the pool builds and what a
//! live HTTP/3 backend receives on both the buffered and the streaming pool
//! entry points.

use std::sync::Arc;

use ferrum_edge::_test_support::{
    h3_pool_buffered_request_for_test, h3_pool_streaming_request_with_target_for_test,
};
use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, BackendTlsConfig, DispatchKind, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::{Http3ConnectionPool, h3_backend_request_head_for_test};
use http::header::{HeaderName, HeaderValue};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::ports::reserve_udp_port;

fn header(name: &'static str, value: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static(name),
        HeaderValue::from_bytes(value.as_bytes()).expect("header value"),
    )
}

fn host_fields(request: &http::Request<()>) -> Vec<String> {
    request
        .headers()
        .get_all(http::header::HOST)
        .iter()
        .map(|value| value.to_str().expect("ascii host").to_string())
        .collect()
}

#[test]
fn single_host_becomes_the_request_target_authority() {
    let request = h3_backend_request_head_for_test(
        http::Method::POST,
        "/api/items?page=2",
        &[
            header("host", "backend.example:8443"),
            header("x-request-id", "abc"),
            header("connection", "keep-alive"),
            header("te", "trailers"),
        ],
    )
    .expect("request head");

    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(
        request.uri().scheme_str(),
        Some("https"),
        "HTTP/3 targets are always https"
    );
    assert_eq!(
        request.uri().authority().map(|a| a.as_str()),
        Some("backend.example:8443"),
        "the outbound Host must become the request target authority so h3 emits :authority"
    );
    assert_eq!(
        request.uri().path_and_query().map(|pq| pq.as_str()),
        Some("/api/items?page=2")
    );
    assert!(
        host_fields(&request).is_empty(),
        "a lifted Host must not be sent a second time as a regular field"
    );
    assert_eq!(
        request.headers().get("x-request-id").map(|v| v.as_bytes()),
        Some(&b"abc"[..])
    );
    assert!(request.headers().get("connection").is_none());
    assert!(
        request.headers().get("te").is_none(),
        "te is hop-by-hop outside the gRPC builder"
    );
}

#[test]
fn bare_host_without_port_is_lifted_verbatim() {
    let request = h3_backend_request_head_for_test(
        http::Method::GET,
        "/",
        &[header("host", "api.example.com")],
    )
    .expect("request head");

    assert_eq!(
        request.uri().authority().map(|a| a.as_str()),
        Some("api.example.com")
    );
    assert!(host_fields(&request).is_empty());
}

#[test]
fn host_that_is_not_one_usable_authority_keeps_the_path_only_target() {
    // Repeated Host: there is no single value to lift.
    let repeated = h3_backend_request_head_for_test(
        http::Method::GET,
        "/x",
        &[header("host", "a.example"), header("host", "b.example")],
    )
    .expect("request head");
    assert!(repeated.uri().authority().is_none());
    assert_eq!(host_fields(&repeated), vec!["a.example", "b.example"]);

    // Userinfo is forbidden in :authority for https (RFC 9114 §4.3.1).
    let userinfo = h3_backend_request_head_for_test(
        http::Method::GET,
        "/x",
        &[header("host", "user@backend.example")],
    )
    .expect("request head");
    assert!(userinfo.uri().authority().is_none());
    assert_eq!(host_fields(&userinfo), vec!["user@backend.example"]);

    // No Host at all: nothing to lift, nothing invented here (the dispatch
    // header builders synthesize one before this point; issue #7590).
    let absent =
        h3_backend_request_head_for_test(http::Method::GET, "/x", &[header("x-request-id", "abc")])
            .expect("request head");
    assert!(absent.uri().authority().is_none());
    assert!(host_fields(&absent).is_empty());
}

/// A scripted HTTP/3 backend answering `requests` requests on one connection,
/// and a client TLS config trusting its CA.
async fn authority_backend(requests: usize) -> (ScriptedH3Backend, u16, Arc<rustls::ClientConfig>) {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new("h3-backend-authority").expect("test CA");
    let (cert, key) = ca.valid().expect("leaf cert");
    let udp = reserve_udp_port().await.expect("reserve udp port");
    let port = udp.port;
    let mut builder = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(&cert, &key));
    for _ in 0..requests {
        builder = builder
            .step(H3Step::AcceptStream)
            .step(H3Step::RespondHeadersEndStream(vec![
                (":status", "200".to_string()),
                ("content-length", "0".to_string()),
            ]));
    }
    // Keep the connection open so the end-of-script teardown cannot race the
    // client's last response read; the backend handle aborts it on drop.
    let backend = builder
        .step(H3Step::StallFor(std::time::Duration::from_secs(60)))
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

fn authority_proxy(port: u16) -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-backend-authority",
        "namespace": "default",
        "listen_path": "/authority",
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

#[tokio::test]
async fn h3_backend_receives_authority_and_no_host_field() {
    let (backend, port, client_tls) = authority_backend(2).await;
    let proxy = authority_proxy(port);
    let pool = Http3ConnectionPool::new(
        Arc::new(EnvConfig::default()),
        DnsCache::new(DnsConfig::default()),
    );
    let url = format!("https://127.0.0.1:{port}/authority/check?x=1");
    let headers = vec![
        header("host", "vhost.example:9443"),
        header("x-request-id", "rid-7827"),
    ];

    let buffered = h3_pool_buffered_request_for_test(
        &pool,
        &proxy,
        None,
        "GET",
        &url,
        &headers,
        bytes::Bytes::new(),
        std::future::ready(Ok(client_tls.clone())),
    )
    .await
    .unwrap_or_else(|e| panic!("buffered native-H3 request must be served: {e}"));
    assert_eq!(buffered.status, 200);

    let streaming = h3_pool_streaming_request_with_target_for_test(
        &pool,
        &proxy,
        ("127.0.0.1", port, port),
        "POST",
        &url,
        &headers,
        bytes::Bytes::from_static(b"payload"),
        std::future::ready(Ok(client_tls)),
    )
    .await
    .unwrap_or_else(|e| panic!("streaming native-H3 request must be served: {e}"));
    assert_eq!(streaming.status, 200);
    drop(streaming);

    let received = backend.received_requests().await;
    assert_eq!(received.len(), 2, "both requests must reach the backend");
    for request in &received {
        assert_eq!(
            request.authority.as_deref(),
            Some("vhost.example:9443"),
            "{} request must carry the outbound Host as :authority",
            request.method
        );
        assert_eq!(request.path, "/authority/check");
        assert!(
            !request
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("host")),
            "{} request must not repeat the authority as a host field: {:?}",
            request.method,
            request.headers
        );
        assert!(
            request
                .headers
                .iter()
                .any(|(name, value)| name == "x-request-id" && value == "rid-7827"),
            "ordinary request headers must still be forwarded: {:?}",
            request.headers
        );
    }
    assert!(backend.step_errors().await.is_empty());

    drop(backend);
}
