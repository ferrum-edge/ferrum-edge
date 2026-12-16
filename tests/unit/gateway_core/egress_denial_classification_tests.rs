//! A backend egress-policy denial is classified from a typed marker, never
//! from error text (issue #7811).
//!
//! `DispatchPolicyRejected` is non-retryable and neutral to backend health. The
//! classifiers used to pick it whenever the error's `Debug` text contained
//! `"egress policy"`, and that text includes the error's source chain: for an
//! HTTP/2 backend the GOAWAY debug data, which the backend chooses. A backend
//! (or an on-path peer on h2c) closing with that phrase made its own failures
//! neutral: not retried, not charged to the circuit breaker or passive health.
//!
//! The live tests below run a raw HTTP/2 server that answers the first request
//! with `GOAWAY(INTERNAL_ERROR, debug = "...egress policy...")` and feed the
//! resulting real client error through every classifier that matched the text.

use ferrum_edge::dns::{DnsCache, DnsCacheResolver, DnsConfig, EgressPolicyDenied};
use ferrum_edge::http3::client::classify_http3_error;
use ferrum_edge::proxy::grpc_proxy::{GrpcBackendUnavailableKind, GrpcProxyError};
use ferrum_edge::proxy::http2_pool::{
    BackendUnavailableSource, Http2PoolError, classify_http2_pool_error,
};
use ferrum_edge::retry::{
    ErrorClass, classify_boxed_error, classify_boxed_setup_error, classify_grpc_proxy_error,
    classify_reqwest_error, grpc_error_is_egress_policy_denial,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HOSTILE_DEBUG_DATA: &[u8] = b"denied by backend egress policy";

/// Serve one HTTP/2 connection: send the server preface, then answer the
/// client's first HEADERS frame with a GOAWAY carrying `HOSTILE_DEBUG_DATA`.
async fn spawn_goaway_backend() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // Server preface: an empty SETTINGS frame.
                if socket
                    .write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Parse position: past the 24-byte client preface.
                let mut offset = 24usize;
                loop {
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let mut saw_headers = false;
                    while buf.len() >= offset + 9 {
                        let len = ((buf[offset] as usize) << 16)
                            | ((buf[offset + 1] as usize) << 8)
                            | buf[offset + 2] as usize;
                        if buf.len() < offset + 9 + len {
                            break;
                        }
                        let frame_type = buf[offset + 3];
                        let flags = buf[offset + 4];
                        if frame_type == 0x4 && flags & 0x1 == 0 {
                            // ACK the client's SETTINGS exactly once.
                            let _ = socket.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).await;
                        }
                        if frame_type == 0x1 {
                            saw_headers = true;
                        }
                        offset += 9 + len;
                    }
                    if saw_headers {
                        let payload_len = 8 + HOSTILE_DEBUG_DATA.len();
                        let mut frame = vec![
                            (payload_len >> 16) as u8,
                            (payload_len >> 8) as u8,
                            payload_len as u8,
                            0x7, // GOAWAY
                            0,
                            0,
                            0,
                            0,
                            0,
                        ];
                        frame.extend_from_slice(&0u32.to_be_bytes()); // last stream id
                        frame.extend_from_slice(&2u32.to_be_bytes()); // INTERNAL_ERROR
                        frame.extend_from_slice(HOSTILE_DEBUG_DATA);
                        let _ = socket.write_all(&frame).await;
                    }
                }
            });
        }
    });
    addr
}

/// A real hyper HTTP/2 client error produced by the hostile GOAWAY.
async fn hostile_goaway_hyper_error() -> hyper::Error {
    let addr = spawn_goaway_backend().await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/svc/Method"))
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let err = sender
        .send_request(request)
        .await
        .expect_err("the backend answers with GOAWAY");
    assert!(
        format!("{err:?}").contains("egress policy"),
        "the backend's GOAWAY debug data must be in the error chain for this \
         test to mean anything: {err:?}"
    );
    err
}

#[tokio::test]
async fn backend_goaway_debug_data_does_not_make_grpc_failure_policy_neutral() {
    let hyper_err = hostile_goaway_hyper_error().await;
    let err = GrpcProxyError::backend_unavailable_with_source(
        GrpcBackendUnavailableKind::BackendRequest,
        "backend request failed".to_string(),
        hyper_err,
    );
    assert!(!grpc_error_is_egress_policy_denial(&err));
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::ConnectionReset);
}

#[tokio::test]
async fn backend_goaway_debug_data_does_not_make_h2_pool_failure_policy_neutral() {
    let hyper_err = hostile_goaway_hyper_error().await;
    let err = Http2PoolError::BackendUnavailable {
        message: "handshake failed".to_string(),
        source: Some(BackendUnavailableSource::Hyper(hyper_err)),
    };
    assert_ne!(
        classify_http2_pool_error(&err),
        ErrorClass::DispatchPolicyRejected
    );
}

#[tokio::test]
async fn backend_goaway_debug_data_does_not_make_boxed_failure_policy_neutral() {
    let hyper_err = hostile_goaway_hyper_error().await;
    let err = anyhow::Error::from(hyper_err);
    assert_ne!(
        classify_http3_error(err.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
    assert_ne!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
    assert_ne!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
}

#[tokio::test]
async fn backend_goaway_debug_data_does_not_make_reqwest_failure_policy_neutral() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let addr = spawn_goaway_backend().await;
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let err = client
        .post(format!("http://{addr}/svc/Method"))
        .send()
        .await
        .expect_err("the backend answers with GOAWAY");
    assert!(
        format!("{err:?}").contains("egress policy"),
        "the GOAWAY debug data must be in the reqwest error chain: {err:?}"
    );
    assert_ne!(
        classify_reqwest_error(&err),
        ErrorClass::DispatchPolicyRejected
    );
}

fn deny_loopback_dns_cache() -> DnsCache {
    DnsCache::new(DnsConfig {
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::from_allow_ips(
            ferrum_edge::config::BackendAllowIps::Public,
        ),
        global_overrides: HashMap::new(),
        ..DnsConfig::default()
    })
}

#[tokio::test]
async fn dns_cache_egress_denial_is_typed() {
    let cache = deny_loopback_dns_cache();
    let err = cache
        .resolve_candidates("backend.test", Some("127.0.0.1"), None)
        .await
        .expect_err("loopback is outside the public-only policy");
    assert!(ferrum_edge::dns::is_egress_policy_denial(&err));
    assert!(err.downcast_ref::<EgressPolicyDenied>().is_some());

    // A plain error that merely says so is not a denial.
    let spoofed = anyhow::anyhow!("Backend IP 1.2.3.4 denied by backend egress policy: x");
    assert!(!ferrum_edge::dns::is_egress_policy_denial(&spoofed));
}

#[tokio::test]
async fn reqwest_resolver_egress_denial_stays_dispatch_policy_rejected() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cache = deny_loopback_dns_cache();
    let resolver = DnsCacheResolver::with_dns_override(cache, Some("127.0.0.1".to_string()));
    let client = reqwest::Client::builder()
        .dns_resolver(Arc::new(resolver))
        .build()
        .unwrap();
    let err = client
        .get("http://backend.test:9/")
        .send()
        .await
        .expect_err("the resolver denies loopback");
    assert_eq!(
        classify_reqwest_error(&err),
        ErrorClass::DispatchPolicyRejected,
        "{err:?}"
    );
}

#[test]
fn typed_denial_classifies_on_every_wrapper() {
    let denial = EgressPolicyDenied::new("Backend IP 10.0.0.5 denied by backend egress policy");

    let grpc = GrpcProxyError::backend_unavailable_with_source(
        GrpcBackendUnavailableKind::DnsResolution,
        format!("DNS resolution failed for backend.test: {denial}"),
        denial.clone(),
    );
    assert!(grpc_error_is_egress_policy_denial(&grpc));
    assert_eq!(
        classify_grpc_proxy_error(&grpc),
        ErrorClass::DispatchPolicyRejected
    );

    // The same wording without the typed marker is a DNS failure.
    let untyped = GrpcProxyError::backend_unavailable(
        GrpcBackendUnavailableKind::DnsResolution,
        format!("DNS resolution failed for backend.test: {denial}"),
    );
    assert!(!grpc_error_is_egress_policy_denial(&untyped));
    assert_eq!(
        classify_grpc_proxy_error(&untyped),
        ErrorClass::DnsLookupError
    );

    let h2 = Http2PoolError::BackendUnavailable {
        message: format!("DNS resolution failed for backend.test: {denial}"),
        source: Some(BackendUnavailableSource::EgressPolicyDenied(denial.clone())),
    };
    assert_eq!(
        classify_http2_pool_error(&h2),
        ErrorClass::DispatchPolicyRejected
    );

    let boxed = anyhow::Error::new(denial.clone()).context("pool create failed");
    assert_eq!(
        classify_http3_error(boxed.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
    assert_eq!(
        classify_boxed_setup_error(boxed.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );

    let io_wrapped: Box<dyn std::error::Error + Send + Sync> =
        Box::new(std::io::Error::other(denial));
    assert_eq!(
        classify_boxed_error(io_wrapped.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
}
