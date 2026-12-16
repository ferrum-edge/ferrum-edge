//! End-to-end native HTTP/3 request-header-section-too-large handling.
//!
//! When a request's header section exceeds a native HTTP/3 backend's advertised
//! `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2), h3 refuses to open the
//! request stream before any bytes reach the backend. Every native-H3 dispatch
//! path (HTTP/1.1–HTTP/2-to-HTTP/3 bridge, HTTP/3-to-HTTP/3 streaming, buffered
//! and retry, and native gRPC over HTTP/3) must classify that refusal as the
//! typed client error `ErrorClass::RequestHeaderTooLarge`, answer HTTP `431`
//! (or Trailers-Only gRPC `RESOURCE_EXHAUSTED` under HTTP `200`) with no
//! `X-Gateway-Error`, skip retries (never rotating to another target), preserve
//! cached HTTP/3 capability, and stay neutral for backend circuit breakers and
//! passive health.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ferrum_edge::config::db_backend::namespaced_runtime_key;
use ferrum_edge::config::env_config::OperatingMode;
use ferrum_edge::config::types::{
    BackendScheme, BackendTlsConfig, BackoffStrategy, CircuitBreakerConfig, DispatchKind,
    GatewayConfig, HealthCheckConfig, LoadBalancerAlgorithm, PassiveHealthCheck, Proxy,
    RetryConfig, Upstream, UpstreamTarget,
};
use ferrum_edge::config::{BackendEgressPolicy, EnvConfig};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::config::Http3ServerConfig;
use ferrum_edge::http3::server::{Http3ListenerOptions, start_http3_listener_with_signal};
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, ProtocolSupport, capability_key_for_proxy_target,
};
use ferrum_edge::proxy::{ProxyState, handle_proxy_request};
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::scaffolding::backends::H3TlsConfig;
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::bind_quinn_client_endpoint;
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_udp_port;

/// Advertised backend `SETTINGS_MAX_FIELD_SECTION_SIZE` for the small-limit
/// origin — well below the gateway's default 64 KiB frontend header ceiling so
/// oversized requests pass the frontend and are refused at the backend H3
/// stream-open boundary.
const ORIGIN_MAX_FIELD_SECTION_SIZE: u64 = 1024;

/// Advertised backend `SETTINGS_MAX_FIELD_SECTION_SIZE` for the retry fallback
/// origin — large enough to accept the oversized request with `200` if a retry
/// ever rotated onto it.
const FALLBACK_ORIGIN_MAX_FIELD_SECTION_SIZE: u64 = 64 * 1024;

/// Header value size chosen to clear the frontend limit (8 KiB single-header
/// default) while exceeding `ORIGIN_MAX_FIELD_SECTION_SIZE`.
const OVERSIZED_HEADER_LEN: usize = 4 * ORIGIN_MAX_FIELD_SECTION_SIZE as usize;

struct CountingH3Origin {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CountingH3Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_counting_h3_origin(max_field_section_size: u64) -> CountingH3Origin {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new("h3-header-section-too-large-origin").expect("test CA");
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
    let requests = Arc::new(AtomicUsize::new(0));
    let connections_task = connections.clone();
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            let requests_conn = requests_task.clone();
            tokio::spawn(async move {
                let Ok(mut h3) = h3::server::builder()
                    .max_field_section_size(max_field_section_size)
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    requests_conn.fetch_add(1, Ordering::SeqCst);
                    let is_grpc = request
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|ct| ct.starts_with("application/grpc"));
                    tokio::spawn(async move {
                        while let Ok(Some(_)) = stream.recv_data().await {}
                        if is_grpc {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(())
                                .expect("grpc response");
                            let _ = stream.send_response(response).await;
                        } else {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-length", "2")
                                .body(())
                                .expect("plain response");
                            let _ = stream.send_response(response).await;
                            let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    CountingH3Origin {
        port,
        connections,
        requests,
        task,
    }
}

fn make_h3_proxy(id: &str, listen_path: &str, origin_port: u16, with_retry: bool) -> Proxy {
    let value = serde_json::json!({
        "id": id,
        "namespace": "default",
        "listen_path": listen_path,
        "backend_scheme": "https",
        "backend_host": "127.0.0.1",
        "backend_port": origin_port,
        "backend_tls_verify_server_cert": false,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 5000,
        "backend_write_timeout_ms": 5000,
        "pool_http3_connections_per_backend": 1
    });
    let mut proxy: Proxy = serde_json::from_value(value).expect("proxy config");
    proxy.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 30,
        // Deliberately include 431 alongside the default 5xx codes so the test
        // proves neutrality comes from `ErrorClass::RequestHeaderTooLarge`, not
        // merely from 431 being absent from `failure_status_codes`.
        failure_status_codes: vec![431, 500, 502, 503, 504],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    });
    if with_retry {
        proxy.retry = Some(RetryConfig {
            max_retries: 2,
            retry_on_connect_failure: true,
            // Include 431 here too so the test proves `RequestHeaderTooLarge`
            // is never retried even when 431 is listed in retryable_status_codes.
            retryable_status_codes: vec![431, 502, 503, 504],
            retryable_methods: vec!["GET".to_string(), "POST".to_string()],
            backoff: BackoffStrategy::Fixed { delay_ms: 5 },
        });
    }
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.resolved_tls = BackendTlsConfig::from_proxy(&proxy);
    proxy
}

fn make_passive_health_upstream(id: &str, origin_port: u16) -> Upstream {
    let mut upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "default",
        "backend_tls_verify_server_cert": false,
        "targets": [
            {
                "host": "127.0.0.1",
                "port": origin_port,
                "weight": 1
            }
        ]
    }))
    .expect("upstream config");
    upstream.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            unhealthy_status_codes: vec![431, 500, 502, 503, 504],
            unhealthy_threshold: 2,
            unhealthy_window_seconds: 60,
            healthy_after_seconds: 30,
            max_ejection_percent: Some(100),
            consecutive_error_mode: true,
            ..PassiveHealthCheck::default()
        }),
    });
    upstream
}

fn make_retry_rotation_upstream(id: &str, small_port: u16, fallback_port: u16) -> Upstream {
    let mut upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "default",
        "backend_tls_verify_server_cert": false,
        "targets": [
            {
                "host": "127.0.0.1",
                "port": small_port,
                "weight": 1
            },
            {
                "host": "127.0.0.1",
                "port": fallback_port,
                "weight": 1
            }
        ]
    }))
    .expect("retry upstream config");
    upstream.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    upstream.hash_on = Some("header:x-shard".to_string());
    upstream
}

/// Seed H3 support alongside proven TCP fallback (`h1` + `h2_tls`) so an
/// erroneous `mark_h3_unsupported` call would actually downgrade `plain_http.h3`
/// to `Unsupported` instead of being suppressed by the TCP-proof guard.
fn seed_h3_supported(state: &ProxyState, proxy: &Proxy, target: Option<&UpstreamTarget>) {
    let mut record = BackendCapabilityRecord::default();
    record.plain_http.h1 = ProtocolSupport::Supported;
    record.plain_http.h2_tls = ProtocolSupport::Supported;
    record.plain_http.h3 = ProtocolSupport::Supported;
    state
        .backend_capabilities
        .upsert(capability_key_for_proxy_target(proxy, target), record);
}

fn direct_breaker_key(origin_port: u16) -> String {
    ferrum_edge::circuit_breaker::target_key("127.0.0.1", origin_port)
}

fn seed_one_breaker_failure(state: &ProxyState, proxy: &Proxy, target_key: &str, context: &str) {
    let cb = state
        .circuit_breaker_cache
        .peek(&proxy.namespace, &proxy.id, Some(target_key))
        .unwrap_or_else(|| {
            panic!("{context}: expected circuit breaker entry for {target_key} after warmup")
        });
    cb.record_failure(502, false, false);
    assert_eq!(
        cb.state_name(),
        "closed",
        "{context}: seeded breaker must stay closed"
    );
    assert_eq!(
        cb.failure_count(),
        1,
        "{context}: seeded breaker must have 1 prior failure"
    );
}

fn assert_breaker_neutral_and_h3_supported(
    state: &ProxyState,
    proxy: &Proxy,
    target: Option<&UpstreamTarget>,
    target_key: &str,
    expected_failures: u32,
    context: &str,
) {
    let cb = state
        .circuit_breaker_cache
        .peek(&proxy.namespace, &proxy.id, Some(target_key))
        .unwrap_or_else(|| panic!("{context}: expected circuit breaker entry for {target_key}"));
    assert_eq!(
        cb.state_name(),
        "closed",
        "{context}: oversized request header section must not open the circuit breaker"
    );
    assert_eq!(
        cb.failure_count(),
        expected_failures,
        "{context}: oversized request header section must be neutral (neither increment nor reset breaker failures)"
    );
    let capability = state
        .backend_capabilities
        .get(proxy, target)
        .unwrap_or_else(|| panic!("{context}: expected cached capability"));
    assert_eq!(
        capability.plain_http.h3,
        ProtocolSupport::Supported,
        "{context}: oversized request header section must not downgrade H3 capability"
    );
}

fn test_env_config() -> EnvConfig {
    EnvConfig {
        mode: OperatingMode::File,
        enable_http3: true,
        tls_no_verify: true,
        pool_warmup_enabled: false,
        max_connections: 0,
        shutdown_drain_seconds: 0,
        backend_allow_ips: BackendEgressPolicy::unrestricted(),
        ..EnvConfig::default()
    }
}

fn frontend_server_tls_config(ca: &TestCa) -> Arc<rustls::ServerConfig> {
    let (cert_pem, key_pem) = ca.valid().expect("frontend leaf cert");
    let cert_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .filter_map(|c| c.ok())
            .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("frontend key");
    let provider = crate::ring_provider::provider();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .expect("with_single_cert");
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(config)
}

fn frontend_client_tls_config(ca: &TestCa) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert_der in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()).filter_map(|c| c.ok()) {
        roots.add(cert_der).expect("add frontend CA");
    }
    let mut client_tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(client_tls)
}

fn frontend_tls_policy() -> ferrum_edge::tls::TlsPolicy {
    ferrum_edge::tls::TlsPolicy {
        protocol_versions: vec![&rustls::version::TLS13],
        crypto_provider: Arc::new(crate::ring_provider::provider()),
        prefer_server_cipher_order: true,
        session_cache_size: 4096,
        early_data_max_size: 0,
    }
}

/// Cross-protocol HTTP/1.1 → native HTTP/3 bridge (streaming GET/POST,
/// buffered + retry with a second target that would accept the request, and
/// upstream passive health): repeated requests whose header section exceeds the
/// H3 backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` return `431` with
/// no `X-Gateway-Error`, never retry or rotate to the fallback target, never
/// downgrade H3 capability, never evict the pooled QUIC connection, and stay
/// strictly neutral for both the circuit breaker and passive health.
#[tokio::test]
async fn h1_to_native_h3_oversized_header_section_returns_431_and_keeps_breaker_closed() {
    let origin = start_counting_h3_origin(ORIGIN_MAX_FIELD_SECTION_SIZE).await;
    let fallback_origin = start_counting_h3_origin(FALLBACK_ORIGIN_MAX_FIELD_SECTION_SIZE).await;
    let origin_cb_key = direct_breaker_key(origin.port);

    let stream_proxy = make_h3_proxy("h1-h3-stream", "/stream", origin.port, false);

    let retry_upstream =
        make_retry_rotation_upstream("h1-h3-retry-up", origin.port, fallback_origin.port);
    let retry_small_target = retry_upstream.targets[0].clone();
    let retry_fallback_target = retry_upstream.targets[1].clone();
    let mut retry_proxy = make_h3_proxy("h1-h3-retry", "/retry", origin.port, true);
    retry_proxy.upstream_id = Some(retry_upstream.id.clone());

    let passive_upstream = make_passive_health_upstream("h1-h3-passive-up", origin.port);
    let passive_target = passive_upstream.targets[0].clone();
    let passive_target_key =
        ferrum_edge::circuit_breaker::target_key(&passive_target.host, passive_target.port);
    let mut passive_proxy = make_h3_proxy("h1-h3-passive", "/passive", origin.port, false);
    passive_proxy.upstream_id = Some(passive_upstream.id.clone());

    let mut gateway_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            stream_proxy.clone(),
            retry_proxy.clone(),
            passive_proxy.clone(),
        ],
        upstreams: vec![retry_upstream.clone(), passive_upstream.clone()],
        ..Default::default()
    };
    gateway_config.normalize_fields();
    let stream_proxy = gateway_config.proxies[0].clone();
    let retry_proxy = gateway_config.proxies[1].clone();
    let passive_proxy = gateway_config.proxies[2].clone();

    let (state, _handles) = ProxyState::new(
        gateway_config,
        DnsCache::new(DnsConfig::default()),
        test_env_config(),
        None,
        None,
    )
    .expect("proxy state");
    seed_h3_supported(&state, &stream_proxy, None);
    seed_h3_supported(&state, &retry_proxy, Some(&retry_small_target));
    seed_h3_supported(&state, &retry_proxy, Some(&retry_fallback_target));
    seed_h3_supported(&state, &passive_proxy, Some(&passive_target));

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = listener.local_addr().expect("gateway addr");
    let state_server = state.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, remote_addr)) = listener.accept().await else {
                break;
            };
            let state = state_server.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder.http1().max_buf_size(state.max_header_size_bytes);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = state.clone();
                    async move { handle_proxy_request(req, state, remote_addr, false, None, None).await }
                });
                let _ = builder.serve_connection_with_upgrades(io, svc).await;
            });
        }
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    let large_header = "h".repeat(OVERSIZED_HEADER_LEN);

    // 1. Direct-backend streaming GET and streaming-incoming-body POST.
    for (label, path, use_post_body) in [
        ("h1->h3 streaming GET", "/stream", false),
        ("h1->h3 streaming POST", "/stream", true),
    ] {
        let url = format!("http://{gateway_addr}{path}");

        // Warm up so the backend's SETTINGS_MAX_FIELD_SECTION_SIZE is applied.
        let warm = if use_post_body {
            client.post(&url).body("ping").send().await
        } else {
            client.get(&url).send().await
        }
        .expect("warmup request");
        assert_eq!(warm.status(), 200, "{label}: warmup must succeed");
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Seed 1 prior failure (one short of failure_threshold=2) so a Failure
        // outcome would open the breaker and a Success outcome would reset it
        // to 0; only a truly Neutral outcome leaves it closed at 1.
        seed_one_breaker_failure(&state, &stream_proxy, &origin_cb_key, label);
        let requests_before_oversized = origin.requests.load(Ordering::SeqCst);

        // Exceed failure_threshold (2) with 4 consecutive oversized-header requests.
        for i in 0..4 {
            let req = if use_post_body {
                client.post(&url).body("ping")
            } else {
                client.get(&url)
            };
            let resp = req
                .header("x-large", &large_header)
                .send()
                .await
                .unwrap_or_else(|e| panic!("{label} oversized request {i} transport error: {e}"));
            assert_eq!(
                resp.status(),
                431,
                "{label} oversized request {i} must return 431"
            );
            assert!(
                resp.headers().get("x-gateway-error").is_none(),
                "{label} oversized request {i} must not carry X-Gateway-Error"
            );
            let body = resp.text().await.expect("431 body");
            assert_eq!(body, r#"{"error":"Request header fields too large"}"#);
        }

        assert_eq!(
            origin.requests.load(Ordering::SeqCst),
            requests_before_oversized,
            "{label}: oversized header sections must never reach the backend"
        );
        assert_breaker_neutral_and_h3_supported(
            &state,
            &stream_proxy,
            None,
            &origin_cb_key,
            1,
            label,
        );

        // Normal traffic continues to succeed and resets the seeded failure count.
        let followup = if use_post_body {
            client.post(&url).body("ping").send().await
        } else {
            client.get(&url).send().await
        }
        .expect("followup request");
        assert_eq!(followup.status(), 200, "{label}: followup must succeed");
        assert_breaker_neutral_and_h3_supported(
            &state,
            &stream_proxy,
            None,
            &origin_cb_key,
            0,
            label,
        );
    }

    // 2. Buffered + retry route with two H3 targets: pin `x-shard` to the small
    //    origin; if a retry ever fired, rotation to `fallback_origin` (64 KiB
    //    limit) would succeed with 200 and increment `fallback_origin.requests`.
    let retry_url = format!("http://{gateway_addr}/retry");
    let mut small_shard = None;
    for candidate in 0..64 {
        let key = format!("shard-{candidate}");
        let origin_before = origin.requests.load(Ordering::SeqCst);
        let resp = client
            .get(&retry_url)
            .header("x-shard", &key)
            .send()
            .await
            .expect("shard probe");
        assert_eq!(resp.status(), 200);
        if origin.requests.load(Ordering::SeqCst) > origin_before {
            small_shard = Some(key);
            break;
        }
    }
    let small_shard = small_shard.expect("must find a ConsistentHashing key hitting small origin");
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(
        &state,
        &retry_proxy,
        &origin_cb_key,
        "h1->h3 buffered+retry",
    );
    let small_before = origin.requests.load(Ordering::SeqCst);
    let fallback_before = fallback_origin.requests.load(Ordering::SeqCst);
    for i in 0..4 {
        let resp = client
            .get(&retry_url)
            .header("x-shard", &small_shard)
            .header("x-large", &large_header)
            .send()
            .await
            .unwrap_or_else(|e| panic!("h1->h3 retry oversized request {i} failed: {e}"));
        assert_eq!(resp.status(), 431);
        assert!(resp.headers().get("x-gateway-error").is_none());
        let body = resp.text().await.expect("431 body");
        assert_eq!(body, r#"{"error":"Request header fields too large"}"#);
    }
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        small_before,
        "h1->h3 buffered+retry: oversized request must never reach small origin"
    );
    assert_eq!(
        fallback_origin.requests.load(Ordering::SeqCst),
        fallback_before,
        "h1->h3 buffered+retry: oversized request must never retry/rotate to fallback origin"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &retry_proxy,
        Some(&retry_small_target),
        &origin_cb_key,
        1,
        "h1->h3 buffered+retry",
    );
    let retry_followup = client
        .get(&retry_url)
        .header("x-shard", &small_shard)
        .send()
        .await
        .expect("retry followup");
    assert_eq!(retry_followup.status(), 200);
    assert_breaker_neutral_and_h3_supported(
        &state,
        &retry_proxy,
        Some(&retry_small_target),
        &origin_cb_key,
        0,
        "h1->h3 buffered+retry",
    );

    // 3. Upstream-backed passive health neutrality check: seed 1 consecutive
    //    failure (one short of unhealthy_threshold=2 with consecutive_error_mode),
    //    send 4 oversized-header requests (431), verify the target is neither
    //    ejected nor reset to 0 (so one subsequent real 502 immediately ejects).
    let passive_url = format!("http://{gateway_addr}/passive");
    let passive_warm = client
        .get(&passive_url)
        .send()
        .await
        .expect("passive warmup");
    assert_eq!(passive_warm.status(), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(
        &state,
        &passive_proxy,
        &passive_target_key,
        "h1->h3 passive health",
    );
    let passive_cfg = passive_upstream
        .health_checks
        .as_ref()
        .and_then(|hc| hc.passive.as_ref());
    state.health_checker.report_response(
        &passive_proxy.namespace,
        &passive_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    let runtime_key = namespaced_runtime_key(&passive_proxy.namespace, &passive_proxy.id);
    let is_ejected = || {
        state
            .health_checker
            .passive_health
            .get(&runtime_key)
            .is_some_and(|health| health.unhealthy.contains_key(&passive_target_key))
    };
    assert!(!is_ejected(), "1 seeded failure must not eject yet");

    for i in 0..4 {
        let resp = client
            .get(&passive_url)
            .header("x-large", &large_header)
            .send()
            .await
            .unwrap_or_else(|e| panic!("passive oversized request {i} failed: {e}"));
        assert_eq!(resp.status(), 431);
        assert!(resp.headers().get("x-gateway-error").is_none());
    }
    assert!(
        !is_ejected(),
        "oversized request header sections must not passively eject the backend target"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &passive_proxy,
        Some(&passive_target),
        &passive_target_key,
        1,
        "h1->h3 passive health",
    );
    // One more real 502 completes the 2-failure consecutive streak — proving
    // the 4 oversized-header 431s did NOT reset the passive-health streak.
    state.health_checker.report_response(
        &passive_proxy.namespace,
        &passive_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    assert!(
        is_ejected(),
        "oversized request header sections must not reset prior passive-health failures"
    );

    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "oversized header sections must neither evict the pooled QUIC connection nor dial retries"
    );

    server_task.abort();
}

struct H3ClientResponse {
    response: http::Response<()>,
    trailers: Option<http::HeaderMap>,
}

impl H3ClientResponse {
    fn status(&self) -> http::StatusCode {
        self.response.status()
    }

    fn headers(&self) -> &http::HeaderMap {
        self.response.headers()
    }

    fn grpc_status(&self) -> Option<&str> {
        self.trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .or_else(|| self.response.headers().get("grpc-status"))
            .and_then(|v| v.to_str().ok())
    }
}

async fn send_h3_client_request(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: http::Request<()>,
    body: Option<Bytes>,
) -> H3ClientResponse {
    send_h3_client_request_with_trailers(send_request, request, body, None).await
}

async fn send_h3_client_request_with_trailers(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: http::Request<()>,
    body: Option<Bytes>,
    trailers: Option<http::HeaderMap>,
) -> H3ClientResponse {
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send H3 request");
    // The gateway may answer 431 and halt the request body (STOP_SENDING)
    // before the client finishes sending a POST payload; ignore a send-side
    // halt so we always observe the gateway's response head.
    if let Some(bytes) = body {
        let _ = stream.send_data(bytes).await;
    }
    if let Some(trailer_map) = trailers {
        let _ = stream.send_trailers(trailer_map).await;
    }
    let _ = stream.finish().await;
    let response = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
        .await
        .expect("H3 response timed out")
        .expect("H3 response");
    let mut data_ok = true;
    loop {
        match stream.recv_data().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                data_ok = false;
                break;
            }
        }
    }
    let trailers = if data_ok {
        tokio::time::timeout(Duration::from_secs(10), stream.recv_trailers())
            .await
            .expect("H3 trailers timed out")
            .ok()
            .flatten()
    } else {
        None
    };
    H3ClientResponse { response, trailers }
}

/// Native HTTP/3 → HTTP/3 dispatch across streaming, buffered + retry (with a
/// second fallback target), and native gRPC over HTTP/3: an oversized request
/// header section yields HTTP `431` (or gRPC Trailers-Only `RESOURCE_EXHAUSTED`
/// under HTTP `200`) with no `X-Gateway-Error`, no retries or target rotation,
/// no capability downgrade, and a neutral circuit breaker.
#[tokio::test]
async fn h3_to_native_h3_oversized_header_section_returns_431_and_grpc_resource_exhausted() {
    let origin = start_counting_h3_origin(ORIGIN_MAX_FIELD_SECTION_SIZE).await;
    let fallback_origin = start_counting_h3_origin(FALLBACK_ORIGIN_MAX_FIELD_SECTION_SIZE).await;
    let origin_cb_key = direct_breaker_key(origin.port);

    let stream_proxy = make_h3_proxy("h3-h3-stream", "/h3-stream", origin.port, false);

    let retry_upstream =
        make_retry_rotation_upstream("h3-h3-retry-up", origin.port, fallback_origin.port);
    let retry_small_target = retry_upstream.targets[0].clone();
    let retry_fallback_target = retry_upstream.targets[1].clone();
    let mut retry_proxy = make_h3_proxy("h3-h3-retry", "/h3-retry", origin.port, true);
    retry_proxy.upstream_id = Some(retry_upstream.id.clone());

    let grpc_proxy = make_h3_proxy("h3-h3-grpc", "/h3-grpc", origin.port, false);

    let mut gateway_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![
            stream_proxy.clone(),
            retry_proxy.clone(),
            grpc_proxy.clone(),
        ],
        upstreams: vec![retry_upstream.clone()],
        ..Default::default()
    };
    gateway_config.normalize_fields();
    let stream_proxy = gateway_config.proxies[0].clone();
    let retry_proxy = gateway_config.proxies[1].clone();
    let grpc_proxy = gateway_config.proxies[2].clone();

    let (state, _handles) = ProxyState::new(
        gateway_config,
        DnsCache::new(DnsConfig::default()),
        test_env_config(),
        None,
        None,
    )
    .expect("proxy state");
    seed_h3_supported(&state, &stream_proxy, None);
    seed_h3_supported(&state, &retry_proxy, Some(&retry_small_target));
    seed_h3_supported(&state, &retry_proxy, Some(&retry_fallback_target));
    seed_h3_supported(&state, &grpc_proxy, None);

    let frontend_ca = TestCa::new("h3-header-section-too-large-frontend").expect("frontend CA");
    let server_tls = frontend_server_tls_config(&frontend_ca);
    let tls_policy = frontend_tls_policy();
    let frontend_port = reserve_udp_port()
        .await
        .expect("reserve frontend udp port")
        .drop_and_take_port();
    let frontend_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, frontend_port));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let listener_state = state.clone();
    let listener_task = tokio::spawn(async move {
        let result = start_http3_listener_with_signal(
            frontend_addr,
            listener_state,
            shutdown_rx,
            server_tls,
            Http3ServerConfig::default(),
            &tls_policy,
            Http3ListenerOptions {
                started_tx: Some(started_tx),
                ..Http3ListenerOptions::default()
            },
        )
        .await;
        if let Err(error) = result {
            panic!("HTTP/3 listener failed: {error}");
        }
    });
    tokio::time::timeout(Duration::from_secs(10), started_rx)
        .await
        .expect("HTTP/3 listener did not start")
        .expect("HTTP/3 listener exited before starting");

    let client_tls = frontend_client_tls_config(&frontend_ca);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("QUIC client TLS");
    let mut client_endpoint =
        bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind client endpoint");
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));
    let connection = client_endpoint
        .connect(frontend_addr, "localhost")
        .expect("start QUIC connect")
        .await
        .expect("QUIC handshake");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let large_header = "h".repeat(OVERSIZED_HEADER_LEN);

    // 1. Plain H3 streaming (both bodyless GET and streaming-body POST).
    for (label, path, method, body) in [
        (
            "h3->h3 streaming GET",
            "/h3-stream",
            http::Method::GET,
            None,
        ),
        (
            "h3->h3 streaming POST",
            "/h3-stream",
            http::Method::POST,
            Some(Bytes::from_static(b"ping")),
        ),
    ] {
        let uri = format!("https://localhost:{frontend_port}{path}");
        let warm_req = http::Request::builder()
            .method(method.clone())
            .uri(&uri)
            .body(())
            .expect("warmup request");
        let warm = send_h3_client_request(&mut send_request, warm_req, body.clone()).await;
        assert_eq!(warm.status(), 200, "{label}: warmup must succeed");
        tokio::time::sleep(Duration::from_millis(200)).await;

        seed_one_breaker_failure(&state, &stream_proxy, &origin_cb_key, label);
        let requests_before = origin.requests.load(Ordering::SeqCst);
        for i in 0..4 {
            let req = http::Request::builder()
                .method(method.clone())
                .uri(&uri)
                .header("x-large", &large_header)
                .body(())
                .expect("oversized request");
            let resp = send_h3_client_request(&mut send_request, req, body.clone()).await;
            assert_eq!(
                resp.status(),
                431,
                "{label} oversized request {i} must return 431"
            );
            assert!(
                resp.headers().get("x-gateway-error").is_none(),
                "{label} oversized request {i} must not carry X-Gateway-Error"
            );
        }
        assert_eq!(
            origin.requests.load(Ordering::SeqCst),
            requests_before,
            "{label}: oversized header sections must never reach the backend"
        );
        assert_breaker_neutral_and_h3_supported(
            &state,
            &stream_proxy,
            None,
            &origin_cb_key,
            1,
            label,
        );

        let followup_req = http::Request::builder()
            .method(method)
            .uri(&uri)
            .body(())
            .expect("followup request");
        let followup = send_h3_client_request(&mut send_request, followup_req, body).await;
        assert_eq!(followup.status(), 200, "{label}: followup must succeed");
        assert_breaker_neutral_and_h3_supported(
            &state,
            &stream_proxy,
            None,
            &origin_cb_key,
            0,
            label,
        );
    }

    // 2. Plain H3 buffered + retry with two targets: verify zero retry rotation
    //    onto `fallback_origin` (which would accept the oversized headers).
    let retry_uri = format!("https://localhost:{frontend_port}/h3-retry");
    let mut small_shard = None;
    for candidate in 0..64 {
        let key = format!("h3-shard-{candidate}");
        let origin_before = origin.requests.load(Ordering::SeqCst);
        let probe_req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&retry_uri)
            .header("x-shard", &key)
            .body(())
            .expect("h3 shard probe");
        let resp = send_h3_client_request(&mut send_request, probe_req, None).await;
        assert_eq!(resp.status(), 200);
        if origin.requests.load(Ordering::SeqCst) > origin_before {
            small_shard = Some(key);
            break;
        }
    }
    let small_shard = small_shard.expect("must find an H3 shard key hitting small origin");
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(
        &state,
        &retry_proxy,
        &origin_cb_key,
        "h3->h3 buffered+retry",
    );
    let small_before = origin.requests.load(Ordering::SeqCst);
    let fallback_before = fallback_origin.requests.load(Ordering::SeqCst);
    for i in 0..4 {
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&retry_uri)
            .header("x-shard", &small_shard)
            .header("x-large", &large_header)
            .body(())
            .expect("oversized retry request");
        let resp = send_h3_client_request(&mut send_request, req, None).await;
        assert_eq!(
            resp.status(),
            431,
            "h3->h3 buffered+retry oversized request {i} must return 431"
        );
        assert!(
            resp.headers().get("x-gateway-error").is_none(),
            "h3->h3 buffered+retry oversized request {i} must not carry X-Gateway-Error"
        );
    }
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        small_before,
        "h3->h3 buffered+retry: oversized request must never reach small origin"
    );
    assert_eq!(
        fallback_origin.requests.load(Ordering::SeqCst),
        fallback_before,
        "h3->h3 buffered+retry: oversized request must never retry/rotate to fallback origin"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &retry_proxy,
        Some(&retry_small_target),
        &origin_cb_key,
        1,
        "h3->h3 buffered+retry",
    );
    let retry_followup_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(&retry_uri)
        .header("x-shard", &small_shard)
        .body(())
        .expect("h3 retry followup");
    let retry_followup = send_h3_client_request(&mut send_request, retry_followup_req, None).await;
    assert_eq!(retry_followup.status(), 200);
    assert_breaker_neutral_and_h3_supported(
        &state,
        &retry_proxy,
        Some(&retry_small_target),
        &origin_cb_key,
        0,
        "h3->h3 buffered+retry",
    );

    // 3. Native gRPC over H3: Trailers-Only RESOURCE_EXHAUSTED (8) under HTTP 200.
    let grpc_uri = format!("https://localhost:{frontend_port}/h3-grpc");
    let grpc_warm_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&grpc_uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("grpc warmup request");
    let grpc_warm = send_h3_client_request(&mut send_request, grpc_warm_req, None).await;
    assert_eq!(
        grpc_warm.status(),
        200,
        "h3->h3 gRPC warmup must return 200"
    );
    assert_eq!(
        grpc_warm.grpc_status(),
        Some("0"),
        "h3->h3 gRPC warmup must return grpc-status: 0"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(&state, &grpc_proxy, &origin_cb_key, "h3->h3 gRPC");
    let grpc_requests_before = origin.requests.load(Ordering::SeqCst);
    for i in 0..4 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&grpc_uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("x-large", &large_header)
            .body(())
            .expect("oversized grpc request");
        let resp = send_h3_client_request(&mut send_request, req, None).await;
        assert_eq!(
            resp.status(),
            200,
            "h3->h3 gRPC oversized request {i} must return Trailers-Only HTTP 200"
        );
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc"),
            "h3->h3 gRPC oversized request {i} must carry content-type: application/grpc"
        );
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("8"),
            "h3->h3 gRPC oversized request {i} must return Trailers-Only RESOURCE_EXHAUSTED (8)"
        );
        assert!(
            resp.headers().get("x-gateway-error").is_none(),
            "h3->h3 gRPC oversized request {i} must not carry X-Gateway-Error"
        );
        assert!(
            resp.trailers.is_none(),
            "h3->h3 gRPC oversized request {i} must be Trailers-Only with no trailing frame"
        );
    }
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        grpc_requests_before,
        "h3->h3 gRPC oversized header sections must never reach the backend"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        None,
        &origin_cb_key,
        1,
        "h3->h3 gRPC",
    );

    let grpc_followup_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&grpc_uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("grpc followup request");
    let grpc_followup = send_h3_client_request(&mut send_request, grpc_followup_req, None).await;
    assert_eq!(grpc_followup.status(), 200);
    assert_eq!(
        grpc_followup.grpc_status(),
        Some("0"),
        "h3->h3 gRPC followup must return grpc-status: 0"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        None,
        &origin_cb_key,
        0,
        "h3->h3 gRPC",
    );

    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "oversized header sections across plain and gRPC H3 routes must keep the pooled connection"
    );

    driver_task.abort();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), listener_task).await;
}

async fn send_h3_request_wait_origin_then_send_trailers(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: http::Request<()>,
    body: Bytes,
    trailers: http::HeaderMap,
    origin_requests: &AtomicUsize,
) -> H3ClientResponse {
    let target_count = origin_requests.load(Ordering::SeqCst) + 1;
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send H3 request");
    stream.send_data(body).await.expect("send initial H3 DATA");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while origin_requests.load(Ordering::SeqCst) < target_count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "origin did not resolve the open request stream before sending trailers"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = stream.send_trailers(trailers).await;
    let _ = stream.finish().await;
    let response = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
        .await
        .expect("H3 response timed out")
        .expect("H3 response");
    let mut data_ok = true;
    loop {
        match stream.recv_data().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                data_ok = false;
                break;
            }
        }
    }
    let trailers = if data_ok {
        tokio::time::timeout(Duration::from_secs(10), stream.recv_trailers())
            .await
            .expect("H3 trailers timed out")
            .ok()
            .flatten()
    } else {
        None
    };
    H3ClientResponse { response, trailers }
}

/// Start a scripted HTTP/3 origin advertising `max_field_section_size` that
/// strictly drains request DATA + trailers before answering (or, for bidi gRPC
/// paths, sends response headers / one response DATA frame before waiting for
/// request EOF), aborting instead of answering if the request stream is reset.
async fn start_trailer_aware_h3_origin(max_field_section_size: u64) -> CountingH3Origin {
    let _ = crate::ring_provider::provider().install_default();

    let ca = TestCa::new("h3-request-trailers-too-large-origin").expect("test CA");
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
    let requests = Arc::new(AtomicUsize::new(0));
    let connections_task = connections.clone();
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            let requests_conn = requests_task.clone();
            tokio::spawn(async move {
                let Ok(mut h3) = h3::server::builder()
                    .max_field_section_size(max_field_section_size)
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    requests_conn.fetch_add(1, Ordering::SeqCst);
                    let path = request.uri().path().to_string();
                    let is_grpc = request
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|ct| ct.starts_with("application/grpc"));
                    tokio::spawn(async move {
                        let early_headers = path.contains("bidi-headers-only");
                        let early_data = path.contains("bidi-with-data");
                        if early_headers || early_data {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .expect("bidi grpc response");
                            if stream.send_response(response).await.is_err() {
                                return;
                            }
                            if early_data {
                                // Valid 9-byte gRPC message frame (`pong`).
                                let frame =
                                    Bytes::from_static(&[0, 0, 0, 0, 4, b'p', b'o', b'n', b'g']);
                                if stream.send_data(frame).await.is_err() {
                                    return;
                                }
                            }
                        }
                        loop {
                            match stream.recv_data().await {
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                                    return;
                                }
                            }
                        }
                        if stream.recv_trailers().await.is_err() {
                            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                            return;
                        }
                        if early_headers || early_data {
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = stream.send_trailers(trailers).await;
                            let _ = stream.finish().await;
                        } else if is_grpc {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(())
                                .expect("grpc response");
                            let _ = stream.send_response(response).await;
                            let _ = stream.finish().await;
                        } else {
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-length", "2")
                                .body(())
                                .expect("plain response");
                            let _ = stream.send_response(response).await;
                            let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });

    CountingH3Origin {
        port,
        connections,
        requests,
        task,
    }
}

fn oversized_request_trailers() -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-large-trailer",
        http::HeaderValue::from_str(&"t".repeat(OVERSIZED_HEADER_LEN))
            .expect("valid oversized trailer value"),
    );
    trailers
}

fn small_request_trailers() -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-small-trailer", http::HeaderValue::from_static("ok"));
    trailers
}

/// Native HTTP/3 → HTTP/3 streaming body dispatch: client-supplied request
/// trailers exceeding the backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`
/// fail `RequestStream::send_trailers` with `StreamError::HeaderTooBig` on an
/// already-open stream. The gateway must answer HTTP `431` with no
/// `X-Gateway-Error`, keep the pooled QUIC connection warm, preserve cached H3
/// capability, and stay strictly neutral for both circuit breakers and upstream
/// passive health.
#[tokio::test]
async fn h3_to_native_h3_streaming_oversized_request_trailers_return_431_health_neutral() {
    let origin = start_trailer_aware_h3_origin(ORIGIN_MAX_FIELD_SECTION_SIZE).await;
    let origin_cb_key = direct_breaker_key(origin.port);

    let stream_proxy = make_h3_proxy(
        "h3-h3-trailer-stream",
        "/h3-trailer-stream",
        origin.port,
        false,
    );

    let passive_upstream = make_passive_health_upstream("h3-h3-trailer-passive-up", origin.port);
    let passive_target = passive_upstream.targets[0].clone();
    let passive_target_key =
        ferrum_edge::circuit_breaker::target_key(&passive_target.host, passive_target.port);
    let mut passive_proxy = make_h3_proxy(
        "h3-h3-trailer-passive",
        "/h3-trailer-passive",
        origin.port,
        false,
    );
    passive_proxy.upstream_id = Some(passive_upstream.id.clone());

    let mut gateway_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![stream_proxy.clone(), passive_proxy.clone()],
        upstreams: vec![passive_upstream.clone()],
        ..Default::default()
    };
    gateway_config.normalize_fields();
    let stream_proxy = gateway_config.proxies[0].clone();
    let passive_proxy = gateway_config.proxies[1].clone();

    let (state, _handles) = ProxyState::new(
        gateway_config,
        DnsCache::new(DnsConfig::default()),
        test_env_config(),
        None,
        None,
    )
    .expect("proxy state");
    seed_h3_supported(&state, &stream_proxy, None);
    seed_h3_supported(&state, &passive_proxy, Some(&passive_target));

    let frontend_ca = TestCa::new("h3-trailer-stream-frontend").expect("frontend CA");
    let server_tls = frontend_server_tls_config(&frontend_ca);
    let tls_policy = frontend_tls_policy();
    let frontend_port = reserve_udp_port()
        .await
        .expect("reserve frontend udp port")
        .drop_and_take_port();
    let frontend_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, frontend_port));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let listener_state = state.clone();
    let listener_task = tokio::spawn(async move {
        let result = start_http3_listener_with_signal(
            frontend_addr,
            listener_state,
            shutdown_rx,
            server_tls,
            Http3ServerConfig::default(),
            &tls_policy,
            Http3ListenerOptions {
                started_tx: Some(started_tx),
                ..Http3ListenerOptions::default()
            },
        )
        .await;
        if let Err(error) = result {
            panic!("HTTP/3 listener failed: {error}");
        }
    });
    tokio::time::timeout(Duration::from_secs(10), started_rx)
        .await
        .expect("HTTP/3 listener did not start")
        .expect("HTTP/3 listener exited before starting");

    let client_tls = frontend_client_tls_config(&frontend_ca);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("QUIC client TLS");
    let mut client_endpoint =
        bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind client endpoint");
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));
    let connection = client_endpoint
        .connect(frontend_addr, "localhost")
        .expect("start QUIC connect")
        .await
        .expect("QUIC handshake");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // 1. Direct H3->H3 streaming POST with oversized request trailers.
    let stream_uri = format!("https://localhost:{frontend_port}/h3-trailer-stream");
    let warm_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&stream_uri)
        .body(())
        .expect("warmup request");
    let warm = send_h3_client_request_with_trailers(
        &mut send_request,
        warm_req,
        Some(Bytes::from_static(b"ping")),
        Some(small_request_trailers()),
    )
    .await;
    assert_eq!(warm.status(), 200, "direct trailer warmup must succeed");
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(
        &state,
        &stream_proxy,
        &origin_cb_key,
        "h3->h3 streaming trailers",
    );
    let requests_before = origin.requests.load(Ordering::SeqCst);
    for i in 0..4 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&stream_uri)
            .body(())
            .expect("oversized trailer request");
        let resp = send_h3_request_wait_origin_then_send_trailers(
            &mut send_request,
            req,
            Bytes::from_static(b"ping"),
            oversized_request_trailers(),
            &origin.requests,
        )
        .await;
        assert_eq!(
            resp.status(),
            431,
            "h3->h3 streaming oversized trailers {i} must return 431"
        );
        assert!(
            resp.headers().get("x-gateway-error").is_none(),
            "h3->h3 streaming oversized trailers {i} must not carry X-Gateway-Error"
        );
    }
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        requests_before + 4,
        "h3->h3 streaming oversized trailers happen post-wire on an open backend stream (no retry)"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &stream_proxy,
        None,
        &origin_cb_key,
        1,
        "h3->h3 streaming trailers",
    );

    let followup_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&stream_uri)
        .body(())
        .expect("followup request");
    let followup = send_h3_client_request_with_trailers(
        &mut send_request,
        followup_req,
        Some(Bytes::from_static(b"ping")),
        Some(small_request_trailers()),
    )
    .await;
    assert_eq!(
        followup.status(),
        200,
        "direct trailer followup must succeed"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &stream_proxy,
        None,
        &origin_cb_key,
        0,
        "h3->h3 streaming trailers",
    );

    // 2. Upstream-backed passive health + breaker neutrality on streaming trailers.
    let passive_uri = format!("https://localhost:{frontend_port}/h3-trailer-passive");
    let passive_warm_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&passive_uri)
        .body(())
        .expect("passive warmup request");
    let passive_warm = send_h3_client_request_with_trailers(
        &mut send_request,
        passive_warm_req,
        Some(Bytes::from_static(b"ping")),
        Some(small_request_trailers()),
    )
    .await;
    assert_eq!(passive_warm.status(), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;

    seed_one_breaker_failure(
        &state,
        &passive_proxy,
        &passive_target_key,
        "h3->h3 passive trailer health",
    );
    let passive_cfg = passive_upstream
        .health_checks
        .as_ref()
        .and_then(|hc| hc.passive.as_ref());
    state.health_checker.report_response(
        &passive_proxy.namespace,
        &passive_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    let runtime_key = namespaced_runtime_key(&passive_proxy.namespace, &passive_proxy.id);
    let is_ejected = || {
        state
            .health_checker
            .passive_health
            .get(&runtime_key)
            .is_some_and(|health| health.unhealthy.contains_key(&passive_target_key))
    };
    assert!(!is_ejected(), "1 seeded failure must not eject yet");

    for i in 0..4 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&passive_uri)
            .body(())
            .expect("passive oversized trailer request");
        let resp = send_h3_request_wait_origin_then_send_trailers(
            &mut send_request,
            req,
            Bytes::from_static(b"ping"),
            oversized_request_trailers(),
            &origin.requests,
        )
        .await;
        assert_eq!(
            resp.status(),
            431,
            "passive streaming oversized trailers {i} must return 431"
        );
        assert!(resp.headers().get("x-gateway-error").is_none());
    }
    assert!(
        !is_ejected(),
        "oversized request trailers must not passively eject the backend target"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &passive_proxy,
        Some(&passive_target),
        &passive_target_key,
        1,
        "h3->h3 passive trailer health",
    );
    // One more real 502 completes the 2-failure consecutive streak — proving
    // the 4 oversized-trailer 431s did NOT reset the passive-health streak.
    state.health_checker.report_response(
        &passive_proxy.namespace,
        &passive_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    assert!(
        is_ejected(),
        "oversized request trailers must not reset prior passive-health failures"
    );

    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "oversized request trailers must keep the pooled QUIC connection intact"
    );

    driver_task.abort();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), listener_task).await;
}

/// Native gRPC over HTTP/3: client-supplied request trailers exceeding the
/// backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` fail
/// `backend_send.send_trailers` inside `run_h3_grpc_upload_pump`.
///
/// Covers all three response-phase positions:
/// 1. Before response headers: Trailers-Only `RESOURCE_EXHAUSTED` (8) under
///    HTTP `200`, no `X-Gateway-Error`, no trailing frame.
/// 2. After response headers committed, before any response DATA: terminal
///    gRPC trailers carrying `RESOURCE_EXHAUSTED` (8).
/// 3. After response headers and response DATA committed: stream reset
///    (`H3_INTERNAL_ERROR`) so no potentially truncated message receives a
///    clean terminal status.
///
/// Every case stays strictly neutral for circuit breakers and passive health,
/// preserves cached HTTP/3 capability, and retains the pooled QUIC connection.
#[tokio::test]
async fn h3_to_native_h3_grpc_oversized_request_trailers_pre_and_post_response_stay_health_neutral()
{
    let origin = start_trailer_aware_h3_origin(ORIGIN_MAX_FIELD_SECTION_SIZE).await;

    let passive_upstream = make_passive_health_upstream("h3-grpc-trailer-up", origin.port);
    let passive_target = passive_upstream.targets[0].clone();
    let passive_target_key =
        ferrum_edge::circuit_breaker::target_key(&passive_target.host, passive_target.port);
    let mut grpc_proxy = make_h3_proxy("h3-grpc-trailer", "/h3-grpc-trailer", origin.port, false);
    grpc_proxy.upstream_id = Some(passive_upstream.id.clone());

    let mut gateway_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![grpc_proxy.clone()],
        upstreams: vec![passive_upstream.clone()],
        ..Default::default()
    };
    gateway_config.normalize_fields();
    let grpc_proxy = gateway_config.proxies[0].clone();

    let (state, _handles) = ProxyState::new(
        gateway_config,
        DnsCache::new(DnsConfig::default()),
        test_env_config(),
        None,
        None,
    )
    .expect("proxy state");
    seed_h3_supported(&state, &grpc_proxy, Some(&passive_target));

    let frontend_ca = TestCa::new("h3-grpc-trailer-frontend").expect("frontend CA");
    let server_tls = frontend_server_tls_config(&frontend_ca);
    let tls_policy = frontend_tls_policy();
    let frontend_port = reserve_udp_port()
        .await
        .expect("reserve frontend udp port")
        .drop_and_take_port();
    let frontend_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, frontend_port));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let listener_state = state.clone();
    let listener_task = tokio::spawn(async move {
        let result = start_http3_listener_with_signal(
            frontend_addr,
            listener_state,
            shutdown_rx,
            server_tls,
            Http3ServerConfig::default(),
            &tls_policy,
            Http3ListenerOptions {
                started_tx: Some(started_tx),
                ..Http3ListenerOptions::default()
            },
        )
        .await;
        if let Err(error) = result {
            panic!("HTTP/3 listener failed: {error}");
        }
    });
    tokio::time::timeout(Duration::from_secs(10), started_rx)
        .await
        .expect("HTTP/3 listener did not start")
        .expect("HTTP/3 listener exited before starting");

    let client_tls = frontend_client_tls_config(&frontend_ca);
    let quic_client =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("QUIC client TLS");
    let mut client_endpoint =
        bind_quinn_client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind client endpoint");
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));
    let connection = client_endpoint
        .connect(frontend_addr, "localhost")
        .expect("start QUIC connect")
        .await
        .expect("QUIC handshake");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let grpc_payload = Bytes::from_static(&[0, 0, 0, 0, 4, b'p', b'i', b'n', b'g']);
    let unary_uri = format!("https://localhost:{frontend_port}/h3-grpc-trailer/unary");
    let warm_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&unary_uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("grpc trailer warmup");
    let warm = send_h3_client_request_with_trailers(
        &mut send_request,
        warm_req,
        Some(grpc_payload.clone()),
        Some(small_request_trailers()),
    )
    .await;
    assert_eq!(warm.status(), 200);
    assert_eq!(warm.grpc_status(), Some("0"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let passive_cfg = passive_upstream
        .health_checks
        .as_ref()
        .and_then(|hc| hc.passive.as_ref());
    let runtime_key = namespaced_runtime_key(&grpc_proxy.namespace, &grpc_proxy.id);
    let is_ejected = || {
        state
            .health_checker
            .passive_health
            .get(&runtime_key)
            .is_some_and(|health| health.unhealthy.contains_key(&passive_target_key))
    };

    seed_one_breaker_failure(
        &state,
        &grpc_proxy,
        &passive_target_key,
        "h3->h3 gRPC trailers",
    );
    state.health_checker.report_response(
        &grpc_proxy.namespace,
        &grpc_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    assert!(!is_ejected(), "1 seeded passive failure must not eject yet");

    // 1. Pre-response-headers: Trailers-Only RESOURCE_EXHAUSTED (8) under HTTP 200.
    let requests_before = origin.requests.load(Ordering::SeqCst);
    for i in 0..3 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&unary_uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("pre-header oversized grpc trailer request");
        let resp = send_h3_request_wait_origin_then_send_trailers(
            &mut send_request,
            req,
            grpc_payload.clone(),
            oversized_request_trailers(),
            &origin.requests,
        )
        .await;
        assert_eq!(
            resp.status(),
            200,
            "pre-header gRPC oversized trailers {i} must return HTTP 200"
        );
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc"),
            "pre-header gRPC oversized trailers {i} must carry content-type: application/grpc"
        );
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("8"),
            "pre-header gRPC oversized trailers {i} must return Trailers-Only RESOURCE_EXHAUSTED (8)"
        );
        assert!(
            resp.headers().get("x-gateway-error").is_none(),
            "pre-header gRPC oversized trailers {i} must not carry X-Gateway-Error"
        );
        assert!(
            resp.trailers.is_none(),
            "pre-header gRPC oversized trailers {i} must be Trailers-Only"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        requests_before + 3,
        "pre-header gRPC oversized trailers must occur post-wire with zero retries"
    );
    assert!(
        !is_ejected(),
        "pre-header gRPC oversized trailers must not passively eject the target"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        Some(&passive_target),
        &passive_target_key,
        1,
        "h3->h3 gRPC pre-header trailers",
    );

    // 2. Post-response-headers, before response DATA (`bytes_offered == 0`):
    //    terminal gRPC trailers with RESOURCE_EXHAUSTED (8).
    let bidi_headers_uri =
        format!("https://localhost:{frontend_port}/h3-grpc-trailer/bidi-headers-only");
    for i in 0..2 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&bidi_headers_uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("post-header oversized grpc trailer request");
        let mut stream = send_request
            .send_request(req)
            .await
            .expect("send bidi-headers-only request");
        stream
            .send_data(grpc_payload.clone())
            .await
            .expect("send initial bidi DATA");
        let resp = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
            .await
            .expect("bidi response headers timed out")
            .expect("bidi response headers");
        assert_eq!(resp.status(), 200);
        assert!(
            resp.headers().get("grpc-status").is_none(),
            "bidi-headers-only initial headers must not be Trailers-Only"
        );
        let _ = stream.send_trailers(oversized_request_trailers()).await;
        let _ = stream.finish().await;

        let next_data = tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
            .await
            .expect("bidi-headers-only recv_data timed out")
            .expect("bidi-headers-only recv_data must reach trailer frame cleanly");
        assert!(
            next_data.is_none(),
            "bidi-headers-only iteration {i} must emit no response DATA before terminal trailers"
        );
        let trailers = tokio::time::timeout(Duration::from_secs(10), stream.recv_trailers())
            .await
            .expect("bidi-headers-only recv_trailers timed out")
            .expect("bidi-headers-only recv_trailers must succeed")
            .expect("bidi-headers-only must emit terminal gRPC trailers");
        assert_eq!(
            trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("8"),
            "post-header (no DATA) gRPC oversized trailers {i} must emit RESOURCE_EXHAUSTED (8)"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !is_ejected(),
        "post-header (no DATA) gRPC oversized trailers must not passively eject the target"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        Some(&passive_target),
        &passive_target_key,
        1,
        "h3->h3 gRPC post-header trailers (no DATA)",
    );

    // 3. Post-response-headers AND post-response-DATA (`bytes_offered > 0`):
    //    stream reset (`H3_INTERNAL_ERROR`) so no potentially partial message is
    //    capped with a clean terminal status, while keeping backend health neutral.
    let bidi_data_uri = format!("https://localhost:{frontend_port}/h3-grpc-trailer/bidi-with-data");
    for i in 0..2 {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&bidi_data_uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("post-data oversized grpc trailer request");
        let mut stream = send_request
            .send_request(req)
            .await
            .expect("send bidi-with-data request");
        stream
            .send_data(grpc_payload.clone())
            .await
            .expect("send initial bidi DATA");
        let resp = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
            .await
            .expect("bidi-with-data response headers timed out")
            .expect("bidi-with-data response headers");
        assert_eq!(resp.status(), 200);
        let mut received = 0usize;
        while received < 9 {
            let chunk = tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
                .await
                .expect("bidi-with-data initial DATA timed out")
                .expect("bidi-with-data initial DATA read")
                .expect("bidi-with-data must deliver the 9-byte gRPC frame");
            received += bytes::Buf::remaining(&chunk);
        }
        let _ = stream.send_trailers(oversized_request_trailers()).await;
        let _ = stream.finish().await;

        let mut aborted = false;
        loop {
            match tokio::time::timeout(Duration::from_secs(10), stream.recv_data())
                .await
                .expect("bidi-with-data post-trailer recv_data timed out")
            {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted {
            let trailer_res = tokio::time::timeout(Duration::from_secs(10), stream.recv_trailers())
                .await
                .expect("bidi-with-data post-trailer recv_trailers timed out");
            aborted = trailer_res.is_err();
        }
        assert!(
            aborted,
            "post-DATA gRPC oversized trailers {i} must abort the committed response stream"
        );
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !is_ejected(),
        "post-DATA gRPC oversized trailers must not passively eject the target"
    );
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        Some(&passive_target),
        &passive_target_key,
        1,
        "h3->h3 gRPC post-DATA trailers",
    );

    // One more real 502 completes the 2-failure passive-health streak, proving
    // none of the three gRPC oversized-trailer cases reset prior failures.
    state.health_checker.report_response(
        &grpc_proxy.namespace,
        &grpc_proxy.id,
        &passive_upstream.id,
        &passive_target,
        502,
        false,
        passive_cfg,
    );
    assert!(
        is_ejected(),
        "gRPC oversized request trailers must not reset prior passive-health failures"
    );
    // Clear the synthetic ejection from the streak check above so the follow-up
    // request exercises the same pooled QUIC connection and resets the breaker.
    state.health_checker.passive_health.remove(&runtime_key);

    // Normal follow-up succeeds and resets the seeded circuit-breaker failure.
    let followup_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&unary_uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("grpc trailer followup");
    let followup = send_h3_client_request_with_trailers(
        &mut send_request,
        followup_req,
        Some(grpc_payload),
        Some(small_request_trailers()),
    )
    .await;
    assert_eq!(followup.status(), 200);
    assert_eq!(followup.grpc_status(), Some("0"));
    assert_breaker_neutral_and_h3_supported(
        &state,
        &grpc_proxy,
        Some(&passive_target),
        &passive_target_key,
        0,
        "h3->h3 gRPC trailer followup",
    );
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "gRPC oversized request trailers must keep the pooled QUIC connection intact"
    );

    driver_task.abort();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), listener_task).await;
}
