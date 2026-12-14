//! Smoke tests for the scripted-backend scaffolding that don't require the
//! gateway binary — i.e., they exercise the backends + clients directly so
//! `cargo test --test integration_tests` covers the happy paths in under a
//! second.
//!
//! The full failure-mode acceptance suite lives under
//! `tests/functional/scripted_backend_tests.rs` (binary mode, `#[ignore]`).
//! See `tests/scaffolding/mod.rs` for the API docs.

use crate::scaffolding::port_registry::TestSocket;

use crate::scaffolding::backends::{
    GrpcStep, HttpStep, MatchRpc, RequestMatcher, ScriptedGrpcBackend, ScriptedHttp1Backend,
    ScriptedTcpBackend, ScriptedTlsBackend, TcpStep, TlsConfig,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::clients::Http1Client;
use crate::scaffolding::file_mode_yaml_for_backend;
use crate::scaffolding::file_mode_yaml_for_backend_with;
use crate::scaffolding::harness::GatewayHarness;
use crate::scaffolding::ports::{BIND_DROP_SPAWN_ATTEMPTS, reserve_port, unbound_port};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn trigger_auth_config(port: u16, predicate: serde_json::Value) -> String {
    let mut config: serde_json::Value =
        serde_yaml::from_str(&file_mode_yaml_for_backend(port)).expect("base config");
    config["proxies"][0]["plugins"] = json!([{"plugin_config_id": "auth"}]);
    config["plugin_configs"] = json!([{
        "id": "auth",
        "plugin_name": "key_auth",
        "scope": "proxy",
        "proxy_id": "scripted",
        "enabled": true,
        "config": {"key_location": "header:x-api-key"},
        "trigger": {"when": {"match": predicate}}
    }]);
    config["consumers"] = json!([{
        "id": "alice",
        "username": "alice",
        "credentials": {"keyauth": [{"key": "trigger-test-key"}]}
    }]);
    crate::scaffolding::to_file_mode_yaml(&config)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_auth_trigger_refuses_non_canonical_admission() {
    for predicate in [
        json!({"path": {"prefix": ["/%61pi"]}}),
        json!({"host": {"exact": ["API.EXAMPLE.COM"]}}),
    ] {
        let reservation = reserve_port().await.expect("backend port");
        let result = GatewayHarness::builder()
            .mode_in_process()
            .file_config(trigger_auth_config(reservation.port, predicate))
            .spawn()
            .await;
        let error = match result {
            Ok(_) => panic!("non-canonical authentication trigger was admitted"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("invalid field(s)"),
            "unexpected admission error: {error}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_canonical_auth_trigger_requires_credentials() {
    let reservation = reserve_port().await.expect("backend port");
    let port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET", "/private",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "2".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"ok".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("backend");
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(trigger_auth_config(
            port,
            json!({"path": {"prefix": ["/api"]}}),
        ))
        .spawn()
        .await
        .expect("canonical trigger admitted");
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("healthy");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let url = format!("{}/api/private", harness.proxy_base_url());
    let rejected = client
        .get(&url)
        .send()
        .await
        .expect("unauthenticated request");
    assert_eq!(rejected.status(), reqwest::StatusCode::UNAUTHORIZED);
    let accepted = client
        .get(&url)
        .header("x-api-key", "trigger-test-key")
        .send()
        .await
        .expect("authenticated request");
    assert_eq!(accepted.status(), reqwest::StatusCode::OK);
    assert_eq!(accepted.text().await.expect("body"), "ok");
    backend.assert_no_matcher_mismatches().await;
}

#[tokio::test]
async fn scripted_tcp_backend_end_to_end() {
    let reservation = reserve_port().await.expect("port");
    let port = reservation.port;
    let backend = ScriptedTcpBackend::builder(reservation.into_listener())
        .step(TcpStep::ReadExact(5))
        .step(TcpStep::Write(b"world".to_vec()))
        .step(TcpStep::Drop)
        .spawn()
        .expect("spawn");
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    s.write_all(b"hello").await.expect("write");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.expect("read");
    assert_eq!(resp, b"world");
    assert!(backend.received_contains(b"hello").await);
}

#[tokio::test]
async fn scripted_http1_backend_via_reqwest() {
    let reservation = reserve_port().await.expect("port");
    let port = reservation.port;
    let backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET", "/ping",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "4".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"pong".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn");

    let url = format!("http://127.0.0.1:{port}/ping");
    let client = Http1Client::insecure().expect("client");
    let resp = client.get(&url).await.expect("get");
    assert_eq!(resp.status, reqwest::StatusCode::OK);
    assert_eq!(resp.body_text(), "pong");
    // The matcher is only informational unless we assert — otherwise a test
    // expecting "GET /ping" would pass for any method/path the client sent.
    backend.assert_no_matcher_mismatches().await;
}

#[tokio::test]
async fn scripted_tls_backend_alpn_negotiation() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let ca = TestCa::new("integration-test").expect("ca");
    let (cert_pem, key_pem) = ca.valid().expect("leaf");
    let reservation = reserve_port().await.expect("port");
    let port = reservation.port;

    let bytes_received: Vec<u8> =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let backend = ScriptedTlsBackend::builder(
        reservation.into_listener(),
        TlsConfig::new(cert_pem, key_pem).with_alpn(vec![b"http/1.1".to_vec()]),
    )
    .step(TcpStep::ReadUntil(b"\r\n\r\n".to_vec()))
    .step(TcpStep::Write(bytes_received))
    .step(TcpStep::Drop)
    .spawn()
    .expect("spawn");

    // Build a rustls client that advertises h2 first, then http/1.1.
    let mut root = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()).filter_map(|c| c.ok()) {
        root.add(cert).expect("add ca");
    }
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(root)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("tcp connect");
    let name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("server name");
    let _tls = connector.connect(name, tcp).await.expect("handshake");

    // Wait briefly for the server to record the handshake.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let alpn = backend.last_alpn().await;
    assert_eq!(
        alpn.as_deref(),
        Some(&b"http/1.1"[..]),
        "server picked http/1.1 from h2 → http/1.1 client ALPN offer"
    );
    assert_eq!(backend.handshakes_completed(), 1);
}

// ────────────────────────────────────────────────────────────────────────────
// In-process harness end-to-end. Confirms `HarnessMode::InProcess` boots the
// gateway as a tokio task, routes a real HTTP request through `ProxyState`,
// and reaches a scripted backend on `127.0.0.1:<port>` — all in well under a
// second. This test pins the in-process path so it can't silently regress to
// the binary path without the test failing fast.
//
// Lives in `tests/integration/` (not `tests/functional/`) precisely because
// it does NOT need the binary — that's the whole point of in-process mode.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_harness_routes_request_to_scripted_backend() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET", "/ping",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "4".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"pong".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend(backend_port);
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .spawn()
        .await
        .expect("spawn in-process gateway");

    // Health endpoint should respond before the first proxy request — if it
    // doesn't we know the in-process serve() returned without binding.
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("gateway healthy");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/ping"))
        .await
        .expect("response");
    assert_eq!(resp.status, reqwest::StatusCode::OK);
    assert_eq!(resp.body_text(), "pong");
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: env-var overrides must be applied BEFORE the YAML loader runs,
// otherwise the loader's namespace filter and `BackendAllowIps`-keyed field
// validation use the wrong values and an in-process test sees a different
// resource set than the binary-mode gateway would. Two proxies in different
// namespaces both claim `/api`; an `FERRUM_NAMESPACE=alt` override has to
// cause the loader to drop the `ferrum` proxy AND keep the `alt` one. If the
// fix regresses, the loader keeps the `ferrum` proxy (whose backend points
// at a closed port) and the request returns 502 — or the namespaces collide
// on `listen_path` and the loader fails outright.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_harness_applies_namespace_override_before_loading_yaml() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET", "/ping",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "4".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"pong".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    // Two proxies, same listen_path, different namespaces. The active
    // namespace is `alt`, so only the `alt` proxy must survive the loader's
    // post-parse namespace filter. Loaded together with namespace `ferrum`
    // (the harness's old default), the cross-resource uniqueness validator
    // would reject the YAML for duplicate `listen_path: /api`.
    let yaml = serde_yaml::to_string(&serde_json::json!({
        "version": "1",
        "proxies": [
            {
                "id": "ferrum-proxy",
                "namespace": "ferrum",
                "listen_path": "/api",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                // Bogus port — if the loader keeps this proxy, the request
                // would route here and we'd see a 502.
                "backend_port": 1u16,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 500,
                "backend_read_timeout_ms": 5000,
                "backend_write_timeout_ms": 5000,
            },
            {
                "id": "alt-proxy",
                "namespace": "alt",
                "listen_path": "/api",
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": backend_port,
                "strip_listen_path": true,
                "backend_connect_timeout_ms": 2000,
                "backend_read_timeout_ms": 5000,
                "backend_write_timeout_ms": 5000,
            },
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    }))
    .expect("serialize yaml");

    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .env("FERRUM_NAMESPACE", "alt")
        .spawn()
        .await
        .expect("spawn in-process gateway");

    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("gateway healthy");

    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/ping"))
        .await
        .expect("response");
    assert_eq!(
        resp.status,
        reqwest::StatusCode::OK,
        "namespace override should have routed to the alt-namespace proxy; \
         body was {:?}",
        resp.body_text(),
    );
    assert_eq!(resp.body_text(), "pong");
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: a cold in-process harness (warmup off, the default) must NOT
// trigger the immediate backend-capability probe pass. The h2c probe opens a
// real TCP/h2c handshake against plaintext HTTP backends, which would
// consume the first `ExpectRequest` step on a scripted backend or otherwise
// inflate per-test connection counts. With the fix, the registry stays
// empty until either the first periodic refresh (24 h default) or an
// explicit `POST /backend-capabilities/refresh`.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_harness_does_not_probe_backend_when_warmup_disabled() {
    let reservation = reserve_port().await.expect("reserve backend port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
            "GET", "/ping",
        )))
        .step(HttpStep::RespondStatus {
            status: 200,
            reason: "OK".into(),
        })
        .step(HttpStep::RespondHeader {
            name: "Content-Length".into(),
            value: "4".into(),
        })
        .step(HttpStep::RespondBodyChunk(b"pong".to_vec()))
        .step(HttpStep::RespondBodyEnd)
        .spawn()
        .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend(backend_port);
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .spawn()
        .await
        .expect("spawn in-process gateway");

    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("gateway healthy");

    // Pre-request: with the cold harness fix, no probe has fired, so the
    // capability registry should be empty. Any non-empty entry here means
    // the immediate refresh ran (e.g. `serve()` regressed to passing
    // `run_initial_refresh = true` regardless of the harness's preference).
    let snapshot = harness
        .get_admin_json("/backend-capabilities")
        .await
        .expect("backend-capabilities");
    assert_eq!(
        snapshot["entries"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(usize::MAX),
        0,
        "cold harness must not pre-probe backends; got snapshot {snapshot:?}",
    );

    // The actual proxy request still works — and since the probe never
    // fired, the backend's first `ExpectRequest` step lines up with the
    // test's GET, not with stray h2c handshake bytes.
    let client = harness.http_client().expect("client");
    let resp = client
        .get(&harness.proxy_url("/api/ping"))
        .await
        .expect("response");
    assert_eq!(resp.status, reqwest::StatusCode::OK);
    assert_eq!(resp.body_text(), "pong");
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: when `file::serve` is invoked with no HTTP/HTTPS/admin
// listeners (stream-only deployment — for example TCP/UDP-only proxies with
// `FERRUM_PROXY_HTTP_PORT=0` and no admin listeners), `ServeHandles::join`
// must keep the function alive on the shutdown channel instead of returning
// after the background-task drain.
//
// Pre-refactor `run()` had an explicit `wait_shutdown.changed().await` loop
// for this case; mixing every handle into one Vec lost it. Without the fix
// the binary would exit ~5 s after startup despite stream proxies still
// serving traffic.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_blocks_until_shutdown_when_no_listener_handles() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    // Empty config — we don't need any proxy to serve traffic; we just
    // need `serve()` to bring up zero HTTP/admin listeners and hand back
    // a `ServeHandles` whose `listener_handles` Vec is empty.
    let config: GatewayConfig = serde_yaml::from_str(
        "version: '1'\nproxies: []\nconsumers: []\nupstreams: []\nplugin_configs: []\n",
    )
    .expect("parse empty config");

    let env_config = EnvConfig {
        mode: OperatingMode::File,
        // All ports 0 → no plaintext listeners spawned.
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        admin_https_port: 0,
        admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
        admin_jwt_issuer: "regression-test".to_string(),
        // Skip the in-flight drain entirely so this test isn't gated on
        // `FERRUM_SHUTDOWN_DRAIN_SECONDS`'s default of 30 s.
        shutdown_drain_seconds: 0,
        pool_warmup_enabled: false,
        max_connections: 0,
        ..EnvConfig::default()
    };

    // Override `BACKGROUND_DRAIN_TIMEOUT` (production default 5 s) to a
    // small test-friendly value so the regression check below can use a
    // proportional sleep. The bug we're guarding against is "join()
    // returns after only the background-drain timeout instead of waiting
    // for shutdown" — the asymmetry is what matters (sleep > drain
    // timeout), not the absolute wall-clock. With 200 ms here the test
    // drops from ~10.6 s to under 0.5 s without losing the regression
    // signal.
    let drain_timeout = Duration::from_millis(200);
    let opts = ServeOptions {
        // No pre-bound listeners. Combined with the all-zero ports above,
        // `serve()` must hand back a ServeHandles with empty
        // `listener_handles`.
        admin_jwt_manager: Some(JwtManager::new(JwtConfig {
            secret: env_config.admin_jwt_secret.clone().unwrap(),
            issuer: env_config.admin_jwt_issuer.clone(),
            audience: None,
            max_ttl_seconds: 3600,
            algorithm: jsonwebtoken::Algorithm::HS256,
        })),
        skip_initial_capability_refresh: true,
        background_drain_timeout: Some(drain_timeout),
        ..ServeOptions::default()
    };

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    let handles = file::serve(env_config, config, opts, shutdown_tx.clone())
        .await
        .expect("serve() must succeed with all-zero ports");

    let join_task = tokio::spawn(async move { handles.join().await });

    // The bug surfaces at exactly the background-drain timeout: pre-fix,
    // the empty listener loop is a no-op, the drain is skipped
    // (`shutdown_drain_seconds = 0`), and `join_background_handles` falls
    // through after its 5 s timeout because the DNS / overload / metrics
    // tasks never see a shutdown signal. So we have to wait *past* the
    // drain timeout to prove `join()` is genuinely blocking on shutdown
    // (with the fix) rather than just slow to time out (without it).
    //
    // We use 3× the configured `drain_timeout` above as the proof
    // window — gives a comfortable margin over jitter / runtime
    // scheduling on slow CI runners while staying small in absolute
    // terms.
    tokio::time::sleep(drain_timeout * 3).await;
    assert!(
        !join_task.is_finished(),
        "join() returned before shutdown was signalled — stream-only \
         deployments would exit ~5 s after startup",
    );

    // Now signal shutdown and confirm `join()` returns promptly. Generous
    // 2 s timeout — the actual cost is one watch-channel notification
    // plus the DNS / overload / metrics tasks each observing
    // `shutdown_rx.changed()`.
    shutdown_tx.shutdown();
    tokio::time::timeout(Duration::from_secs(2), join_task)
        .await
        .expect("join() did not complete within 2 s of shutdown")
        .expect("join_task panicked")
        .expect("listener task panicked");
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: an invalid `FERRUM_BACKEND_ALLOW_IPS` value passed via
// `.env(...)` to the in-process harness must surface as a spawn error,
// not silently default to the most-permissive `Both`. Pre-fix the
// harness mapped any unrecognised value (typo like `pubic`, or a
// completely invalid string) to `Both`, while binary-mode startup
// rejects the same value via `EnvValue::parse_env`. That mode-parity
// gap let tests pass against permissive behaviour the real gateway
// would never accept.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_harness_rejects_invalid_backend_allow_ips_override() {
    let backend_port = reserve_port().await.expect("port").drop_and_take_port();
    let yaml = file_mode_yaml_for_backend(backend_port);
    let result = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        // Typo of `public`. Binary mode would refuse this; the
        // in-process harness must too.
        .env("FERRUM_BACKEND_ALLOW_IPS", "pubic")
        .spawn()
        .await;

    let err = match result {
        Ok(_) => panic!(
            "harness must reject invalid FERRUM_BACKEND_ALLOW_IPS, not silently default to Both",
        ),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("FERRUM_BACKEND_ALLOW_IPS"),
        "error must name the invalid env var; got {msg:?}",
    );
    assert!(
        msg.contains("pubic"),
        "error must include the invalid value so the operator knows what to fix; got {msg:?}",
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Regression (issue #7645): a backend hostname that resolves into a range the
// backend egress policy forbids is refused before any dial. That refusal must
// carry the documented coarse `X-Gateway-Error: connection_failure`, never
// `backend_error` (no backend was reached), for idempotent and non-idempotent
// methods alike.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_egress_policy_refusal_reads_connection_failure() {
    // A live listener on the backend port counts connections, so a refusal
    // that only looks like one (an ordinary connect failure, or a bypassed
    // policy) cannot pass: the policy must refuse before any dial.
    let reservation = reserve_port().await.expect("port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_counter = Arc::clone(&accepted);
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accept_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let yaml = file_mode_yaml_for_backend_with(backend_port, json!({"backend_host": "localhost"}));
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .env("FERRUM_BACKEND_ALLOW_IPS", "public")
        .spawn()
        .await
        .expect("spawn in-process gateway");
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("healthy");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let url = format!("{}/api/egress", harness.proxy_base_url());
    for method in [reqwest::Method::GET, reqwest::Method::POST] {
        let response = client
            .request(method.clone(), &url)
            .body("payload")
            .send()
            .await
            .expect("request");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_GATEWAY,
            "{method}: egress-policy refusal status"
        );
        let tokens: Vec<_> = response
            .headers()
            .get_all("x-gateway-error")
            .iter()
            .map(|value| value.to_str().unwrap_or_default().to_string())
            .collect();
        assert_eq!(
            tokens,
            vec!["connection_failure".to_string()],
            "{method}: an egress-policy refusal never reached a backend"
        );
    }
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the egress policy must refuse before dialing the backend"
    );
    accept_task.abort();
}

// Issue #7645, WebSocket: an upgrade whose backend hostname resolves into a
// range the egress policy forbids is refused before the dial (a literal
// private `backend_host` is already refused at config load under `public`).
// Its `502` carries the same `connection_failure` token as the HTTP refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_websocket_egress_policy_refusal_reads_connection_failure() {
    let reservation = reserve_port().await.expect("port");
    let backend_port = reservation.port;
    let listener = reservation.into_listener();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_counter = Arc::clone(&accepted);
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accept_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let yaml = file_mode_yaml_for_backend_with(backend_port, json!({"backend_host": "localhost"}));
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .env("FERRUM_BACKEND_ALLOW_IPS", "public")
        .spawn()
        .await
        .expect("spawn in-process gateway");
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("healthy");
    let authority = harness
        .proxy_base_url()
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();
    let mut stream = TcpStream::connect(&authority).await.expect("connect");
    let upgrade = format!(
        "GET /api/ws HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream
        .write_all(upgrade.as_bytes())
        .await
        .expect("send upgrade");
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("response head before timeout")
            .expect("read");
        assert!(read > 0, "connection closed before a response head");
        head.extend_from_slice(&buf[..read]);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(
        head.starts_with("http/1.1 502"),
        "egress-denied upgrade must be refused with 502: {head}"
    );
    let tokens: Vec<_> = head
        .lines()
        .filter_map(|line| line.strip_prefix("x-gateway-error:"))
        .map(str::trim)
        .collect();
    assert_eq!(
        tokens,
        vec!["connection_failure"],
        "an egress-denied upgrade never reached a backend: {head}"
    );
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the egress policy must refuse before dialing the backend"
    );
    accept_task.abort();
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: `stop_and_collect_logs` on the in-process backend must signal
// shutdown without aborting the inner join task — same no-abort contract as
// `Drop`. Codex P2 #8 flagged that the prior implementation aborted, which
// detaches gateway tasks instead of draining them. Returns empty string in
// in-process mode (log capture isn't available) and does not panic.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_stop_and_collect_logs_returns_empty_without_aborting_join() {
    let backend_port = reserve_port().await.expect("port").drop_and_take_port();
    let _backend = ScriptedHttp1Backend::builder(
        reserve_port()
            .await
            .expect("backend reserve")
            .into_listener(),
    )
    .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
        "GET", "/ping",
    )))
    .step(HttpStep::RespondStatus {
        status: 200,
        reason: "OK".into(),
    })
    .spawn()
    .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend(backend_port);
    let mut harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .spawn()
        .await
        .expect("spawn in-process gateway");
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("gateway healthy");

    // The contract for the in-process branch: returns the empty string
    // (log capture isn't available) and does not panic. Aborting the join
    // task here would silently work in this assertion, so the regression
    // is also covered by the explicit `let _ = b.join.take()` (no abort
    // call) in the body and the inline comment that documents why.
    let logs = harness.stop_and_collect_logs();
    assert_eq!(
        logs, "",
        "in-process stop_and_collect_logs must return empty string"
    );
    // Dropping the harness after stop_and_collect_logs already consumed
    // shutdown_tx must not panic — the Drop impl handles `take()` returning
    // None.
    drop(harness);
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: chaining `.file_config(yaml).db_sqlite().mode_in_process()`
// must error at spawn rather than silently running file mode against a
// `db_sqlite()` request. Pre-fix the harness only checked for `file_yaml`,
// so the DB-mode intent (set by the later `.db_sqlite()`) was dropped on
// the floor — tests would appear to exercise DB mode while actually using
// file mode, hiding real differences in behaviour.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn in_process_harness_rejects_db_mode_after_file_config() {
    let backend_port = reserve_port().await.expect("port").drop_and_take_port();
    let yaml = file_mode_yaml_for_backend(backend_port);
    let result = GatewayHarness::builder()
        .file_config(yaml)
        // The DB call after file_config flips mode_kind to Database;
        // mode_in_process must reject this rather than silently running
        // file mode.
        .db_sqlite()
        .mode_in_process()
        .spawn()
        .await;

    let err = match result {
        Ok(_) => panic!(
            "harness must reject .file_config().db_sqlite().mode_in_process() — \
             not silently fall back to file mode",
        ),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("file mode only") || msg.contains("file_config"),
        "error must explain that in-process supports file mode only; got {msg:?}",
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: when `serve()` errors out of late startup (e.g. a stream
// proxy can't bind because its `listen_port` is already taken), the
// previously-spawned proxy / admin / DNS / overload / metrics tasks must
// be drained before the error propagates. Without the cleanup the
// `JoinHandle`s drop unawaited, the underlying tasks orphan, and the
// in-process retry path in `GatewayHarnessBuilder::spawn_in_process`
// accumulates leftover listeners holding sockets across attempts.
//
// Test recipe: pre-bind the proxy/admin listeners and a third TCP socket
// on a "stream" port. Configure a TCP stream proxy on that occupied
// stream port. Call `serve()` directly — it must error. Then re-bind the
// proxy listener's port: with cleanup the previous listener task exits
// and the port is free; without cleanup the orphan task keeps the port
// and the rebind fails.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_drains_spawned_tasks_when_late_startup_fails() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    // Reserve and bind the proxy + admin ports we'll hand to serve().
    let proxy_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let admin_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind admin");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let admin_port = admin_listener.local_addr().unwrap().port();

    // Occupy a stream port so the gateway's `initial_reconcile_stream_listeners`
    // bind fails. We hold this for the lifetime of the test so the
    // gateway's bind attempt can't race in.
    let stream_blocker = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind stream blocker");
    let stream_port = stream_blocker.local_addr().unwrap().port();

    // Config with a TCP stream proxy on the occupied stream port. Build
    // via serde_json so the indent / multi-line YAML pitfalls don't
    // creep in.
    let config_json = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "stream-proxy",
            "backend_scheme": "tcp",
            "backend_host": "127.0.0.1",
            "backend_port": 65000_u16,
            "listen_port": stream_port,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let mut config: GatewayConfig =
        serde_json::from_value(config_json).expect("deserialize config");
    // Ad-hoc deserialization doesn't run the loader pipeline, so the
    // proxy's `dispatch_kind` defaults to a non-stream variant — and
    // `initial_reconcile_stream_listeners` would skip it. Call the
    // resolver so the stream proxy is actually classified as a stream
    // and the bind probe runs against `stream_port`.
    config.resolve_dispatch_kind();

    let env_config = EnvConfig {
        mode: OperatingMode::File,
        proxy_http_port: proxy_port,
        proxy_https_port: 0,
        admin_http_port: admin_port,
        admin_https_port: 0,
        admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
        admin_jwt_issuer: "regression-test".to_string(),
        shutdown_drain_seconds: 0,
        pool_warmup_enabled: false,
        max_connections: 0,
        // Match the blocker's bind address so the conflict is unambiguous
        // (0.0.0.0 vs 127.0.0.1 binding semantics differ across platforms;
        // pinning both to loopback removes the variability).
        proxy_bind_address: "127.0.0.1".to_string(),
        stream_proxy_bind_address: "127.0.0.1".to_string(),
        ..EnvConfig::default()
    };

    let opts = ServeOptions {
        proxy_http: Some(proxy_listener),
        admin_http: Some(admin_listener),
        admin_jwt_manager: Some(JwtManager::new(JwtConfig {
            secret: env_config.admin_jwt_secret.clone().unwrap(),
            issuer: env_config.admin_jwt_issuer.clone(),
            audience: None,
            max_ttl_seconds: 3600,
            algorithm: jsonwebtoken::Algorithm::HS256,
        })),
        skip_initial_capability_refresh: true,
        ..ServeOptions::default()
    };

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    let result = file::serve(env_config, config, opts, shutdown_tx.clone()).await;

    let err = match result {
        Ok(_) => panic!("serve() must fail when stream port {stream_port} is already taken",),
        Err(e) => e,
    };
    assert!(
        err.to_string().to_lowercase().contains("listener")
            || err.to_string().to_lowercase().contains("bind")
            || err.to_string().to_lowercase().contains("port"),
        "error must surface the bind failure; got {err}",
    );

    // The critical assertion: port released. With cleanup the proxy
    // listener task observed shutdown, exited, and dropped its listener.
    // Without cleanup the orphan task still owns the listener forever and
    // every bind fails with EADDRINUSE. Retry until a deadline rather than
    // after one fixed grace: on a loaded runner the task can take longer
    // than a fixed sleep to exit and drop its socket (issue #5724), and a
    // leaked listener still fails the test because it never lets go.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let rebind = loop {
        match tokio::net::TcpListener::bind_test(format!("127.0.0.1:{proxy_port}")).await {
            Ok(listener) => break Ok(listener),
            Err(error) if tokio::time::Instant::now() >= deadline => break Err(error),
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    rebind.expect(
        "proxy port should be free after serve() failure cleaned up the orphan listener task",
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Regression (issue #4080): a file-mode launch that loses the exclusive proxy
// bind must not start backend capability refresh. TestGateway retries with
// fresh gateway ports but reuses the caller-owned scripted backend; an
// abandoned child that probed before EADDRINUSE consumed connection script 0
// (hosted on PR #3986 / pooled H2 GOAWAY).
//
// Recipe: occupy the env proxy port (no pre-bound proxy FD — that path skips
// the bind signal). Point a plaintext HTTP proxy at a scripted gRPC backend
// with `skip_initial_capability_refresh = false`. With warmup both off and on,
// `serve()` must fail the bind and leave `accepted_connections == 0`; then a
// warmup-off retry on fresh ports must run the initial probe exactly once.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_bind_failure_does_not_probe_backend_before_successful_retry() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    let backend_reservation = reserve_port().await.expect("reserve backend");
    let backend_port = backend_reservation.port;
    let backend = ScriptedGrpcBackend::builder_plain(backend_reservation.into_listener())
        .connection_scripts([vec![
            GrpcStep::AcceptRpc(MatchRpc::any()),
            GrpcStep::SendInitialHeaders,
            GrpcStep::RespondStatus {
                code: 0,
                message: "",
            },
        ]])
        .spawn()
        .expect("spawn scripted backend");

    let config_json = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "scripted",
            "listen_path": "/grpc",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
            "backend_connect_timeout_ms": 2000,
            "backend_read_timeout_ms": 5000,
            "backend_write_timeout_ms": 5000,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let mut config: GatewayConfig =
        serde_json::from_value(config_json).expect("deserialize config");
    config.resolve_dispatch_kind();

    let jwt_config = JwtConfig {
        secret: "regression-test-secret-32-chars-min-len".to_string(),
        issuer: "regression-test".to_string(),
        audience: None,
        max_ttl_seconds: 3600,
        algorithm: jsonwebtoken::Algorithm::HS256,
    };
    let make_env =
        |proxy_http_port: u16, admin_http_port: u16, pool_warmup_enabled: bool| EnvConfig {
            mode: OperatingMode::File,
            proxy_http_port,
            proxy_https_port: 0,
            admin_http_port,
            admin_https_port: 0,
            admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
            admin_jwt_issuer: "regression-test".to_string(),
            shutdown_drain_seconds: 0,
            pool_warmup_enabled,
            max_connections: 0,
            proxy_bind_address: "127.0.0.1".to_string(),
            stream_proxy_bind_address: "127.0.0.1".to_string(),
            backend_capability_refresh_interval_secs: 86_400,
            ..EnvConfig::default()
        };

    // Hold the exclusive proxy port so the first serve() bind fails the same
    // way TestGateway's stolen ephemeral listen does.
    let proxy_blocker = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind proxy blocker");
    let occupied_proxy_port = proxy_blocker.local_addr().unwrap().port();

    // Exercise both ways capability work can begin: the asynchronous initial
    // refresh when warmup is off and synchronous pool warmup when it is on.
    for pool_warmup_enabled in [false, true] {
        let admin_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind admin");
        let admin_port = admin_listener.local_addr().unwrap().port();
        let opts = ServeOptions {
            admin_http: Some(admin_listener),
            admin_jwt_manager: Some(JwtManager::new(jwt_config.clone())),
            skip_initial_capability_refresh: false,
            background_drain_timeout: Some(Duration::from_millis(200)),
            ..ServeOptions::default()
        };

        let (shutdown_tx, _) =
            ferrum_edge::overload::ShutdownSender::channel(std::time::Duration::ZERO);
        let result = file::serve(
            make_env(occupied_proxy_port, admin_port, pool_warmup_enabled),
            config.clone(),
            opts,
            shutdown_tx,
        )
        .await;
        match result {
            Ok(_) => {
                panic!("serve() must fail when proxy port {occupied_proxy_port} is already taken")
            }
            Err(err) => {
                let msg = err.to_string().to_lowercase();
                assert!(
                    msg.contains("listener")
                        || msg.contains("bind")
                        || msg.contains("startup")
                        || msg.contains("address already in use"),
                    "error must surface the required-listener bind failure; got {err}"
                );
            }
        }

        assert_eq!(
            backend.accepted_connections(),
            0,
            "abandoned bind failure must not start backend capability work \
             with pool_warmup_enabled={pool_warmup_enabled}; accepted={}, \
             handshakes={}, acceptors_waiting={}",
            backend.accepted_connections(),
            backend.handshakes_completed(),
            backend.acceptors_waiting()
        );
    }

    // Successful retry on a free exclusive listen, same caller-owned backend.
    let proxy_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind retry proxy");
    let admin_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind retry admin");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let admin_port = admin_listener.local_addr().unwrap().port();

    let env_config = make_env(proxy_port, admin_port, false);

    let opts = ServeOptions {
        proxy_http: Some(proxy_listener),
        admin_http: Some(admin_listener),
        admin_jwt_manager: Some(JwtManager::new(jwt_config)),
        skip_initial_capability_refresh: false,
        background_drain_timeout: Some(Duration::from_millis(200)),
        ..ServeOptions::default()
    };

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    let handles = file::serve(env_config, config, opts, shutdown_tx.clone())
        .await
        .expect("retry serve() must succeed on a free proxy port");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if backend.accepted_connections() >= 1 {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "successful non-warmup file-mode start must run the initial \
                 capability probe exactly once; accepted={}, handshakes={}, \
                 acceptors_waiting={}",
                backend.accepted_connections(),
                backend.handshakes_completed(),
                backend.acceptors_waiting()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        backend.accepted_connections(),
        1,
        "retry must be the first backend-side-effect; a prior abandoned probe \
         would have consumed connection 0; handshakes={}, acceptors_waiting={}",
        backend.handshakes_completed(),
        backend.acceptors_waiting()
    );

    shutdown_tx.shutdown();
    tokio::time::timeout(Duration::from_secs(2), handles.join())
        .await
        .expect("join() did not complete within 2 s of shutdown")
        .expect("listener task panicked");

    let _ = proxy_blocker;
}

// ────────────────────────────────────────────────────────────────────────────
// Regression (PR #2722 / Codex): a pre-bound `ServeOptions.admin_https`
// socket without both admin TLS paths must be dropped before reserved-port
// calculation. Without the drop, `serve()` keeps the FD until shutdown and
// `effective_reserved_ports()` still reserves it — so a stream proxy on that
// port is rejected and the OS port stays occupied even though nothing serves
// HTTPS on it.
//
// Non-vacuous proof: configure a TCP stream proxy on the same port the
// unused admin HTTPS socket held. `serve()` succeeding means the port was
// neither reserved nor still owned by the prebound FD (reserved-port
// validation and stream bind would both fail otherwise). `bound.admin_https`
// must stay `None`. The deliberate exception — prebound + both TLS paths
// still served under port 0 — is unchanged; this test targets the no-TLS
// drop path only.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_drops_prebound_admin_https_without_tls_before_reserved_ports() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    // Do not use an ephemeral port for this ownership-transfer test. `serve()`
    // intentionally drops the admin socket several seconds before the stream
    // manager rebinds it; under the highly parallel protocols-data-plane shard,
    // an unrelated outbound connection can acquire that just-released
    // ephemeral source port during the gap and make the assertion fail with
    // EADDRINUSE even though Ferrum released the FD correctly. Scan a bounded
    // non-ephemeral test range so the gap still proves release/rebind without
    // racing the kernel's ephemeral allocator.
    // The registry leases the number for this process, so a nonzero rebind of
    // it later in this test is accepted, and no other test can be handed it.
    let admin_https_reservation = crate::scaffolding::ports::reserve_port_in_range(20_000..30_000)
        .expect("bind prebound admin HTTPS outside the ephemeral range");
    let admin_https_port = admin_https_reservation.port;
    let admin_https_listener = admin_https_reservation.into_listener();

    // Stream proxy on the same port the unused admin HTTPS socket held.
    // If the prebound FD were still reserved or still bound, serve() fails.
    let config_json = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "stream-on-former-admin-https",
            "backend_scheme": "tcp",
            "backend_host": "127.0.0.1",
            "backend_port": 65000_u16,
            "listen_port": admin_https_port,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let mut config: GatewayConfig =
        serde_json::from_value(config_json).expect("deserialize config");
    config.resolve_dispatch_kind();

    let env_config = EnvConfig {
        mode: OperatingMode::File,
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        // Port 0 plus a prebound socket: the documented exception path, but
        // without TLS material so the socket must be dropped unused.
        admin_https_port: 0,
        admin_tls_cert_path: None,
        admin_tls_key_path: None,
        admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
        admin_jwt_issuer: "regression-test".to_string(),
        shutdown_drain_seconds: 0,
        pool_warmup_enabled: false,
        max_connections: 0,
        proxy_bind_address: "127.0.0.1".to_string(),
        stream_proxy_bind_address: "127.0.0.1".to_string(),
        ..EnvConfig::default()
    };

    let opts = ServeOptions {
        admin_https: Some(admin_https_listener),
        admin_jwt_manager: Some(JwtManager::new(JwtConfig {
            secret: env_config.admin_jwt_secret.clone().unwrap(),
            issuer: env_config.admin_jwt_issuer.clone(),
            audience: None,
            max_ttl_seconds: 3600,
            algorithm: jsonwebtoken::Algorithm::HS256,
        })),
        skip_initial_capability_refresh: true,
        background_drain_timeout: Some(Duration::from_millis(200)),
        ..ServeOptions::default()
    };

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    let handles = file::serve(env_config, config, opts, shutdown_tx.clone())
        .await
        .expect(
            "serve() must accept a stream proxy on the former admin HTTPS port when \
             the prebound socket is dropped for missing TLS material",
        );

    assert!(
        handles.bound.admin_https.is_none(),
        "no-TLS prebound admin HTTPS must not be served; bound={:?}",
        handles.bound.admin_https
    );

    shutdown_tx.shutdown();
    tokio::time::timeout(Duration::from_secs(2), handles.join())
        .await
        .expect("join() did not complete within 2 s of shutdown")
        .expect("listener task panicked");
}

// ────────────────────────────────────────────────────────────────────────────
// Regression (PR #2722 / Codex P2): after dropping an unusable prebound admin
// HTTPS FD (no TLS paths), `effective_reserved_ports` must not fall back to a
// nonzero `FERRUM_ADMIN_HTTPS_PORT`. On 41a977b2 the `take()` cleared
// `prebound.admin_https` and the helper reserved the env port (e.g. 9443), so
// a stream proxy on that env port was rejected even though no admin HTTPS
// listener starts without both TLS paths.
//
// Negative case: prebound without TLS + nonzero env admin HTTPS + stream proxy
// on the env port → serve() must succeed.
// Positive control: same env port / no TLS / no prebound → serve() must still
// reject the stream proxy (ordinary env reservation unchanged).
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_drop_prebound_admin_https_without_tls_does_not_reserve_env_https_port() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    // `drop_and_take_port` cannot stay held: `file::serve()` binds the stream
    // proxy itself. Retry with a fresh port when a sibling test steals the
    // number between release and bind (issue #5404).
    let mut last_error = String::from("no serve() error recorded");
    for attempt in 1..=BIND_DROP_SPAWN_ATTEMPTS {
        // Ephemeral stand-in for a nonzero env admin HTTPS port (avoids
        // hardcoding 9443 and colliding with unrelated listeners on the host).
        let env_admin_https_reservation =
            reserve_port().await.expect("reserve env admin HTTPS port");
        let env_admin_https_port = env_admin_https_reservation.port;

        let admin_https_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind prebound admin HTTPS");

        let config_json = serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "stream-on-env-admin-https",
                "backend_scheme": "tcp",
                "backend_host": "127.0.0.1",
                "backend_port": 65000_u16,
                "listen_port": env_admin_https_port,
            }],
            "consumers": [],
            "upstreams": [],
            "plugin_configs": [],
        });
        let mut config: GatewayConfig =
            serde_json::from_value(config_json).expect("deserialize config");
        config.resolve_dispatch_kind();

        let env_config = EnvConfig {
            mode: OperatingMode::File,
            proxy_http_port: 0,
            proxy_https_port: 0,
            admin_http_port: 0,
            // Nonzero env port + prebound FD without TLS: drop must not leave
            // the env port reserved.
            admin_https_port: env_admin_https_port,
            admin_tls_cert_path: None,
            admin_tls_key_path: None,
            admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
            admin_jwt_issuer: "regression-test".to_string(),
            shutdown_drain_seconds: 0,
            pool_warmup_enabled: false,
            max_connections: 0,
            proxy_bind_address: "127.0.0.1".to_string(),
            stream_proxy_bind_address: "127.0.0.1".to_string(),
            ..EnvConfig::default()
        };

        let opts = ServeOptions {
            admin_https: Some(admin_https_listener),
            admin_jwt_manager: Some(JwtManager::new(JwtConfig {
                secret: env_config.admin_jwt_secret.clone().unwrap(),
                issuer: env_config.admin_jwt_issuer.clone(),
                audience: None,
                max_ttl_seconds: 3600,
                algorithm: jsonwebtoken::Algorithm::HS256,
            })),
            skip_initial_capability_refresh: true,
            background_drain_timeout: Some(Duration::from_millis(200)),
            ..ServeOptions::default()
        };

        let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
            std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
        );
        let _ = env_admin_https_reservation.drop_and_take_port();
        match file::serve(env_config, config, opts, shutdown_tx.clone()).await {
            Ok(handles) => {
                assert!(
                    handles.bound.admin_https.is_none(),
                    "no-TLS prebound admin HTTPS must not be served; bound={:?}",
                    handles.bound.admin_https
                );

                shutdown_tx.shutdown();
                tokio::time::timeout(Duration::from_secs(2), handles.join())
                    .await
                    .expect("join() did not complete within 2 s of shutdown")
                    .expect("listener task panicked");
                return;
            }
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("already in use"),
                    "serve() must accept a stream proxy on the env admin HTTPS \
                     port when a no-TLS prebound admin HTTPS FD is dropped (env \
                     reservation suppressed): {msg}"
                );
                last_error = format!(
                    "attempt {attempt}/{BIND_DROP_SPAWN_ATTEMPTS} on {env_admin_https_port}: {msg}"
                );
            }
        }
    }
    panic!(
        "serve() must accept a stream proxy on the env admin HTTPS port when a \
         no-TLS prebound admin HTTPS FD is dropped (env reservation suppressed) \
         after {BIND_DROP_SPAWN_ATTEMPTS} fresh-port attempts: {last_error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_still_reserves_env_admin_https_port_without_prebound_drop() {
    use ferrum_edge::admin::jwt_auth::{JwtConfig, JwtManager};
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::config::{EnvConfig, OperatingMode};
    use ferrum_edge::modes::file::{self, ServeOptions};

    let env_admin_https_reservation = reserve_port().await.expect("reserve env admin HTTPS port");
    let env_admin_https_port = env_admin_https_reservation.port;
    let _hold_env_admin_https_port = env_admin_https_reservation;

    let config_json = serde_json::json!({
        "version": "1",
        "proxies": [{
            "id": "stream-on-env-admin-https",
            "backend_scheme": "tcp",
            "backend_host": "127.0.0.1",
            "backend_port": 65000_u16,
            "listen_port": env_admin_https_port,
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [],
    });
    let mut config: GatewayConfig =
        serde_json::from_value(config_json).expect("deserialize config");
    config.resolve_dispatch_kind();

    let env_config = EnvConfig {
        mode: OperatingMode::File,
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        // No prebound drop: nonzero env admin HTTPS must still be reserved
        // against stream proxies (ordinary env-fallback semantics).
        admin_https_port: env_admin_https_port,
        admin_tls_cert_path: None,
        admin_tls_key_path: None,
        admin_jwt_secret: Some("regression-test-secret-32-chars-min-len".to_string()),
        admin_jwt_issuer: "regression-test".to_string(),
        shutdown_drain_seconds: 0,
        pool_warmup_enabled: false,
        max_connections: 0,
        proxy_bind_address: "127.0.0.1".to_string(),
        stream_proxy_bind_address: "127.0.0.1".to_string(),
        ..EnvConfig::default()
    };

    let opts = ServeOptions {
        admin_jwt_manager: Some(JwtManager::new(JwtConfig {
            secret: env_config.admin_jwt_secret.clone().unwrap(),
            issuer: env_config.admin_jwt_issuer.clone(),
            audience: None,
            max_ttl_seconds: 3600,
            algorithm: jsonwebtoken::Algorithm::HS256,
        })),
        skip_initial_capability_refresh: true,
        background_drain_timeout: Some(Duration::from_millis(200)),
        ..ServeOptions::default()
    };

    let (shutdown_tx, _) = ferrum_edge::overload::ShutdownSender::channel(
        std::time::Duration::from_secs(env_config.shutdown_drain_seconds),
    );
    // Match instead of expect_err: ServeHandles does not implement Debug, and
    // Result::expect_err requires Debug on the Ok type.
    let err = match file::serve(env_config, config, opts, shutdown_tx).await {
        Ok(_) => panic!(
            "serve() must still reject a stream proxy on the env admin HTTPS port when \
             no unusable prebound FD was dropped"
        ),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        msg.to_lowercase().contains("stream proxy port conflicts")
            || msg.to_lowercase().contains("reserved"),
        "error must surface the reserved-port conflict; got {msg}",
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Regression: `pool_warmup_enabled(...)` and `.env("FERRUM_POOL_WARMUP_ENABLED",
// ...)` must agree on last-wins ordering across binary AND in-process modes.
// Pre-fix the helper updated `inner` (binary subprocess env) but NOT
// `extra_env` (in-process apply_env_overrides input), so chaining
// `.env("...", "true").pool_warmup_enabled(false)` ended with warmup
// off in binary mode but on in in-process — same builder chain, different
// observable behaviour.
//
// We assert the post-`.pool_warmup_enabled(false)` reality via the
// backend-capability registry: warmup-off keeps the registry empty (matches
// the existing `in_process_harness_does_not_probe_backend_when_warmup_disabled`
// test). With the bug the stale `.env("...", "true")` would flip warmup back
// on inside `apply_env_overrides`, the registry would populate, and the
// assertion would fail.
// ────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_pool_warmup_helper_wins_over_earlier_env_call() {
    let backend_port = reserve_port().await.expect("port").drop_and_take_port();
    let _backend = ScriptedHttp1Backend::builder(
        reserve_port()
            .await
            .expect("backend reserve")
            .into_listener(),
    )
    .step(HttpStep::ExpectRequest(RequestMatcher::method_path(
        "GET", "/ping",
    )))
    .step(HttpStep::RespondStatus {
        status: 200,
        reason: "OK".into(),
    })
    .spawn()
    .expect("spawn backend");

    let yaml = file_mode_yaml_for_backend(backend_port);
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        // Stale env first.
        .env("FERRUM_POOL_WARMUP_ENABLED", "true")
        // Then the helper. Last call must win.
        .pool_warmup_enabled(false)
        .spawn()
        .await
        .expect("spawn in-process gateway");
    harness
        .wait_healthy(Duration::from_secs(5))
        .await
        .expect("gateway healthy");

    // Cold registry == helper won (warmup off). Pre-fix the stale
    // .env("...", "true") would have made apply_env_overrides flip
    // warmup back on, and the registry would have at least one entry
    // from the startup probe.
    let snapshot = harness
        .get_admin_json("/backend-capabilities")
        .await
        .expect("backend-capabilities");
    let entry_count = snapshot["entries"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(usize::MAX);
    assert_eq!(
        entry_count, 0,
        "pool_warmup_enabled(false) must win over earlier .env(...) — \
         backend-capabilities snapshot was {snapshot:?}",
    );
}

fn gateway_error_header(resp: &crate::scaffolding::ClientResponse) -> Option<&str> {
    resp.headers
        .get("x-gateway-error")
        .and_then(|v| v.to_str().ok())
}

// #3922: a backend that accepts then stalls before headers must 504 with a
// timeout-specific public classification, not the same 502 / backend_error /
// "Backend unavailable" pair a down backend uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_backend_read_timeout_maps_to_504_backend_timeout() {
    let reservation = reserve_port().await.expect("reserve port");
    let backend_port = reservation.port;
    let _backend = ScriptedHttp1Backend::builder(reservation.into_listener())
        .step(HttpStep::ExpectRequest(RequestMatcher::any()))
        .step(HttpStep::Sleep(Duration::from_secs(30)))
        .spawn()
        .expect("spawn");

    let read_timeout_ms: u64 = 800;
    let yaml = file_mode_yaml_for_backend_with(
        backend_port,
        json!({ "backend_read_timeout_ms": read_timeout_ms }),
    );
    let harness = GatewayHarness::builder()
        .mode_in_process()
        .file_config(yaml)
        .spawn()
        .await
        .expect("spawn gateway");

    let client = harness.http_client().expect("client");
    let started = Instant::now();
    let resp = client
        .get(&harness.proxy_url("/api/slow"))
        .await
        .expect("response");
    let elapsed = started.elapsed();

    assert_eq!(
        resp.status,
        reqwest::StatusCode::GATEWAY_TIMEOUT,
        "live backend read timeout must be 504, got {} body={}",
        resp.status,
        resp.body_text()
    );
    assert_eq!(
        gateway_error_header(&resp),
        Some("backend_timeout"),
        "timeout must not share X-Gateway-Error=backend_error with a 5xx backend"
    );
    assert_eq!(
        resp.body_text(),
        r#"{"error":"Backend timeout"}"#,
        "timeout body must be timeout-specific"
    );

    let expected = Duration::from_millis(read_timeout_ms);
    let floor = expected.saturating_sub(Duration::from_millis(200));
    let ceiling = expected + Duration::from_millis(1500);
    assert!(
        elapsed >= floor,
        "timed out too fast: {elapsed:?} < floor {floor:?}"
    );
    assert!(
        elapsed <= ceiling,
        "timed out too slowly: {elapsed:?} > ceiling {ceiling:?}"
    );
}

// Companion of the timeout test: a port with nothing listening stays 502 with
// the pre-wire connection_failure classification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_backend_refused_stays_502_connection_failure() {
    const MAX_ATTEMPTS: u32 = 5;
    let mut last_failure: Option<String> = None;
    for attempt in 1..=MAX_ATTEMPTS {
        let backend_port = unbound_port().await.expect("unbound port");
        let yaml = file_mode_yaml_for_backend(backend_port);
        let harness = GatewayHarness::builder()
            .mode_in_process()
            .file_config(yaml)
            .spawn()
            .await
            .expect("spawn gateway");

        let client = harness.http_client().expect("client");
        let resp = client
            .get(&harness.proxy_url("/api/anything"))
            .await
            .expect("gateway returns a response");
        if resp.status != reqwest::StatusCode::BAD_GATEWAY {
            last_failure = Some(format!(
                "attempt {attempt}/{MAX_ATTEMPTS}: expected 502, got {} body={}",
                resp.status,
                resp.body_text()
            ));
            continue;
        }
        if gateway_error_header(&resp) != Some("connection_failure") {
            last_failure = Some(format!(
                "attempt {attempt}/{MAX_ATTEMPTS}: expected X-Gateway-Error=connection_failure, got {:?} body={}",
                gateway_error_header(&resp),
                resp.body_text()
            ));
            continue;
        }
        if resp.body_text() != r#"{"error":"Backend unavailable"}"# {
            last_failure = Some(format!(
                "attempt {attempt}/{MAX_ATTEMPTS}: expected Backend unavailable body, got {}",
                resp.body_text()
            ));
            continue;
        }
        return;
    }
    panic!(
        "in-process refused-connect test failed across {MAX_ATTEMPTS} attempts; last failure: {}",
        last_failure.unwrap_or_else(|| "unknown".into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deduplication_dispatch_failures_preserve_execution_provenance() {
    crate::scaffolding::dedup_dispatch::assert_dispatch_provenance(None).await;
}
