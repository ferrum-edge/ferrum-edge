//! Reconnecting to a running TLS listener after the client certificate expired.
//!
//! A resumed TLS session restores the client certificate without running the
//! client-certificate verifier, so a listener that verifies client certificates
//! must not resume: the certificate's validity period then applies to every new
//! connection. These tests start each kind of listener from its production TLS
//! loader with default settings (no CRL, no live reload), connect while a
//! short-lived client certificate is valid, and reconnect with the same client
//! session store after it expired. Each listener is also started without client
//! certificates, where the same client does resume.
//!
//! The TCP listeners run on a controlled rustls clock, so nothing waits for the
//! certificate to expire. HTTP/3 builds its own TLS configuration and uses real
//! time. The rustls-level cases, including the CRL ones, are in
//! `tests/unit/tls/inbound_session_resumption_tests.rs`. DTLS is not covered
//! because its engine does not implement resumption.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{GatewayConfig, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::config::Http3ServerConfig;
use ferrum_edge::http3::server::{Http3ListenerOptions, start_http3_listener_with_signal};
use ferrum_edge::modes::control_plane::cp_grpc_tls_incoming;
use ferrum_edge::modes::grpc_tls_reload::build_cp_grpc_server_tls_config;
use ferrum_edge::modes::mesh::config::MtlsMode;
use ferrum_edge::modes::startup_security::{load_admin_tls_material, try_load_frontend_tls};
use ferrum_edge::proxy::{
    MeshInboundTlsPolicy, ProxyState, start_proxy_listener_with_mesh_inbound_tls_and_signal,
};
use ferrum_edge::tls::{
    CrlList, MeshClientAuth, TlsPolicy, frontend_tls_slot_with, load_mesh_server_identity,
    load_mesh_tls_config_with_identity,
};
use ferrum_edge::util::conn_limit::ConnLimiter;
use futures_util::StreamExt;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsConnector;

use super::{
    ensure_crypto_provider, isolated_client_trust_registry, start_admin_https_listener,
    start_dynamic_tls_listener_with_retry, test_env_config, test_proxy_state,
};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::{reserve_port, reserve_udp_port};

const VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS12, &rustls::version::TLS13];
/// How long the short-lived client certificate is valid.
const CLIENT_LIFETIME: Duration = Duration::from_secs(8);
const TIMEOUT: Duration = Duration::from_secs(10);
const LISTENER_ATTEMPTS: usize = 5;
/// Every probe reads this much of the reply.
const REPLY_LEN: usize = 12;

/// The clock a TCP listener's rustls configuration runs on. It stands still
/// until a test moves it.
#[derive(Debug)]
struct Clock(AtomicU64);

impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            self.0.load(Ordering::Relaxed),
        )))
    }
}

/// What a client sends once connected, and what the listener answers.
struct Probe {
    alpn: &'static [u8],
    request: &'static [u8],
    is_reply: fn(&[u8; REPLY_LEN]) -> bool,
}

const HTTP1: Probe = Probe {
    alpn: b"http/1.1",
    request: b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    is_reply: |reply| reply.starts_with(b"HTTP/1.1 "),
};

/// The connection preface with an empty SETTINGS frame; the server answers with
/// its own SETTINGS frame (type 4, no flags, stream 0).
const HTTP2: Probe = Probe {
    alpn: b"h2",
    request: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
    is_reply: |reply| reply[3..9] == [4, 0, 0, 0, 0, 0],
};

const ECHO: Probe = Probe {
    alpn: b"",
    request: b"twelve bytes",
    is_reply: |reply| reply == b"twelve bytes",
};

/// A server identity and a client CA, with one client certificate about to
/// expire and one that is not.
struct Fixture {
    ca: TestCa,
    dir: tempfile::TempDir,
    now: OffsetDateTime,
    expiring: (String, String),
    lasting: (String, String),
}

impl Fixture {
    fn new() -> Self {
        ensure_crypto_provider();
        let ca = TestCa::new("client-certificate-expiry").expect("test CA");
        let (cert, key) = ca.valid().expect("server certificate");
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("server.pem"), cert).expect("write server certificate");
        std::fs::write(dir.path().join("server-key.pem"), key).expect("write server key");
        std::fs::write(dir.path().join("client-ca.pem"), &ca.cert_pem).expect("write client CA");
        let lasting = ca.client_auth().expect("lasting client certificate");
        let now = OffsetDateTime::now_utc();
        let expiring = ca
            .client_auth_until(now + CLIENT_LIFETIME)
            .expect("expiring client certificate");
        Self {
            ca,
            dir,
            now,
            expiring,
            lasting,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .path()
            .join(name)
            .to_str()
            .expect("UTF-8 path")
            .to_string()
    }

    /// Default settings plus the TLS material of the frontend, admin and
    /// control-plane listeners. `client_auth` adds their client CA bundles.
    fn env(&self, client_auth: bool) -> EnvConfig {
        let cert = Some(self.path("server.pem"));
        let key = Some(self.path("server-key.pem"));
        let client_ca = client_auth.then(|| self.path("client-ca.pem"));
        EnvConfig {
            stream_proxy_bind_address: "127.0.0.1".to_string(),
            frontend_tls_cert_path: cert.clone(),
            frontend_tls_key_path: key.clone(),
            frontend_tls_client_ca_bundle_path: client_ca.clone(),
            admin_tls_cert_path: cert.clone(),
            admin_tls_key_path: key.clone(),
            admin_tls_client_ca_bundle_path: client_ca.clone(),
            cp_grpc_tls_cert_path: cert,
            cp_grpc_tls_key_path: key,
            cp_grpc_tls_client_ca_path: client_ca,
            ..test_env_config()
        }
    }

    /// `built` on a clock that stands at the moment the certificates were
    /// issued.
    fn on_clock(&self, built: Arc<ServerConfig>) -> (Arc<ServerConfig>, Arc<Clock>) {
        let clock = Arc::new(Clock(AtomicU64::new(self.now.unix_timestamp() as u64)));
        let mut config = ServerConfig::clone(&built);
        config.time_provider = clock.clone();
        (Arc::new(config), clock)
    }

    /// One client, and so one session store.
    fn client(
        &self,
        (cert, key): &(String, String),
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn: &[u8],
    ) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(self.ca.cert_pem.as_bytes()) {
            roots.add(cert.expect("CA certificate")).expect("add CA");
        }
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
                .with_protocol_versions(versions)
                .expect("client protocol versions")
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    CertificateDer::pem_slice_iter(cert.as_bytes())
                        .collect::<Result<Vec<_>, _>>()
                        .expect("client certificate"),
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("client key"),
                )
                .expect("client identity");
        if !alpn.is_empty() {
            config.alpn_protocols = vec![alpn.to_vec()];
        }
        config
    }
}

fn no_crls() -> CrlList {
    Arc::new(Vec::new())
}

fn policy(env: &EnvConfig) -> TlsPolicy {
    TlsPolicy::from_env_config(env).expect("TLS policy")
}

/// One connection. A TLS 1.3 client finishes its handshake before the server
/// checks the client certificate, so only a reply proves that the listener
/// admitted it.
async fn connect(
    client: &Arc<ClientConfig>,
    addr: SocketAddr,
    probe: &Probe,
) -> std::io::Result<HandshakeKind> {
    let exchange = async {
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = TlsConnector::from(client.clone())
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await?;
        tls.write_all(probe.request).await?;
        let mut reply = [0u8; REPLY_LEN];
        tls.read_exact(&mut reply).await?;
        assert!((probe.is_reply)(&reply), "unexpected reply {reply:?}");
        Ok::<_, std::io::Error>(tls.get_ref().1.handshake_kind().expect("handshake kind"))
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .expect("the exchange timed out")
}

/// The listener at `addr` verifies client certificates: it never resumes, so
/// every client is refused as soon as its certificate has expired.
async fn assert_expired_client_is_refused(
    fixture: &Fixture,
    addr: SocketAddr,
    clock: &Clock,
    probes: &[Probe],
) {
    let mut clients = Vec::new();
    for probe in probes {
        for version in VERSIONS {
            let client = Arc::new(fixture.client(&fixture.expiring, &[version], probe.alpn));
            for attempt in 1..=2 {
                assert_eq!(
                    connect(&client, addr, probe)
                        .await
                        .expect("the certificate is still valid"),
                    HandshakeKind::Full,
                    "{version:?} connection {attempt}"
                );
            }
            clients.push((probe, version, client));
        }
    }

    clock
        .0
        .fetch_add(CLIENT_LIFETIME.as_secs() + 1, Ordering::Relaxed);
    for (probe, version, client) in clients {
        let outcome = connect(&client, addr, probe).await;
        assert!(
            outcome.is_err(),
            "{version:?}: an expired client certificate was accepted ({outcome:?})"
        );
        let lasting = Arc::new(fixture.client(&fixture.lasting, &[version], probe.alpn));
        connect(&lasting, addr, probe)
            .await
            .expect("the listener still serves a client with a valid certificate");
    }
}

/// The listener at `addr` does not ask for client certificates: the same client
/// resumes its session.
async fn assert_sessions_resume(fixture: &Fixture, addr: SocketAddr, probes: &[Probe]) {
    for probe in probes {
        for version in VERSIONS {
            let client = Arc::new(fixture.client(&fixture.expiring, &[version], probe.alpn));
            for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
                assert_eq!(
                    connect(&client, addr, probe).await.expect("connect"),
                    expected,
                    "{version:?}"
                );
            }
        }
    }
}

async fn echo_once<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut request = [0u8; REPLY_LEN];
    if stream.read_exact(&mut request).await.is_ok() {
        let _ = stream.write_all(&request).await;
        let _ = stream.flush().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frontend_https_and_http2() {
    let _registry = isolated_client_trust_registry().await;
    for client_auth in [true, false] {
        let fixture = Fixture::new();
        let env = fixture.env(client_auth);
        let (config, clock) = fixture.on_clock(
            try_load_frontend_tls(&env, &policy(&env), &no_crls())
                .expect("frontend TLS")
                .expect("frontend TLS is configured"),
        );
        let state = test_proxy_state(env);
        let (addr, shutdown_tx, _listener) =
            start_dynamic_tls_listener_with_retry(&state, frontend_tls_slot_with(config)).await;

        if client_auth {
            assert_expired_client_is_refused(&fixture, addr, &clock, &[HTTP1, HTTP2]).await;
        } else {
            assert_sessions_resume(&fixture, addr, &[HTTP1, HTTP2]).await;
        }
        let _ = shutdown_tx.send(true);
    }
}

/// Start one `frontend_tls: true` TCP proxy in front of an echo backend.
async fn start_tcp_tls_proxy(
    env: &EnvConfig,
    config: Arc<ServerConfig>,
) -> (SocketAddr, ProxyState) {
    let backend = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind echo backend");
    let backend_port = backend.local_addr().expect("backend address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = backend.accept().await {
            tokio::spawn(echo_once(stream));
        }
    });

    for _ in 0..LISTENER_ATTEMPTS {
        let port = reserve_port()
            .await
            .expect("reserve stream port")
            .drop_and_take_port();
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "id": "client-certificate-expiry",
            "listen_port": port,
            "backend_scheme": "tcp",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "frontend_tls": true,
        }))
        .expect("stream proxy");
        let mut gateway = GatewayConfig {
            proxies: vec![proxy],
            ..GatewayConfig::default()
        };
        gateway.resolve_dispatch_kind();
        let (state, _handles) = ProxyState::new(
            gateway,
            DnsCache::new(DnsConfig::default()),
            env.clone(),
            None,
            None,
        )
        .expect("proxy state");
        let listeners = &state.stream_listener_manager;
        listeners
            .set_frontend_tls_config(Some(config.clone()))
            .await;
        if listeners
            .wait_until_started(Duration::from_secs(2))
            .await
            .is_ok()
        {
            return (SocketAddr::from((Ipv4Addr::LOCALHOST, port)), state);
        }
        listeners.shutdown_all().await;
    }
    panic!("the TCP+TLS listener did not start after {LISTENER_ATTEMPTS} attempts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminated_tcp_tls() {
    let _registry = isolated_client_trust_registry().await;
    for client_auth in [true, false] {
        let fixture = Fixture::new();
        let env = fixture.env(client_auth);
        let (config, clock) = fixture.on_clock(
            try_load_frontend_tls(&env, &policy(&env), &no_crls())
                .expect("frontend TLS")
                .expect("frontend TLS is configured"),
        );
        let (addr, state) = start_tcp_tls_proxy(&env, config).await;

        if client_auth {
            assert_expired_client_is_refused(&fixture, addr, &clock, &[ECHO]).await;
        } else {
            assert_sessions_resume(&fixture, addr, &[ECHO]).await;
        }
        state.stream_listener_manager.shutdown_all().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_https() {
    let _registry = isolated_client_trust_registry().await;
    for client_auth in [true, false] {
        let fixture = Fixture::new();
        let env = fixture.env(client_auth);
        let (config, clock) = fixture.on_clock(
            load_admin_tls_material(&env, &policy(&env), &no_crls(), "admin TLS")
                .expect("admin TLS"),
        );
        let (addr, shutdown_tx, _listener) =
            start_admin_https_listener(frontend_tls_slot_with(config), 10).await;

        if client_auth {
            assert_expired_client_is_refused(&fixture, addr, &clock, &[HTTP1, HTTP2]).await;
        } else {
            assert_sessions_resume(&fixture, addr, &[HTTP1, HTTP2]).await;
        }
        let _ = shutdown_tx.send(true);
    }
}

/// The gRPC server reads its connections from this listener; an echo stands in
/// for it, because the TLS decision is made before gRPC sees a byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_grpc() {
    let _registry = isolated_client_trust_registry().await;
    for client_auth in [true, false] {
        let fixture = Fixture::new();
        let env = fixture.env(client_auth);
        let (config, clock) = fixture.on_clock(
            build_cp_grpc_server_tls_config(&env, &policy(&env), &no_crls())
                .expect("control-plane gRPC TLS"),
        );
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind gRPC listener");
        let addr = listener.local_addr().expect("listener address");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut incoming = cp_grpc_tls_incoming(
            listener,
            frontend_tls_slot_with(config),
            shutdown_rx,
            10,
            Arc::new(ConnLimiter::new(16, 0)),
        );
        tokio::spawn(async move {
            while let Some(connection) = incoming.next().await {
                if let Ok(connection) = connection {
                    tokio::spawn(echo_once(connection));
                }
            }
        });

        if client_auth {
            assert_expired_client_is_refused(&fixture, addr, &clock, &[ECHO]).await;
        } else {
            assert_sessions_resume(&fixture, addr, &[ECHO]).await;
        }
        let _ = shutdown_tx.send(true);
    }
}

/// Start a mesh inbound listener whose PeerAuthentication posture is `mode`.
async fn start_mesh_inbound(
    env: EnvConfig,
    mode: MtlsMode,
    config: Arc<ServerConfig>,
) -> (SocketAddr, watch::Sender<bool>) {
    let state = test_proxy_state(env);
    state
        .mesh_inbound_tls_policy
        .store(Arc::new(MeshInboundTlsPolicy {
            default: Some(config),
            default_mode: mode,
            ..Default::default()
        }));
    for _ in 0..LISTENER_ATTEMPTS {
        let port = reserve_port()
            .await
            .expect("reserve mesh port")
            .drop_and_take_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (started_tx, started_rx) = oneshot::channel();
        tokio::spawn(start_proxy_listener_with_mesh_inbound_tls_and_signal(
            addr,
            state.clone(),
            shutdown_rx,
            None,
            true,
            false,
            Some(started_tx),
        ));
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), started_rx).await,
            Ok(Ok(()))
        ) {
            return (addr, shutdown_tx);
        }
        let _ = shutdown_tx.send(true);
    }
    panic!("the mesh inbound listener did not start after {LISTENER_ATTEMPTS} attempts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_inbound_with_an_operator_ca() {
    let _registry = isolated_client_trust_registry().await;
    for (client_auth, mode) in [
        (MeshClientAuth::Required, MtlsMode::Strict),
        (MeshClientAuth::Optional, MtlsMode::Permissive),
        (MeshClientAuth::None, MtlsMode::Permissive),
    ] {
        let fixture = Fixture::new();
        let env = fixture.env(false);
        let identity = load_mesh_server_identity(
            &fixture.path("server.pem"),
            &fixture.path("server-key.pem"),
            30,
        )
        .expect("mesh server identity");
        let (config, clock) = fixture.on_clock(
            load_mesh_tls_config_with_identity(
                &identity,
                Some(fixture.path("client-ca.pem").as_str()),
                client_auth,
                &policy(&env),
                30,
                &no_crls(),
                None,
            )
            .expect("mesh inbound TLS"),
        );
        let (addr, shutdown_tx) = start_mesh_inbound(env, mode, config).await;

        if client_auth == MeshClientAuth::None {
            assert_sessions_resume(&fixture, addr, &[HTTP1]).await;
        } else {
            assert_expired_client_is_refused(&fixture, addr, &clock, &[HTTP1]).await;
        }
        let _ = shutdown_tx.send(true);
    }
}

async fn start_http3(
    env: EnvConfig,
    client_ca_bundle_path: String,
) -> (SocketAddr, watch::Sender<bool>) {
    let policy = policy(&env);
    let config = try_load_frontend_tls(&env, &policy, &no_crls())
        .expect("frontend TLS")
        .expect("frontend TLS is configured");
    let state = test_proxy_state(env);
    for _ in 0..LISTENER_ATTEMPTS {
        let port = reserve_udp_port()
            .await
            .expect("reserve UDP port")
            .drop_and_take_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (started_tx, started_rx) = oneshot::channel();
        let (state, config, policy) = (state.clone(), config.clone(), policy.clone());
        let options = Http3ListenerOptions {
            client_ca_bundle_path: Some(client_ca_bundle_path.clone()),
            started_tx: Some(started_tx),
            ..Http3ListenerOptions::default()
        };
        tokio::spawn(async move {
            start_http3_listener_with_signal(
                addr,
                state,
                shutdown_rx,
                config,
                Http3ServerConfig::default(),
                &policy,
                options,
            )
            .await
        });
        if matches!(tokio::time::timeout(TIMEOUT, started_rx).await, Ok(Ok(()))) {
            return (addr, shutdown_tx);
        }
        let _ = shutdown_tx.send(true);
    }
    panic!("the HTTP/3 listener did not start after {LISTENER_ATTEMPTS} attempts");
}

/// One QUIC client, and so one session store.
fn quic_client(fixture: &Fixture, identity: &(String, String)) -> quinn::ClientConfig {
    let tls = fixture.client(identity, &[&rustls::version::TLS13], b"h3");
    quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC client"),
    ))
}

/// One HTTP/3 request; the gateway has no routes, so an admitted client gets a
/// 404.
async fn http3_request(
    client: &quinn::ClientConfig,
    addr: SocketAddr,
) -> Result<http::StatusCode, Box<dyn std::error::Error + Send + Sync>> {
    let socket = std::net::UdpSocket::bind_test(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    socket.set_nonblocking(true)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        quinn::default_runtime().expect("tokio runtime"),
    )?;
    let exchange = async {
        let connection = endpoint
            .connect_with(client.clone(), addr, "localhost")?
            .await?;
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let status = async {
            let request =
                http::Request::get(format!("https://localhost:{}/", addr.port())).body(())?;
            let mut stream = send_request.send_request(request).await?;
            stream.finish().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                stream.recv_response().await?.status(),
            )
        }
        .await;
        driver.abort();
        connection.close(0u32.into(), b"done");
        status
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .expect("the HTTP/3 exchange timed out")
}

/// HTTP/3 rebuilds the frontend TLS configuration for QUIC, so this waits until
/// the certificate has really expired. That a listener without client
/// certificates still resumes is covered next to that builder, in
/// `src/http3/server.rs`: QUIC does not tell a client whether it resumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3() {
    let _registry = isolated_client_trust_registry().await;
    let mut fixture = Fixture::new();
    let (addr, shutdown_tx) = start_http3(fixture.env(true), fixture.path("client-ca.pem")).await;
    // Issued again, so that starting the listener does not use up its lifetime.
    let not_after = OffsetDateTime::now_utc() + CLIENT_LIFETIME;
    fixture.expiring = fixture
        .ca
        .client_auth_until(not_after)
        .expect("expiring client certificate");

    let expiring = quic_client(&fixture, &fixture.expiring);
    for _ in 0..2 {
        assert_eq!(
            http3_request(&expiring, addr)
                .await
                .expect("the certificate is still valid"),
            http::StatusCode::NOT_FOUND
        );
    }

    let remaining = not_after + Duration::from_secs(1) - OffsetDateTime::now_utc();
    tokio::time::sleep(Duration::try_from(remaining).unwrap_or_default()).await;
    let outcome = http3_request(&expiring, addr).await;
    assert!(
        outcome.is_err(),
        "an expired client certificate was accepted ({outcome:?})"
    );
    let lasting = quic_client(&fixture, &fixture.lasting);
    assert_eq!(
        http3_request(&lasting, addr)
            .await
            .expect("the listener still serves a client with a valid certificate"),
        http::StatusCode::NOT_FOUND
    );
    let _ = shutdown_tx.send(true);
}
