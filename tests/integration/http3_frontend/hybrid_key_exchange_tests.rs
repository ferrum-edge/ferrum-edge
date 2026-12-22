//! `X25519MLKEM768` negotiated through the gateway's real TCP and HTTP/3
//! listeners (issue #8097).
//!
//! The listeners get the policy, server configuration and transport settings
//! they get in production. The HTTP/3 cases use the smallest QUIC packet size
//! on both sides, so the hybrid ClientHello (over 1200 bytes) cannot fit one
//! Initial packet. Unit coverage of the policy, the ClientHello bytes and both
//! build profiles is in `tests/unit/tls/fips_hybrid_key_exchange_tests.rs`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::config::Http3ServerConfig;
use ferrum_edge::http3::server::{Http3ListenerOptions, start_http3_listener_with_signal};
use ferrum_edge::proxy::{ProxyState, start_proxy_listener_with_bound_listener};
use ferrum_edge::tls::{TlsPolicy, load_tls_config_with_client_auth};
use rustls::NamedGroup;
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::scaffolding::certs::TestCa;
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::reserve_udp_port;

const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
const CLASSICAL: NamedGroup = NamedGroup::X25519;
const HYBRID_ENABLED: Option<&str> = Some("X25519MLKEM768,X25519,secp256r1");
/// What a current browser offers.
const HYBRID_FIRST: &[NamedGroup] = &[HYBRID, CLASSICAL];
const CLASSICAL_ONLY: &[NamedGroup] = &[CLASSICAL];
const TIMEOUT: Duration = Duration::from_secs(10);
/// The smallest QUIC packet size, on both sides of the HTTP/3 cases.
const MIN_QUIC_PACKET: u16 = 1200;

/// Groups for a client that is not the gateway.
fn client_group(name: NamedGroup) -> &'static dyn SupportedKxGroup {
    match name {
        NamedGroup::X25519MLKEM768 => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        NamedGroup::X25519 => rustls::crypto::ring::kx_group::X25519,
        other => panic!("the client fixture has no {other:?}"),
    }
}

type Completed = Arc<Mutex<Vec<NamedGroup>>>;

/// A client-side group that records which exchange completed. quinn does not
/// expose the negotiated group, so the HTTP/3 cases observe it here. Only the
/// methods a client calls are forwarded.
#[derive(Debug)]
struct RecordingGroup {
    inner: &'static dyn SupportedKxGroup,
    completed: Completed,
}

impl SupportedKxGroup for RecordingGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(RecordingExchange {
            inner: self.inner.start()?,
            completed: self.completed.clone(),
        }))
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

struct RecordingExchange {
    inner: Box<dyn ActiveKeyExchange>,
    completed: Completed,
}

impl ActiveKeyExchange for RecordingExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let Self { inner, completed } = *self;
        completed.lock().unwrap().push(inner.group());
        inner.complete(peer_pub_key)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        let Self { inner, completed } = *self;
        let component = inner
            .hybrid_component()
            .map(|(group, _)| group)
            .expect("rustls calls this only for a hybrid group");
        completed.lock().unwrap().push(component);
        inner.complete_hybrid_component(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

/// A gateway configured with `FERRUM_TLS_KEY_EXCHANGE_GROUPS=<groups>`, before
/// a listener is started from it.
struct Gateway {
    ca: TestCa,
    policy: TlsPolicy,
    tls_config: Arc<rustls::ServerConfig>,
    state: ProxyState,
}

impl Gateway {
    fn new(groups: Option<&str>) -> Self {
        let _ = crate::ring_provider::provider().install_default();
        let env = EnvConfig {
            tls_curves: groups.map(str::to_string),
            enable_http3: true,
            pool_warmup_enabled: false,
            shutdown_drain_seconds: 0,
            accept_threads: 1,
            ..EnvConfig::default()
        };
        let policy = TlsPolicy::from_env_config(&env).expect("TLS policy");

        let ca = TestCa::new("hybrid-key-exchange").expect("test CA");
        let (cert_pem, key_pem) = ca.valid().expect("leaf certificate");
        let dir = tempfile::TempDir::new().expect("temp dir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert_pem).expect("write certificate");
        std::fs::write(&key_path, key_pem).expect("write key");
        let tls_config = load_tls_config_with_client_auth(
            cert_path.to_str().expect("UTF-8 path"),
            key_path.to_str().expect("UTF-8 path"),
            None,
            false,
            &policy,
            30,
            30,
            &[],
        )
        .expect("frontend TLS configuration");

        let (state, _handles) = ProxyState::new(
            GatewayConfig::default(),
            DnsCache::new(DnsConfig::default()),
            env,
            Some(policy.clone()),
            None,
        )
        .expect("proxy state");
        Self {
            ca,
            policy,
            tls_config,
            state,
        }
    }

    /// A TLS 1.3 client that trusts this gateway and offers `groups`.
    fn client(&self, groups: Vec<&'static dyn SupportedKxGroup>) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(self.ca.cert_pem.as_bytes()) {
            roots.add(cert.expect("CA certificate")).expect("add CA");
        }
        let provider = CryptoProvider {
            kx_groups: groups,
            ..crate::ring_provider::provider()
        };
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}

struct Listener {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<Result<(), anyhow::Error>>,
}

impl Listener {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        tokio::time::timeout(TIMEOUT, self.task)
            .await
            .expect("the listener did not exit")
            .expect("the listener task panicked")
            .expect("the listener failed");
    }
}

async fn start_https(gateway: &Gateway) -> Listener {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind HTTPS listener");
    let addr = listener.local_addr().expect("listener address");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(start_proxy_listener_with_bound_listener(
        listener,
        gateway.state.clone(),
        shutdown_rx,
        Some(gateway.tls_config.clone()),
    ));
    Listener {
        addr,
        shutdown_tx,
        task,
    }
}

/// One HTTPS request to the gateway; returns the negotiated group. The gateway
/// has no routes, so a served request is a 404.
async fn https_group(gateway: &Gateway, addr: SocketAddr, groups: &[NamedGroup]) -> NamedGroup {
    let client = gateway.client(groups.iter().map(|name| client_group(*name)).collect());
    let exchange = async {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let mut tls = TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("localhost").expect("name"), stream)
            .await
            .expect("TLS handshake");
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let mut status = [0u8; 12];
        tls.read_exact(&mut status).await.expect("read status");
        assert_eq!(&status, b"HTTP/1.1 404");
        group
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .expect("the HTTPS exchange timed out")
}

async fn start_http3(gateway: &Gateway) -> Listener {
    let port = reserve_udp_port()
        .await
        .expect("reserve UDP port")
        .drop_and_take_port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let state = gateway.state.clone();
    let tls_config = gateway.tls_config.clone();
    let policy = gateway.policy.clone();
    let task = tokio::spawn(async move {
        start_http3_listener_with_signal(
            addr,
            state,
            shutdown_rx,
            tls_config,
            Http3ServerConfig {
                initial_mtu: MIN_QUIC_PACKET,
                ..Http3ServerConfig::default()
            },
            &policy,
            Http3ListenerOptions {
                started_tx: Some(started_tx),
                ..Http3ListenerOptions::default()
            },
        )
        .await
    });
    tokio::time::timeout(TIMEOUT, started_rx)
        .await
        .expect("the HTTP/3 listener did not start")
        .expect("the HTTP/3 listener exited before starting");
    Listener {
        addr,
        shutdown_tx,
        task,
    }
}

/// One HTTP/3 request to the gateway; returns every key exchange the client
/// completed for it.
async fn http3_groups(
    gateway: &Gateway,
    addr: SocketAddr,
    groups: &[NamedGroup],
) -> Vec<NamedGroup> {
    let completed = Completed::default();
    let mut tls = gateway.client(
        groups
            .iter()
            .map(|name| {
                let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(RecordingGroup {
                    inner: client_group(*name),
                    completed: completed.clone(),
                }));
                group
            })
            .collect(),
    );
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC client");
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(MIN_QUIC_PACKET);
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));

    let socket = std::net::UdpSocket::bind_test(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind client socket");
    socket.set_nonblocking(true).expect("nonblocking socket");
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        quinn::default_runtime().expect("tokio runtime"),
    )
    .expect("client endpoint");

    let exchange = async {
        let connection = endpoint
            .connect_with(config, addr, "localhost")
            .expect("connect")
            .await
            .expect("QUIC handshake");
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .expect("HTTP/3 client");
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let request = http::Request::get(format!("https://localhost:{}/", addr.port()))
            .body(())
            .expect("request");
        let mut stream = send_request
            .send_request(request)
            .await
            .expect("send request");
        stream.finish().await.expect("finish request");
        let response = stream.recv_response().await.expect("response");
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        driver.abort();
        connection.close(0u32.into(), b"done");
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .expect("the HTTP/3 exchange timed out");
    let recorded = completed.lock().unwrap();
    recorded.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_negotiates_the_hybrid_group_when_it_is_enabled() {
    let gateway = Gateway::new(HYBRID_ENABLED);
    let listener = start_https(&gateway).await;

    assert_eq!(
        https_group(&gateway, listener.addr, HYBRID_FIRST).await,
        HYBRID
    );
    assert_eq!(
        https_group(&gateway, listener.addr, CLASSICAL_ONLY).await,
        CLASSICAL,
        "a client without the hybrid must keep working"
    );
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_stays_classical_by_default() {
    let gateway = Gateway::new(None);
    let listener = start_https(&gateway).await;

    assert_eq!(
        https_group(&gateway, listener.addr, HYBRID_FIRST).await,
        CLASSICAL
    );
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_negotiates_the_hybrid_group_when_it_is_enabled() {
    let gateway = Gateway::new(HYBRID_ENABLED);
    let listener = start_http3(&gateway).await;

    assert_eq!(
        http3_groups(&gateway, listener.addr, HYBRID_FIRST).await,
        [HYBRID]
    );
    assert_eq!(
        http3_groups(&gateway, listener.addr, CLASSICAL_ONLY).await,
        [CLASSICAL],
        "a client without the hybrid must keep working"
    );
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_stays_classical_by_default() {
    let gateway = Gateway::new(None);
    let listener = start_http3(&gateway).await;

    assert_eq!(
        http3_groups(&gateway, listener.addr, HYBRID_FIRST).await,
        [CLASSICAL]
    );
    listener.shutdown().await;
}
