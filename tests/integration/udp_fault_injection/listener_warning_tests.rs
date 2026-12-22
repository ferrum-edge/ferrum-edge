//! A UDP or DTLS listener that turns many sessions away for the same reason keeps one
//! warning per second for that reason. One refused session writes one record, and every
//! refused session still reaches the disconnect hooks.

use crate::scaffolding::port_registry::TestSocket;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use ferrum_edge::_test_support::prepend_proxy_plugin_for_test;
use ferrum_edge::adaptive_buffer::AdaptiveBufferTracker;
use ferrum_edge::circuit_breaker::CircuitBreakerCache;
use ferrum_edge::config::types::{GatewayConfig, Proxy, Upstream};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::modes::mesh::outbound_enforcement::{
    MeshOutboundEnforcement, SharedMeshOutboundEnforcement, empty_slot,
};
use ferrum_edge::overload::OverloadState;
use ferrum_edge::plugin_cache::PluginCache;
use ferrum_edge::plugins::mesh::outbound_registry::OutboundRegistry;
use ferrum_edge::plugins::{Plugin, ProxyProtocol, StreamTransactionSummary, UDP_ONLY_PROTOCOLS};
use ferrum_edge::proxy::udp_proxy::{UdpListenerConfig, UdpProxyMetrics, start_udp_listener};
use ferrum_edge::request_epoch::RequestEpochStore;
use ferrum_edge::time_compat::UtcTimestamp;

use crate::scaffolding::clients::dtls::DtlsClient;
use crate::scaffolding::ports::reserve_udp_port;

const PROXY_ID: &str = "udp-listener-warnings";
const UDP_SESSIONS: usize = 40;
const DTLS_SESSIONS: usize = 12;
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const STARTED_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LISTENER_ATTEMPTS: u32 = 3;

const UDP_BREAKER_OPEN: &str = "UDP session rejected: circuit breaker open";
const UDP_SETUP_FAILED: &str = "UDP session setup or initial forward failed";
const DTLS_BREAKER_OPEN: &str = "DTLS session rejected: circuit breaker open";
const TARGET_REFUSED: &str =
    "Stream proxy cannot provide the transport its selected target requires; nothing was dialed";
const DTLS_NOT_REGISTERED: &str =
    "Mesh REGISTRY_ONLY: rejecting DTLS frontend session to unadmitted destination";

#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl CapturedLogs {
    /// Every captured line that contains `text`.
    fn records(&self, text: &str) -> Vec<String> {
        let captured = self.0.lock().expect("log buffer");
        String::from_utf8_lossy(&captured)
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_string)
            .collect()
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture warnings on this thread. The test runtime has one thread, so this covers the
/// listener and its session tasks too.
fn capture_warnings() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

/// Counts the sessions the listener reported as over. The listener reports a refused
/// session after it logged it.
#[derive(Default)]
struct EndedSessions(AtomicUsize);

#[async_trait]
impl Plugin for EndedSessions {
    fn name(&self) -> &str {
        "test_ended_sessions"
    }

    fn priority(&self) -> u16 {
        0
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        UDP_ONLY_PROTOCOLS
    }

    async fn on_stream_disconnect(&self, _summary: &StreamTransactionSummary) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// The settings that differ between the listeners under test.
#[derive(Default)]
struct ListenerSetup {
    /// Extra fields of the proxy.
    proxy: serde_json::Map<String, serde_json::Value>,
    upstreams: Vec<Upstream>,
    /// Open the proxy's circuit breaker before the listener starts.
    breaker_open: bool,
    /// Enforce a mesh registry that does not contain the backend.
    registry_only: bool,
    /// Certificate and key files of a terminating DTLS frontend.
    frontend_dtls: Option<(String, String)>,
}

struct RunningListener {
    addr: SocketAddr,
    ended: Arc<EndedSessions>,
    shutdown_tx: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningListener {
    /// Wait until `sessions` sessions were reported to the disconnect hooks.
    async fn wait_for_ended_sessions(&self, sessions: usize) {
        let reported = tokio::time::timeout(TEST_TIMEOUT, async {
            while self.ended.0.load(Ordering::Relaxed) < sessions {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            reported.is_ok(),
            "every refused session must be reported; got {} of {sessions}",
            self.ended.0.load(Ordering::Relaxed)
        );
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(TEST_TIMEOUT, self.join).await;
    }
}

fn proxy_for(setup: &ListenerSetup, listen_port: u16) -> Proxy {
    let mut fields = json!({
        "id": PROXY_ID,
        "backend_scheme": "udp",
        "backend_host": "127.0.0.1",
        "backend_port": 9,
        "listen_port": listen_port,
        "frontend_tls": setup.frontend_dtls.is_some(),
    });
    let object = fields.as_object_mut().expect("proxy fields");
    object.extend(setup.proxy.clone());
    let mut proxy: Proxy = serde_json::from_value(fields).expect("proxy fixture");
    proxy.normalize_fields();
    proxy
}

fn open_circuit_breaker(cache: &CircuitBreakerCache, proxy: &Proxy) {
    let config = proxy.circuit_breaker.as_ref().expect("breaker settings");
    let (breaker, _, _) = cache
        .can_execute(&proxy.namespace, &proxy.id, None, config)
        .expect("a closed breaker admits the first request");
    breaker.record_failure(0, true, false);
    assert!(
        cache
            .can_execute(&proxy.namespace, &proxy.id, None, config)
            .is_err(),
        "one connection failure must open this breaker"
    );
}

fn registry_without_the_backend(listen_port: u16) -> SharedMeshOutboundEnforcement {
    let registry = OutboundRegistry::new(&json!({ "registry": ["redis.allowed.io:6379"] }))
        .expect("valid registry");
    let enforcement = MeshOutboundEnforcement::from_registry(
        "udp-listener-warnings".to_string(),
        vec![listen_port],
        registry,
    );
    let slot = empty_slot();
    slot.store(Arc::new(Some(Arc::new(enforcement))));
    slot
}

async fn try_start_listener(setup: &ListenerSetup) -> Option<RunningListener> {
    let listen_port = reserve_udp_port()
        .await
        .expect("reserve frontend UDP port")
        .drop_and_take_port();
    let proxy = proxy_for(setup, listen_port);
    let proxy_namespace = proxy.namespace.clone();
    let circuit_breaker_cache = Arc::new(CircuitBreakerCache::new());
    if setup.breaker_open {
        open_circuit_breaker(&circuit_breaker_cache, &proxy);
    }

    let gateway_config = GatewayConfig {
        version: "1".to_string(),
        proxies: vec![proxy],
        upstreams: setup.upstreams.clone(),
        loaded_at: UtcTimestamp::now(),
        ..Default::default()
    };
    let plugin_cache = PluginCache::new(&gateway_config).expect("plugin cache");
    let ended = Arc::new(EndedSessions::default());
    let ended_plugin: Arc<dyn Plugin> = ended.clone();
    prepend_proxy_plugin_for_test(&plugin_cache, &proxy_namespace, PROXY_ID, ended_plugin)
        .expect("attach the session counter");
    let consumer_index = ferrum_edge::consumer_index::ConsumerIndex::new(&gateway_config.consumers);
    let load_balancer_cache = ferrum_edge::load_balancer::LoadBalancerCache::new(&gateway_config);
    let request_epoch = Arc::new(RequestEpochStore::from_runtime_parts(
        gateway_config,
        &plugin_cache,
        &consumer_index,
        &load_balancer_cache,
    ));

    let started = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = UdpListenerConfig {
        port: listen_port,
        bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        proxy_id: PROXY_ID.to_string(),
        proxy_namespace,
        dns_cache: DnsCache::new(DnsConfig::default()),
        request_epoch,
        health_checker: Arc::new(ferrum_edge::health_check::HealthChecker::new()),
        shutdown: shutdown_rx,
        global_shutdown: None,
        metrics: Arc::new(UdpProxyMetrics::default()),
        frontend_dtls_config: setup.frontend_dtls.as_ref().map(|(cert, key)| {
            ferrum_edge::dtls::build_frontend_dtls_config(cert, key, None, &[], None)
                .expect("frontend DTLS config")
        }),
        dtls_server_tx: None,
        tls_no_verify: false,
        tls_ca_bundle_path: None,
        max_sessions: 1024,
        frontend_tls_handshake_timeout_seconds: 10,
        cleanup_interval_seconds: 10,
        session_shard_amount: 0,
        circuit_breaker_cache,
        crls: Arc::new(Vec::new()),
        backend_tls_reload_epoch: Arc::new(AtomicU64::new(0)),
        tls_policy: None,
        started: started.clone(),
        sni_proxy_ids: None,
        adaptive_buffer: Arc::new(AdaptiveBufferTracker::new(
            true, true, 300, 8192, 262_144, 65_536, 6000,
        )),
        recvmmsg_batch_size: 64,
        overload: Arc::new(OverloadState::new()),
        so_busy_poll_us: 0,
        udp_gso_enabled: false,
        udp_pktinfo_enabled: false,
        mesh_outbound_enforcement: if setup.registry_only {
            registry_without_the_backend(listen_port)
        } else {
            empty_slot()
        },
        node_waypoint_udp_source_scoping: None,
        node_waypoint_udp_owner: false,
        node_waypoint_udp_destinations: None,
        datagram_client_address: None,
    };
    let join = tokio::spawn(async move {
        let _ = start_udp_listener(cfg).await;
    });

    let deadline = Instant::now() + STARTED_TIMEOUT;
    while !started.load(Ordering::Acquire) {
        if join.is_finished() || Instant::now() > deadline {
            let _ = shutdown_tx.send(true);
            join.abort();
            let _ = join.await;
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Some(RunningListener {
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port)),
        ended,
        shutdown_tx,
        join,
    })
}

/// Start the listener, taking a fresh port when another process got the last one first.
async fn start_listener(setup: ListenerSetup) -> RunningListener {
    for _ in 0..MAX_LISTENER_ATTEMPTS {
        if let Some(listener) = try_start_listener(&setup).await {
            return listener;
        }
    }
    panic!("the listener did not start after {MAX_LISTENER_ATTEMPTS} attempts");
}

/// Send one datagram from each of `clients` new client addresses.
async fn send_from_new_clients(gateway: SocketAddr, clients: usize) {
    for _ in 0..clients {
        let client = UdpSocket::bind_test("127.0.0.1:0")
            .await
            .expect("client bind");
        client.send_to(b"ping", gateway).await.expect("send");
    }
}

/// Complete `clients` handshakes, one after another. The gateway may close a refused
/// session before its client is done, so only the gateway side is asserted.
async fn connect_dtls_clients(listener: &RunningListener, clients: usize) {
    for ended in 1..=clients {
        let client = DtlsClient::connect(listener.addr).await;
        listener.wait_for_ended_sessions(ended).await;
        if let Ok(client) = client {
            client.close().await;
        }
    }
}

/// The first event is reported at once, and later ones at most once per second.
fn assert_one_record_per_second(records: &[String], since: Instant) {
    let first = records.first().expect("the first event must be reported");
    assert!(
        first.contains("=1 suppressed=0"),
        "the first record must count one event and withhold none: {first}"
    );
    let limit = since.elapsed().as_secs() as usize + 2;
    assert!(
        records.len() <= limit,
        "expected at most {limit} records, got {}: {records:#?}",
        records.len()
    );
}

fn breaker_settings() -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "circuit_breaker".to_string(),
        json!({ "failure_threshold": 1, "timeout_seconds": 3600 }),
    );
    fields
}

/// A listener whose only target requires HBONE.
fn hbone_target_setup() -> ListenerSetup {
    let mut proxy = serde_json::Map::new();
    proxy.insert("upstream_id".to_string(), json!("meshed"));
    let upstream = serde_json::from_value(json!({
        "id": "meshed",
        "targets": [{ "host": "127.0.0.1", "port": 9, "tags": { "mesh.hbone": "true" } }]
    }))
    .expect("upstream fixture");
    ListenerSetup {
        proxy,
        upstreams: vec![upstream],
        ..Default::default()
    }
}

/// One record per second, which names the proxy and the reason.
fn assert_target_refusals(logs: &CapturedLogs, since: Instant) {
    let records = logs.records(TARGET_REFUSED);
    assert_one_record_per_second(&records, since);
    for named in [PROXY_ID, "127.0.0.1:9", "HBONE dispatch required"] {
        assert!(records[0].contains(named), "{named}: {}", records[0]);
    }
}

fn write_frontend_dtls_material(temp_dir: &tempfile::TempDir) -> (String, String) {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("generate DTLS frontend key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("DTLS frontend cert params")
        .self_signed(&key_pair)
        .expect("self-sign DTLS frontend cert");
    let cert_path = temp_dir.path().join("frontend-cert.pem");
    let key_path = temp_dir.path().join("frontend-key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write DTLS cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write DTLS key");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

#[tokio::test]
async fn an_open_breaker_is_one_udp_record_and_then_one_per_second() {
    let (logs, _guard) = capture_warnings();
    let listener = start_listener(ListenerSetup {
        proxy: breaker_settings(),
        breaker_open: true,
        ..Default::default()
    })
    .await;

    let since = Instant::now();
    send_from_new_clients(listener.addr, 1).await;
    listener.wait_for_ended_sessions(1).await;
    assert_eq!(
        logs.records("circuit breaker open").len(),
        1,
        "one refused session must write one record, whatever its message: {:#?}",
        logs.records("circuit breaker open")
    );

    send_from_new_clients(listener.addr, UDP_SESSIONS - 1).await;
    listener.wait_for_ended_sessions(UDP_SESSIONS).await;
    assert_one_record_per_second(&logs.records(UDP_BREAKER_OPEN), since);
    assert!(
        logs.records(UDP_SETUP_FAILED).is_empty(),
        "an open breaker must not also be reported as a failed setup"
    );

    listener.stop().await;
}

#[tokio::test]
async fn failed_udp_session_setups_share_one_record_per_second() {
    let (logs, _guard) = capture_warnings();
    // The upstream does not exist, so the selection finds no healthy target.
    let mut proxy = serde_json::Map::new();
    proxy.insert("upstream_id".to_string(), json!("no-such-upstream"));
    let listener = start_listener(ListenerSetup {
        proxy,
        ..Default::default()
    })
    .await;

    let since = Instant::now();
    send_from_new_clients(listener.addr, UDP_SESSIONS).await;
    listener.wait_for_ended_sessions(UDP_SESSIONS).await;
    assert_one_record_per_second(&logs.records(UDP_SETUP_FAILED), since);

    listener.stop().await;
}

#[tokio::test]
async fn udp_sessions_to_a_refused_target_share_one_record_per_second() {
    let (logs, _guard) = capture_warnings();
    let listener = start_listener(hbone_target_setup()).await;

    let since = Instant::now();
    send_from_new_clients(listener.addr, UDP_SESSIONS).await;
    listener.wait_for_ended_sessions(UDP_SESSIONS).await;
    assert_target_refusals(&logs, since);
    assert!(
        logs.records(UDP_SETUP_FAILED).is_empty(),
        "a refused target must not also be reported as a failed setup"
    );

    listener.stop().await;
}

#[tokio::test]
async fn dtls_sessions_to_a_refused_target_share_one_record_per_second() {
    let (logs, _guard) = capture_warnings();
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let listener = start_listener(ListenerSetup {
        frontend_dtls: Some(write_frontend_dtls_material(&temp_dir)),
        ..hbone_target_setup()
    })
    .await;

    let since = Instant::now();
    connect_dtls_clients(&listener, DTLS_SESSIONS).await;
    assert_target_refusals(&logs, since);

    listener.stop().await;
}

#[tokio::test]
async fn dtls_sessions_refused_by_an_open_breaker_share_one_record_per_second() {
    let (logs, _guard) = capture_warnings();
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let listener = start_listener(ListenerSetup {
        proxy: breaker_settings(),
        breaker_open: true,
        frontend_dtls: Some(write_frontend_dtls_material(&temp_dir)),
        ..Default::default()
    })
    .await;

    let since = Instant::now();
    connect_dtls_clients(&listener, DTLS_SESSIONS).await;
    assert_one_record_per_second(&logs.records(DTLS_BREAKER_OPEN), since);

    listener.stop().await;
}

#[tokio::test]
async fn dtls_sessions_to_an_unregistered_destination_share_one_record_per_second() {
    let (logs, _guard) = capture_warnings();
    let temp_dir = tempfile::TempDir::new().expect("temp dir");
    let listener = start_listener(ListenerSetup {
        registry_only: true,
        frontend_dtls: Some(write_frontend_dtls_material(&temp_dir)),
        ..Default::default()
    })
    .await;

    let since = Instant::now();
    connect_dtls_clients(&listener, DTLS_SESSIONS).await;
    assert_one_record_per_second(&logs.records(DTLS_NOT_REGISTERED), since);

    listener.stop().await;
}
