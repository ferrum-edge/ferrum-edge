//! UDP and DTLS proxy sessions follow the live target set of their route.
//!
//! The decision tests move the clock themselves. The listener tests relay real
//! datagrams and read the disconnect summaries that `udp_logging` ships.

// The listener tests of the target refusal share the fixtures below.
mod target_transport_tests;

use super::*;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use ferrum_edge::config::EnvConfig;
use ferrum_edge::http3::connect_udp::SessionEnd;
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::target_presence::{
    DISCOVERY_WITHDRAWAL_GRACE, SessionTarget, SessionTargetEnd, TargetLookups,
};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use crate::scaffolding::clients::dtls::DtlsClient;
use crate::scaffolding::clients::udp::UdpClient;
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::{BIND_DROP_SPAWN_ATTEMPTS, reserve_port, reserve_udp_port};

// ── The decision, on a clock the test moves ───────────────────────────

const GRACE: u64 = DISCOVERY_WITHDRAWAL_GRACE.as_secs();

/// A session on the route `to-discovered`, as a listener's cleanup follows it.
struct OpenSession<'a> {
    state: &'a ProxyState,
    target: SessionTarget,
    opened: Instant,
}

impl<'a> OpenSession<'a> {
    /// Open a session to `127.0.0.1:port` on the route as it is published now.
    fn new(fixture: &'a OpenTunnel, port: u16) -> Self {
        let state = &fixture.gateway.state;
        let config = state.config.load_full();
        let route = config
            .proxies
            .iter()
            .find(|proxy| proxy.id == "to-discovered")
            .expect("route");
        Self {
            state,
            target: SessionTarget::new(&state.request_epoch.load(), route, "127.0.0.1", port),
            opened: Instant::now(),
        }
    }

    /// Run a cleanup pass `second` seconds after the session opened.
    fn tick(&mut self, second: u64) -> Option<SessionTargetEnd> {
        let current = self.state.request_epoch.load();
        self.target.check(
            &mut TargetLookups::new(&current),
            self.opened + Duration::from_secs(second),
        )
    }
}

#[tokio::test]
async fn a_session_ends_after_discovery_leaves_its_target_out_for_the_whole_grace() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    assert_eq!(session.tick(1), None);

    // Absent for almost the whole grace, then back.
    fixture.discover(false).await;
    for second in [10, 11, 10 + GRACE - 1] {
        assert_eq!(session.tick(second), None, "second {second}");
    }
    fixture.discover(true).await;
    assert_eq!(session.tick(10 + GRACE), None);
    assert_eq!(session.tick(10 + 10 * GRACE), None);

    // The next absence starts a new grace, which other answers do not extend.
    let absent = 1_000;
    fixture.discover(false).await;
    assert_eq!(session.tick(absent), None);
    fixture
        .gateway
        .publish_discovered("discovered", vec![vec![closed_target(14)]])
        .await;
    assert_eq!(session.tick(absent + 30), None);
    assert_eq!(session.tick(absent + GRACE - 1), None);
    assert_eq!(
        session.tick(absent + GRACE),
        Some(SessionTargetEnd::TargetWithdrawn)
    );
}

/// Both kinds of session measure one continuous absence, also when the target
/// came back and left again without a check in between.
#[tokio::test]
async fn an_unseen_return_starts_the_grace_again() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut tunnel = fixture.supervisor(false);

    fixture.discover(false).await;
    assert_eq!(session.tick(10), None);
    assert_eq!(tunnel.tick(10), None);
    fixture.discover(true).await;
    fixture.discover(false).await;
    // Neither another answer nor a reload hides the return.
    fixture
        .gateway
        .publish_discovered("discovered", vec![vec![closed_target(14)]])
        .await;
    fixture.reload_unrelated(false).await;

    let again = 10 + GRACE;
    for second in [again, again + GRACE - 1] {
        assert_eq!(session.tick(second), None, "second {second}");
        assert_eq!(tunnel.tick(second), None, "second {second}");
    }
    assert_eq!(
        session.tick(again + GRACE),
        Some(SessionTargetEnd::TargetWithdrawn)
    );
    assert_eq!(
        tunnel.tick(again + GRACE),
        Some(SessionEnd::TargetWithdrawn)
    );
}

/// An upstream-backed route without port overrides ignores its `backend_port`,
/// so an edit of it does not change the pool.
#[tokio::test]
async fn an_unused_backend_port_does_not_shorten_the_grace() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut tunnel = fixture.supervisor(false);

    fixture.discover(false).await;
    assert_eq!(session.tick(1), None);
    assert_eq!(tunnel.tick(1), None);
    fixture.reload_route(|route| {
        route.backend_port += 1;
        true
    });
    assert_eq!(session.tick(GRACE), None);
    assert_eq!(tunnel.tick(GRACE), None);
    assert_eq!(
        session.tick(1 + GRACE),
        Some(SessionTargetEnd::TargetWithdrawn)
    );
    assert_eq!(tunnel.tick(1 + GRACE), Some(SessionEnd::TargetWithdrawn));
}

async fn an_unrelated_reload_does_not_change_the_grace_of_a_session(incremental: bool) {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);

    fixture.reload_unrelated(incremental).await;
    assert_eq!(session.tick(1), None);

    // A reload while the target is absent does not end the session early.
    fixture.discover(false).await;
    assert_eq!(session.tick(2), None);
    fixture.reload_unrelated(incremental).await;
    assert_eq!(session.tick(3), None);
    fixture.discover(true).await;
    assert_eq!(session.tick(4), None);

    // An absence and a reload that the same pass sees.
    fixture.discover(false).await;
    fixture.reload_unrelated(incremental).await;
    let absent = 200;
    assert_eq!(session.tick(absent), None);

    // A reload does not start the grace again either.
    fixture.reload_unrelated(incremental).await;
    assert_eq!(session.tick(absent + GRACE - 1), None);
    assert_eq!(
        session.tick(absent + GRACE),
        Some(SessionTargetEnd::TargetWithdrawn)
    );
}

#[tokio::test]
async fn a_full_unrelated_reload_does_not_change_the_grace_of_a_session() {
    an_unrelated_reload_does_not_change_the_grace_of_a_session(false).await;
}

#[tokio::test]
async fn an_incremental_unrelated_reload_does_not_change_the_grace_of_a_session() {
    an_unrelated_reload_does_not_change_the_grace_of_a_session(true).await;
}

#[tokio::test]
async fn a_configuration_change_that_withdraws_a_session_target_does_not_wait() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;

    // An edit of the route's own upstream that keeps the target.
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut upstream = fixture.gateway.edited("discovered");
    upstream.algorithm = LoadBalancerAlgorithm::LeastConnections;
    fixture.gateway.reload(false, vec![upstream], &[]).await;
    assert_eq!(session.tick(1), None);

    // The route moves to an upstream that does not list the target.
    fixture.reload_route(|route| {
        route.upstream_id = Some("neighbor".to_string());
        true
    });
    assert_eq!(session.tick(2), Some(SessionTargetEnd::RouteWithdrawn));
    fixture.reload_route(|route| {
        route.upstream_id = Some("discovered".to_string());
        true
    });

    // New authored targets replace what discovery found until it answers again.
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut upstream = fixture.gateway.edited("discovered");
    upstream.targets = vec![closed_target(15)];
    fixture.gateway.reload(false, vec![upstream], &[]).await;
    assert_eq!(session.tick(1), Some(SessionTargetEnd::RouteWithdrawn));
    fixture.discover(true).await;

    // The route maps the target to another address.
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    fixture.reload_route(|route| {
        route.dns_override = Some("127.0.0.1".to_string());
        true
    });
    assert_eq!(
        session.tick(1),
        Some(SessionTargetEnd::RouteTargetPinChanged)
    );

    // The route goes away.
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    fixture.reload_route(|_| false);
    assert_eq!(session.tick(1), Some(SessionTargetEnd::RouteWithdrawn));
}

#[tokio::test]
async fn a_session_ends_at_the_next_check_when_its_target_needs_another_transport() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let gateway = &fixture.gateway;
    let plain = closed_target(TUNNELED_PORT);
    let mut tagged = plain.clone();
    tagged.tags.insert(
        ferrum_edge::proxy::hbone_pool::HBONE_TARGET_TAG.to_string(),
        "true".to_string(),
    );

    // Another entry with the same address still accepts a plain socket.
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    for targets in [
        vec![tagged.clone(), plain.clone()],
        vec![plain.clone(), tagged.clone()],
    ] {
        gateway
            .publish_discovered("discovered", vec![targets])
            .await;
        assert_eq!(session.tick(1), None);
    }

    // Still listed, so this is not an absence and there is no grace.
    gateway
        .publish_discovered("discovered", vec![vec![tagged.clone()]])
        .await;
    assert_eq!(
        session.tick(2),
        Some(SessionTargetEnd::TargetTransportChanged)
    );

    // The same change from a reload.
    fixture.discover(true).await;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut upstream = gateway.edited("discovered");
    upstream.targets = vec![tagged];
    gateway.reload(false, vec![upstream], &[]).await;
    assert_eq!(
        session.tick(1),
        Some(SessionTargetEnd::TargetTransportChanged)
    );
}

#[tokio::test]
async fn a_session_without_an_upstream_follows_the_backend_of_its_route() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    fixture.reload_route(|route| {
        route.upstream_id = None;
        route.backend_port = 21;
        true
    });
    let mut session = OpenSession::new(&fixture, 21);

    // An edit that does not concern the backend.
    fixture.reload_route(|route| {
        route.name = Some("renamed".to_string());
        true
    });
    assert_eq!(session.tick(1), None);

    // The same target, now through an upstream that lists it.
    fixture.reload_route(|route| {
        route.upstream_id = Some("neighbor".to_string());
        true
    });
    assert_eq!(session.tick(2), None);
    fixture.reload_route(|route| {
        route.upstream_id = None;
        true
    });
    assert_eq!(session.tick(3), None);

    fixture.reload_route(|route| {
        route.backend_port = 22;
        true
    });
    assert_eq!(session.tick(4), Some(SessionTargetEnd::RouteWithdrawn));

    let mut session = OpenSession::new(&fixture, 22);
    fixture.reload_route(|route| {
        route.backend_host = "127.0.0.2".to_string();
        true
    });
    assert_eq!(session.tick(1), Some(SessionTargetEnd::RouteWithdrawn));
}

#[tokio::test]
async fn an_unavailable_target_keeps_its_sessions() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let gateway = &fixture.gateway;
    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);

    // The session's target is in a lower SRV priority tier than its sibling.
    let ranked = |port: u16, priority: &str| {
        let mut target = closed_target(port);
        target
            .tags
            .insert("ferrum.srv.priority".to_string(), priority.to_string());
        target
    };
    let demoted = ranked(TUNNELED_PORT, "10");
    let preferred = ranked(SIBLING_PORT, "0");
    gateway
        .publish_discovered("discovered", vec![vec![demoted.clone(), preferred.clone()]])
        .await;
    assert_eq!(session.tick(1), None);

    // It is ejected by traffic and marked down by probes.
    let health = &gateway.state.health_checker;
    for _ in 0..2 {
        health.report_response(
            "ferrum",
            "to-discovered",
            "discovered",
            &demoted,
            503,
            false,
            Some(&gateway.passive),
        );
    }
    let mark = ferrum_edge::load_balancer::target_key(&task_key("discovered"), &demoted);
    health.active_unhealthy_targets.insert(mark.clone(), 1);

    // The next publication makes the cleanup look the target up again.
    gateway
        .publish_discovered(
            "discovered",
            vec![vec![demoted, preferred, closed_target(14)]],
        )
        .await;
    assert!(health.active_unhealthy_targets.contains_key(&mark));
    assert!(
        health
            .passive_health
            .get("ferrum|to-discovered")
            .is_some_and(|passive| passive.unhealthy.contains_key("127.0.0.1:12"))
    );
    assert_eq!(session.tick(2), None);
    assert_eq!(session.tick(2 + GRACE), None);
}

#[tokio::test]
async fn a_cleanup_pass_looks_each_target_up_once_and_only_after_a_publication() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    let state = &fixture.gateway.state;
    let mut sessions: Vec<SessionTarget> =
        [TUNNELED_PORT, TUNNELED_PORT, TUNNELED_PORT, SIBLING_PORT]
            .map(|port| OpenSession::new(&fixture, port).target)
            .into();
    let opened = Instant::now();
    let mut pass = |second: u64| {
        let current = state.request_epoch.load();
        let mut lookups = TargetLookups::new(&current);
        let now = opened + Duration::from_secs(second);
        let ended: Vec<Option<SessionTargetEnd>> = sessions
            .iter_mut()
            .map(|session| session.check(&mut lookups, now))
            .collect();
        (lookups.looked_up(), ended)
    };

    assert_eq!(pass(1), (0, vec![None; 4]));
    fixture.discover(false).await;
    assert_eq!(pass(2), (2, vec![None; 4]));
    // Only the running grace is left to check.
    assert_eq!(pass(3), (0, vec![None; 4]));
    let withdrawn = Some(SessionTargetEnd::TargetWithdrawn);
    assert_eq!(
        pass(2 + GRACE),
        (0, vec![withdrawn, withdrawn, withdrawn, None])
    );
}

/// A pass holds the epoch it started with, and may reach a session that was
/// opened after the next one was published.
#[tokio::test]
async fn a_pass_with_an_older_epoch_does_not_judge_a_newer_session() {
    let _guard = isolated().await;
    let fixture = OpenTunnel::new().await;
    fixture.discover(false).await;
    let older = fixture.gateway.state.request_epoch.load();
    fixture.discover(true).await;

    let mut session = OpenSession::new(&fixture, TUNNELED_PORT);
    let mut lookups = TargetLookups::new(&older);
    for second in [1, 1 + GRACE] {
        let now = session.opened + Duration::from_secs(second);
        assert_eq!(session.target.check(&mut lookups, now), None);
    }
    assert_eq!(lookups.looked_up(), 0);
    assert_eq!(session.tick(2 + GRACE), None);
}

#[test]
fn a_session_and_a_connect_udp_tunnel_report_the_same_reasons() {
    for (session, tunnel) in [
        (SessionTargetEnd::RouteWithdrawn, SessionEnd::RouteWithdrawn),
        (
            SessionTargetEnd::TargetWithdrawn,
            SessionEnd::TargetWithdrawn,
        ),
        (
            SessionTargetEnd::RouteTargetPinChanged,
            SessionEnd::RouteTargetPinChanged,
        ),
        (
            SessionTargetEnd::TargetTransportChanged,
            SessionEnd::TargetTransportChanged,
        ),
    ] {
        assert_eq!(session.as_str(), tunnel.as_str());
    }
    assert_eq!(GRACE, TUNNEL_GRACE);
}

// ── Real listeners ────────────────────────────────────────────────────

/// Id of the route, and of its upstream when it has one.
const ROUTE: &str = "datagrams";
/// Longer than any pause between two datagrams of an active test client.
const IDLE_SECONDS: u64 = 5;
/// Long enough for every reply: a route may answer with a bounded multiple.
const PING: &[u8] = &[b'p'; 64];
const PATIENCE: Duration = Duration::from_secs(30);

/// Answers every datagram with its name and the source port it saw, which is
/// the port of the session's backend socket.
struct NamedBackend {
    port: u16,
    received: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for NamedBackend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NamedBackend {
    async fn start(name: &'static str) -> Self {
        Self::answering(Some(name)).await
    }

    /// One that takes datagrams and never answers.
    async fn silent() -> Self {
        Self::answering(None).await
    }

    async fn answering(name: Option<&'static str>) -> Self {
        let socket = UdpSocket::bind_test("127.0.0.1:0")
            .await
            .expect("bind backend");
        let port = socket.local_addr().expect("backend address").port();
        let received = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&received);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((_, peer)) = socket.recv_from(&mut buffer).await {
                count.fetch_add(1, Ordering::SeqCst);
                if let Some(name) = name {
                    let reply = format!("{name} {}", peer.port());
                    let _ = socket.send_to(reply.as_bytes(), peer).await;
                }
            }
        });
        Self {
            port,
            received,
            task,
        }
    }

    fn target(&self) -> UpstreamTarget {
        target("127.0.0.1", self.port)
    }

    /// How many datagrams arrived.
    fn received(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }
}

/// What the listener of the route accepts.
#[derive(Clone, Copy, Debug)]
enum Listen {
    Tcp,
    Udp,
    /// DTLS that the gateway terminates.
    Dtls,
    /// DTLS that the gateway relays without terminating it.
    DtlsPassthrough,
}

/// The name a client of a [`Listen::DtlsPassthrough`] route asks for.
const SERVER_NAME: &str = "backend.test";

impl Listen {
    /// The route's own fields.
    fn fields(self) -> Value {
        match self {
            Self::Tcp => json!({ "backend_scheme": "tcp" }),
            Self::Udp => json!({ "backend_scheme": "udp" }),
            Self::Dtls => json!({ "backend_scheme": "udp", "frontend_tls": true }),
            Self::DtlsPassthrough => {
                json!({ "backend_scheme": "dtls", "passthrough": true, "hosts": [SERVER_NAME] })
            }
        }
    }

    /// A port that was free a moment ago.
    async fn free_port(self) -> u16 {
        match self {
            Self::Tcp => reserve_port()
                .await
                .expect("reserve listen port")
                .drop_and_take_port(),
            Self::Udp | Self::Dtls | Self::DtlsPassthrough => reserve_udp_port()
                .await
                .expect("reserve listen port")
                .drop_and_take_port(),
        }
    }
}

/// What the route is configured with.
enum Configured<'a> {
    /// An upstream with these authored targets. The test can add discovered
    /// ones.
    Upstream(&'a [&'a NamedBackend]),
    /// Only `backend_host` and `backend_port`.
    Backend(&'a NamedBackend),
}

/// The disconnect summaries of the route, in the order the sessions ended.
struct SessionLog {
    collector: UdpSocket,
    ended: Vec<Value>,
}

impl SessionLog {
    fn is_on(ended: &Value, backend: &NamedBackend) -> bool {
        ended["backend_target"] == format!("127.0.0.1:{}", backend.port)
    }

    /// The first summary of a session with `backend`, if it is here within
    /// `wait`.
    async fn end_on(&mut self, backend: &NamedBackend, wait: Duration) -> Option<Value> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut buffer = vec![0u8; 65_535];
        loop {
            if let Some(ended) = self.ended.iter().find(|ended| Self::is_on(ended, backend)) {
                return Some(ended.clone());
            }
            let received =
                tokio::time::timeout_at(deadline, self.collector.recv_from(&mut buffer)).await;
            let (len, _) = received.ok()?.expect("receive summaries");
            let batch: Vec<Value> = serde_json::from_slice(&buffer[..len]).expect("a JSON array");
            self.ended.extend(batch);
        }
    }

    /// Wait for the end of a session whose target a reload took away.
    async fn expect_withdrawn(&mut self, backend: &NamedBackend) {
        self.expect_ended(backend, "route_withdrawn").await;
    }

    /// Wait for the end of a session that the gateway ended for `reason`.
    async fn expect_ended(&mut self, backend: &NamedBackend, reason: &str) {
        let ended = self
            .end_on(backend, PATIENCE)
            .await
            .expect("summary of the ended session");
        assert_eq!(ended["disconnect_cause"], "gateway_policy", "{ended}");
        assert_eq!(
            ended["metadata"]["udp.termination_reason"], reason,
            "{ended}"
        );
        for fault in ["connection_error", "error_class", "disconnect_direction"] {
            assert!(ended[fault].is_null(), "{ended}");
        }
    }

    /// The next summary that arrives, whatever target it names.
    async fn next_end(&mut self) -> Value {
        let mut buffer = vec![0u8; 65_535];
        let received = tokio::time::timeout(PATIENCE, self.collector.recv_from(&mut buffer)).await;
        let (len, _) = received
            .expect("a summary in time")
            .expect("receive summaries");
        let batch: Vec<Value> = serde_json::from_slice(&buffer[..len]).expect("a JSON array");
        let [ended] = &batch[..] else {
            panic!("the collector gets one summary at a time: {batch:?}");
        };
        ended.clone()
    }

    /// How many summaries of sessions with `backend` have arrived.
    fn ends_on(&self, backend: &NamedBackend) -> usize {
        self.ended
            .iter()
            .filter(|ended| Self::is_on(ended, backend))
            .count()
    }
}

struct DtlsIdentity {
    cert_path: String,
    key_path: String,
    _dir: tempfile::TempDir,
}

impl DtlsIdentity {
    fn write() -> Self {
        let _ = crate::ring_provider::provider().install_default();
        let dir = tempfile::TempDir::new().expect("DTLS identity directory");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("DTLS key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("DTLS certificate parameters")
            .self_signed(&key)
            .expect("DTLS certificate");
        let write = |name: &str, pem: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).expect("write DTLS identity");
            path.to_string_lossy().into_owned()
        };
        Self {
            cert_path: write("dtls.crt", cert.pem()),
            key_path: write("dtls.key", key.serialize_pem()),
            _dir: dir,
        }
    }
}

/// A gateway that listens for the route [`ROUTE`] and checks its sessions every
/// second.
struct ListeningRoute {
    gateway: UpstreamEditGateway,
    address: SocketAddr,
    log: SessionLog,
    _identity: Option<DtlsIdentity>,
}

impl ListeningRoute {
    /// The listener holds at most `max_sessions` datagram sessions at a time.
    async fn start(configured: Configured<'_>, listen: Listen, max_sessions: usize) -> Self {
        Self::start_with(configured, listen, max_sessions, json!({}), None).await
    }

    /// A UDP route to `backend` that holds the opening of a session, and then
    /// every datagram of a client, back for `delay`.
    async fn start_delayed(backend: &NamedBackend, delay: Duration) -> Self {
        let delay = json!({
            "id": "delay", "plugin_name": "fault_injection", "scope": "global",
            "config": {
                "delay": { "duration_ms": delay.as_millis() as u64, "percentage": 100.0 }
            }
        });
        let configured = Configured::Backend(backend);
        Self::start_with(configured, Listen::Udp, 16, json!({}), Some(delay)).await
    }

    /// [`Self::start`] with `extra` fields on the route, and with `plugin`.
    async fn start_with(
        configured: Configured<'_>,
        listen: Listen,
        max_sessions: usize,
        extra: Value,
        plugin: Option<Value>,
    ) -> Self {
        let collector = UdpSocket::bind_test("127.0.0.1:0")
            .await
            .expect("bind collector");
        let collector_port = collector.local_addr().expect("collector address").port();
        let identity = matches!(listen, Listen::Dtls).then(DtlsIdentity::write);

        for attempt in 1..=BIND_DROP_SPAWN_ATTEMPTS {
            // The listener binds its own socket, so another process can take
            // the port first. Every attempt uses a new one.
            let port = listen.free_port().await;
            let env = EnvConfig {
                stream_proxy_bind_address: "127.0.0.1".to_string(),
                udp_cleanup_interval_seconds: 1,
                udp_max_sessions: max_sessions,
                dtls_cert_path: identity.as_ref().map(|files| files.cert_path.clone()),
                dtls_key_path: identity.as_ref().map(|files| files.key_path.clone()),
                ..Default::default()
            };
            let gateway = UpstreamEditGateway::start_with(env, |config| {
                let mut route = json!({
                    "id": ROUTE, "listen_port": port,
                    "backend_host": "127.0.0.1", "backend_port": 1,
                    "udp_idle_timeout_seconds": IDLE_SECONDS
                });
                for fields in [listen.fields(), extra.clone()] {
                    let fields = fields.as_object().expect("route fields").clone();
                    route.as_object_mut().expect("route").extend(fields);
                }
                match &configured {
                    Configured::Upstream(backends) => {
                        let discovered = config
                            .upstreams
                            .iter()
                            .find(|upstream| upstream.id == "withdrawn")
                            .expect("an upstream with discovery only");
                        let mut upstream = discovered.clone();
                        upstream.id = ROUTE.to_string();
                        upstream.targets =
                            backends.iter().map(|backend| backend.target()).collect();
                        config.upstreams.push(upstream);
                        route["upstream_id"] = json!(ROUTE);
                    }
                    Configured::Backend(backend) => route["backend_port"] = json!(backend.port),
                }
                config
                    .proxies
                    .push(serde_json::from_value(route).expect("route"));
                config.plugin_configs.push(
                    serde_json::from_value(json!({
                        "id": "session-log", "plugin_name": "udp_logging", "scope": "global",
                        "config": {
                            "host": "127.0.0.1", "port": collector_port,
                            "batch_size": 1, "flush_interval_ms": 100, "max_retries": 0
                        }
                    }))
                    .expect("session log"),
                );
                if let Some(plugin) = &plugin {
                    config
                        .plugin_configs
                        .push(serde_json::from_value(plugin.clone()).expect("plugin"));
                }
            })
            .await;

            let listeners = &gateway.state.stream_listener_manager;
            if let Some(files) = &identity {
                listeners
                    .set_frontend_dtls_cert_key(
                        files.cert_path.clone(),
                        files.key_path.clone(),
                        None,
                        false,
                    )
                    .await;
            }
            let started = match gateway.state.initial_reconcile_stream_listeners().await {
                Ok(()) => listeners.wait_until_started(PATIENCE).await,
                Err(error) => Err(error),
            };
            match started {
                Ok(()) => {
                    return Self {
                        gateway,
                        address: SocketAddr::from(([127, 0, 0, 1], port)),
                        log: SessionLog {
                            collector,
                            ended: Vec::new(),
                        },
                        _identity: identity,
                    };
                }
                Err(error) => {
                    eprintln!("attempt {attempt}: no listener on {port}: {error}");
                    listeners.shutdown_all().await;
                }
            }
        }
        panic!("no listener after {BIND_DROP_SPAWN_ATTEMPTS} attempts");
    }

    /// Reload with `backend` as the route's only configured target.
    async fn point_at(&self, backend: &NamedBackend) {
        let state = &self.gateway.state;
        let mut next = (*state.config.load_full()).clone();
        let route = next
            .proxies
            .iter_mut()
            .find(|proxy| proxy.id == ROUTE)
            .expect("route");
        if route.upstream_id.is_some() {
            let mut upstream = self.gateway.edited(ROUTE);
            upstream.targets = vec![backend.target()];
            self.gateway.reload(false, vec![upstream], &[]).await;
            return;
        }
        route.backend_port = backend.port;
        route.updated_at = route
            .updated_at
            .checked_add(::time::SignedDuration::seconds(1))
            .unwrap();
        assert_eq!(
            state.update_config(next),
            ferrum_edge::proxy::ConfigApplyOutcome::Applied
        );
    }

    /// Reload without the route, and wait until its port is free.
    async fn remove(&self) {
        let state = &self.gateway.state;
        let mut next = (*state.config.load_full()).clone();
        next.proxies.retain(|proxy| proxy.id != ROUTE);
        assert_eq!(
            state.update_config(next),
            ferrum_edge::proxy::ConfigApplyOutcome::Applied
        );
        let deadline = Instant::now() + PATIENCE;
        while let Err(error) = UdpSocket::bind_test(self.address).await {
            assert!(
                Instant::now() < deadline,
                "the port is still bound: {error}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Publish a discovery answer that lists exactly `backends`.
    async fn discover(&self, backends: &[&NamedBackend]) {
        self.discover_targets(backends.iter().map(|backend| backend.target()).collect())
            .await;
    }

    /// Publish a discovery answer with these targets.
    async fn discover_targets(&self, targets: Vec<UpstreamTarget>) {
        self.gateway.publish_discovered(ROUTE, vec![targets]).await;
    }
}

/// The next answer from the route. A datagram that meets the end of a session
/// is lost, so the client asks again.
async fn ask(client: &UdpClient) -> String {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        client.send_datagram(PING).await.expect("send");
        let answer = client
            .recv_datagram_with_timeout(Duration::from_millis(250))
            .await;
        if let Ok(answer) = answer {
            return String::from_utf8(answer).expect("a backend's answer");
        }
    }
    panic!("the route does not answer");
}

async fn a_configuration_change_moves_an_open_session(with_upstream: bool) {
    let _guard = isolated().await;
    let old = NamedBackend::start("old").await;
    let new = NamedBackend::start("new").await;
    let authored = [&old];
    let configured = if with_upstream {
        Configured::Upstream(&authored)
    } else {
        Configured::Backend(&old)
    };
    // One session at a time: the client's next one needs the slot of the one
    // that ended.
    let mut route = ListeningRoute::start(configured, Listen::Udp, 1).await;
    let client = UdpClient::connect(route.address).await.expect("client");
    assert!(ask(&client).await.starts_with("old "));

    // The client never pauses, so its session is never idle.
    route.point_at(&new).await;
    let deadline = Instant::now() + PATIENCE;
    while !ask(&client).await.starts_with("new ") {
        assert!(
            Instant::now() < deadline,
            "the session outlived its target's removal"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    route.log.expect_withdrawn(&old).await;

    // The next session ends as usual, and the first one was reported once.
    let ended = route
        .log
        .end_on(&new, PATIENCE)
        .await
        .expect("summary of the next session");
    assert_eq!(ended["disconnect_cause"], "idle_timeout", "{ended}");
    assert!(
        ended["metadata"]["udp.termination_reason"].is_null(),
        "{ended}"
    );
    assert_eq!(route.log.ends_on(&old), 1);
}

#[tokio::test]
async fn removing_a_target_from_the_upstream_moves_an_open_udp_session() {
    a_configuration_change_moves_an_open_session(true).await;
}

#[tokio::test]
async fn changing_the_backend_of_a_route_moves_an_open_udp_session() {
    a_configuration_change_moves_an_open_session(false).await;
}

/// Datagrams that arrive while a session opens wait for it. They must not
/// follow the session to its old backend once that has ended, and the client's
/// next datagram must not wait behind them.
#[tokio::test]
async fn datagrams_retained_for_a_session_do_not_outlive_its_target() {
    let _guard = isolated().await;
    let old = NamedBackend::start("old").await;
    let new = NamedBackend::start("new").await;
    // Long enough that a check of the sessions, one every second, ends the
    // session while its second datagram is still held back.
    let mut route = ListeningRoute::start_delayed(&old, Duration::from_secs(4)).await;
    let client = UdpClient::connect(route.address).await.expect("client");
    for _ in 0..4 {
        client.send_datagram(PING).await.expect("send");
    }
    let answer = client
        .recv_datagram_with_timeout(PATIENCE)
        .await
        .expect("the answer to the first datagram");
    assert!(answer.starts_with(b"old "));

    route.point_at(&new).await;
    route.log.expect_withdrawn(&old).await;
    client.send_datagram(PING).await.expect("send");
    let answer = client
        .recv_datagram_with_timeout(PATIENCE)
        .await
        .expect("the answer to the next datagram");
    assert!(answer.starts_with(b"new "), "the old session took it");
    assert_eq!(old.received(), 1, "a retained datagram reached it");
}

/// A session that is still being opened ends with its listener.
#[tokio::test]
async fn a_stopped_listener_abandons_the_sessions_it_is_opening() {
    let _guard = isolated().await;
    let backend = NamedBackend::start("backend").await;
    let route = ListeningRoute::start_delayed(&backend, Duration::from_secs(60)).await;
    let client = UdpClient::connect(route.address).await.expect("client");
    for _ in 0..2 {
        client.send_datagram(PING).await.expect("send");
    }
    // Let the listener take the datagrams off its socket.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The port is free long before the delay is over.
    route.remove().await;
    assert_eq!(backend.received(), 0);
}

/// That also holds while the gateway waits for the backend's handshake. The
/// backend did not fail, so its latency score does not change.
#[tokio::test]
async fn a_stopped_listener_abandons_its_backend_handshakes_and_blames_nobody() {
    let _guard = isolated().await;
    for listen in [Listen::Udp, Listen::Dtls] {
        let backend = NamedBackend::silent().await;
        // Much longer than this test waits.
        let handshake = json!({
            "backend_scheme": "dtls",
            "backend_tls_verify_server_cert": false,
            "backend_connect_timeout_ms": 60_000
        });
        let configured = Configured::Upstream(&[&backend]);
        let route = ListeningRoute::start_with(configured, listen, 16, handshake, None).await;
        let balancer = route.gateway.balancer(ROUTE);
        let target = balancer
            .target_runtime_state(&backend.target())
            .expect("the route's target");

        let client = UdpClient::connect(route.address).await.expect("client");
        let _dtls_client = match listen {
            Listen::Dtls => Some(DtlsClient::connect(route.address).await.expect("handshake")),
            _ => {
                client.send_datagram(PING).await.expect("send");
                None
            }
        };
        let deadline = Instant::now() + PATIENCE;
        while backend.received() == 0 {
            assert!(Instant::now() < deadline, "{listen:?}: no handshake");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(target.active_connections(), 1, "{listen:?}");

        route.remove().await;
        let deadline = Instant::now() + PATIENCE;
        while target.active_connections() != 0 {
            assert!(Instant::now() < deadline, "{listen:?}: the setup goes on");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(target.latency_sample_count(), 0, "{listen:?}");
    }
}

#[tokio::test]
async fn a_brief_discovery_absence_keeps_an_open_udp_session() {
    let _guard = isolated().await;
    let old = NamedBackend::start("old").await;
    let new = NamedBackend::start("new").await;
    let mut route = ListeningRoute::start(Configured::Upstream(&[]), Listen::Udp, 16).await;
    route.discover(&[&old]).await;
    let client = UdpClient::connect(route.address).await.expect("client");
    let first = ask(&client).await;
    assert!(first.starts_with("old "), "{first}");

    // A session that opens while the target is absent uses another one.
    route.discover(&[&new]).await;
    let other = UdpClient::connect(route.address)
        .await
        .expect("other client");
    assert!(ask(&other).await.starts_with("new "));

    // The cleanup pass that ends the other client's idle session came after the
    // target left the pool, and it did not end this one: every answer comes
    // through the same backend socket.
    let deadline = Instant::now() + PATIENCE;
    while route
        .log
        .end_on(&new, Duration::from_millis(100))
        .await
        .is_none()
    {
        assert!(Instant::now() < deadline, "the idle session did not end");
        assert_eq!(ask(&client).await, first);
    }

    route.discover(&[&old, &new]).await;
    assert_eq!(ask(&client).await, first);
    assert_eq!(route.log.ends_on(&old), 0);
}

#[tokio::test]
async fn removing_a_target_ends_a_dtls_session_and_the_next_one_uses_a_current_target() {
    async fn ask_over_dtls(client: &DtlsClient) -> String {
        client.send_datagram(PING).await.expect("send");
        let answer = client
            .recv_datagram_with_timeout(PATIENCE)
            .await
            .expect("an answer");
        String::from_utf8(answer).expect("a backend's answer")
    }

    let _guard = isolated().await;
    let old = NamedBackend::start("old").await;
    let new = NamedBackend::start("new").await;
    let mut route = ListeningRoute::start(Configured::Upstream(&[&old]), Listen::Dtls, 16).await;
    let client = DtlsClient::connect(route.address).await.expect("handshake");
    assert!(ask_over_dtls(&client).await.starts_with("old "));

    route.point_at(&new).await;
    route.log.expect_withdrawn(&old).await;

    let next = DtlsClient::connect(route.address)
        .await
        .expect("next handshake");
    assert!(ask_over_dtls(&next).await.starts_with("new "));
    next.close().await;
    route
        .log
        .end_on(&new, PATIENCE)
        .await
        .expect("summary of the next session");
    assert_eq!(route.log.ends_on(&old), 1);
}
