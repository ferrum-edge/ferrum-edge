//! A TCP, UDP or DTLS proxy has only a plain socket to dial with, so it refuses
//! a selected target that requires another transport, and dials nothing.

use super::*;

use std::any::Any;

use ferrum_edge::proxy::{hbone_pool, mesh_mtls_pool, unix_backend};
use tokio::net::{TcpListener, TcpStream};

use crate::scaffolding::clients::dtls::dtls_client_hello_with_sni;

/// Every tag that gives a target a transport of its own, with a value and the
/// reason that the gateway reports.
const TRANSPORTS: [(&str, &str, &str); 5] = [
    (
        hbone_pool::HBONE_TARGET_TAG,
        "true",
        "HBONE dispatch required for this backend target",
    ),
    (
        mesh_mtls_pool::MESH_MTLS_TARGET_TAG,
        "true",
        "Sidecar mTLS dispatch required for this backend target",
    ),
    (
        mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG,
        "true",
        "cross-cluster mesh transport dispatch required for this backend target",
    ),
    (
        unix_backend::MESH_UNIX_SOCKET_TAG,
        "/run/app.sock",
        "Unix socket dispatch required for this backend target",
    ),
    (
        unix_backend::MESH_UNIX_SOCKET_H2C_TAG,
        "true",
        "Unix socket dispatch required for this backend target",
    ),
];

/// A backend that notices a connection or a datagram and never answers.
enum QuietBackend {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl QuietBackend {
    async fn bind(listen: Listen) -> Self {
        let address = "127.0.0.1:0";
        match listen {
            Listen::Tcp => Self::Tcp(TcpListener::bind_test(address).await.expect("bind")),
            Listen::Udp | Listen::Dtls | Listen::DtlsPassthrough => {
                Self::Udp(UdpSocket::bind_test(address).await.expect("bind"))
            }
        }
    }

    fn target(&self) -> UpstreamTarget {
        let address = match self {
            Self::Tcp(listener) => listener.local_addr(),
            Self::Udp(socket) => socket.local_addr(),
        };
        target("127.0.0.1", address.expect("backend address").port())
    }

    /// Whether the gateway connects or sends a datagram within `wait`.
    async fn is_reached(&self, wait: Duration) -> bool {
        let mut buffer = [0u8; 2048];
        match self {
            Self::Tcp(listener) => tokio::time::timeout(wait, listener.accept()).await.is_ok(),
            Self::Udp(socket) => tokio::time::timeout(wait, socket.recv_from(&mut buffer))
                .await
                .is_ok(),
        }
    }
}

/// Open one session on the route. The client is connected until the returned
/// value is dropped.
async fn arrive(listen: Listen, route: SocketAddr) -> Box<dyn Any> {
    match listen {
        Listen::Tcp => Box::new(TcpStream::connect(route).await.expect("connect")),
        Listen::Udp | Listen::DtlsPassthrough => {
            let first = match listen {
                Listen::DtlsPassthrough => dtls_client_hello_with_sni(SERVER_NAME),
                _ => PING.to_vec(),
            };
            let client = UdpClient::connect(route).await.expect("client");
            client.send_datagram(&first).await.expect("send");
            Box::new(client)
        }
        // The gateway selects a target after the handshake, and may close a
        // refused session before the client is done with it.
        Listen::Dtls => {
            let client = DtlsClient::connect(route).await.ok();
            if let Some(client) = &client {
                let _ = client.send_datagram(PING).await;
            }
            Box::new(client)
        }
    }
}

async fn a_route_dials_only_targets_it_has_a_transport_for(listen: Listen) {
    let _guard = isolated().await;
    let backend = QuietBackend::bind(listen).await;
    let plain = backend.target();
    // One failure that is charged to the target would open this breaker for the
    // rest of the test.
    let breaker = json!({
        "circuit_breaker": { "failure_threshold": 1, "timeout_seconds": 3600 }
    });
    let mut route =
        ListeningRoute::start_with(Configured::Upstream(&[]), listen, 16, breaker, None).await;

    for (tag, value, reason) in TRANSPORTS {
        let mut tagged = plain.clone();
        tagged.tags.insert(tag.to_string(), value.to_string());
        route.discover_targets(vec![tagged]).await;

        let _client = arrive(listen, route.address).await;
        let refused = route.log.next_end().await;
        assert_eq!(
            refused["connection_error"],
            format!(
                "Backend target refused: 127.0.0.1:{} of upstream {ROUTE}: {reason}",
                plain.port
            ),
            "{refused}"
        );
        assert_eq!(
            refused["error_class"], "dispatch_policy_rejected",
            "{refused}"
        );
        assert_eq!(refused["disconnect_cause"], "gateway_policy", "{refused}");
        assert_eq!(refused["disconnect_direction"], "unknown", "{refused}");
        assert!(refused["backend_resolved_ip"].is_null(), "{refused}");
    }
    assert!(
        !backend.is_reached(Duration::from_millis(200)).await,
        "a refused session must not reach the target's address"
    );

    // The same address without a transport of its own.
    route.discover_targets(vec![plain]).await;
    let _client = arrive(listen, route.address).await;
    assert!(
        backend.is_reached(PATIENCE).await,
        "the target must be dialed when a plain socket is enough"
    );
}

#[tokio::test]
async fn a_tcp_route_dials_only_targets_it_has_a_transport_for() {
    a_route_dials_only_targets_it_has_a_transport_for(Listen::Tcp).await;
}

#[tokio::test]
async fn a_udp_route_dials_only_targets_it_has_a_transport_for() {
    a_route_dials_only_targets_it_has_a_transport_for(Listen::Udp).await;
}

#[tokio::test]
async fn a_dtls_route_dials_only_targets_it_has_a_transport_for() {
    a_route_dials_only_targets_it_has_a_transport_for(Listen::Dtls).await;
}

#[tokio::test]
async fn a_dtls_passthrough_route_dials_only_targets_it_has_a_transport_for() {
    a_route_dials_only_targets_it_has_a_transport_for(Listen::DtlsPassthrough).await;
}

#[tokio::test]
async fn an_open_udp_session_ends_when_its_target_needs_another_transport() {
    let _guard = isolated().await;
    let old = NamedBackend::start("old").await;
    let new = NamedBackend::start("new").await;
    let mut route = ListeningRoute::start(Configured::Upstream(&[]), Listen::Udp, 16).await;
    route.discover(&[&old]).await;
    let client = UdpClient::connect(route.address).await.expect("client");
    assert!(ask(&client).await.starts_with("old "));

    let mut tagged = old.target();
    tagged
        .tags
        .insert(hbone_pool::HBONE_TARGET_TAG.to_string(), "true".to_string());
    route.discover_targets(vec![tagged]).await;
    route
        .log
        .expect_ended(&old, "target_transport_changed")
        .await;

    // The client's next session uses the target that is there by then.
    route.discover(&[&new]).await;
    assert!(ask(&client).await.starts_with("new "));
    assert_eq!(route.log.ends_on(&old), 1);
}
