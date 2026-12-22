//! Which stream listeners a process opens, and which of them readiness needs.
use super::*;
use ferrum_edge::proxy::stream_listener::StreamListenerReadinessScope;

const VS_L4_PROXY_ID: &str = "istio-vs-l4_tcp__default__db__0-0";

/// A manager with `blocked_id` on a port something else holds and `tcp-ok` on a
/// free one, after its first reconcile. Retries only the released-port race on
/// the free port.
async fn start_beside_a_held_port(
    blocked_id: &str,
) -> (StreamListenerManager, tokio::net::TcpListener, u16) {
    let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked = blocker.local_addr().unwrap().port();
    for _ in 0..20 {
        let open = ephemeral_port().await;
        let manager = create_manager(GatewayConfig {
            proxies: vec![
                create_stream_proxy(blocked_id, BackendScheme::Tcp, blocked),
                create_stream_proxy("tcp-ok", BackendScheme::Tcp, open),
            ],
            ..empty_config()
        });
        manager.reconcile().await;
        let failures = manager.stream_bind_failures();
        assert!(
            failures
                .iter()
                .any(|failure| failure.listen_port == blocked && failure.proxy_id == blocked_id),
            "the held port must be reported: {failures:?}"
        );
        if failures.len() == 1 {
            return (manager, blocker, open);
        }
        manager.shutdown_all().await;
    }
    panic!("no free port for the second listener");
}

/// The listener of a mesh route binds the address recorded for its port, and a
/// dedicated `Sidecar` `ingress[]` bind on the same port wins.
#[tokio::test]
async fn a_mesh_route_listener_binds_the_recorded_address() {
    let loopback: IpAddr = "127.0.0.1".parse().expect("ip");
    let dedicated: IpAddr = "::1".parse().expect("ip");
    let mut mesh = MeshConfig::default();
    mesh.virtual_service_l4_binds.insert(5432, loopback);
    assert_eq!(mesh.stream_bind_override(5432), Some(loopback));
    assert_eq!(mesh.stream_bind_override(5433), None);
    mesh.sidecar_ingress_bind_overrides.insert(5432, dedicated);
    assert_eq!(mesh.stream_bind_override(5432), Some(dedicated));

    let Some(other) = distinct_loopback_bind().await else {
        return;
    };
    let (manager, _config, _port) = start_manager_with_config_arc_on_fresh_tcp_port(|port| {
        let mut mesh = MeshConfig::default();
        mesh.virtual_service_l4_binds.insert(port, other);
        GatewayConfig {
            proxies: vec![create_stream_proxy(
                VS_L4_PROXY_ID,
                BackendScheme::Tcp,
                port,
            )],
            mesh: Some(Box::new(mesh)),
            ..empty_config()
        }
    })
    .await;
    let binds: Vec<IpAddr> = manager
        .active_binds()
        .await
        .into_iter()
        .map(|(_, bind)| bind)
        .collect();
    assert_eq!(binds, vec![other]);
    manager.shutdown_all().await;
}

#[tokio::test]
async fn a_route_for_another_gateway_opens_no_listener() {
    let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = blocker.local_addr().unwrap().port();
    let mut route = create_stream_proxy(VS_L4_PROXY_ID, BackendScheme::Tcp, port);
    route.stream_match = Some(StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            gateways: vec!["consumer/edge".to_string()],
            ..Default::default()
        }],
    });
    let config = GatewayConfig {
        proxies: vec![route],
        ..empty_config()
    };

    // The port is held, so opening it would fail. Only the bound gateway tries.
    for (binding, opens) in [
        (None, false),
        (Some("mesh"), false),
        (Some("consumer/edge"), true),
    ] {
        let config_arc = Arc::new(ArcSwap::from_pointee(config.clone()));
        let manager = create_manager_runtime_bound_to(config_arc, &config, binding).manager;
        let failures = manager.reconcile().await;
        assert_eq!(!failures.is_empty(), opens, "{binding:?}: {failures:?}");
        assert_eq!(manager.is_ready(), !opens, "{binding:?}");
        assert_eq!(manager.has_degraded_listeners(), opens, "{binding:?}");
        // A listener that is deliberately not opened is not waited for.
        assert_eq!(
            manager.wait_until_started(Duration::ZERO).await.is_ok(),
            !opens,
            "{binding:?}"
        );
        manager.shutdown_all().await;
    }
}

#[tokio::test]
async fn readiness_scope_decides_which_failed_listener_withdraws_the_process() {
    use StreamListenerReadinessScope::{Every, ExceptVirtualServiceL4, OnlyPorts};

    for (blocked_id, required_by_data_plane) in [(VS_L4_PROXY_ID, false), ("tcp-raw", true)] {
        let (manager, blocker, open) = start_beside_a_held_port(blocked_id).await;
        let blocked = blocker.local_addr().unwrap().port();
        for (scope, required) in [
            (Every, true),
            (ExceptVirtualServiceL4, required_by_data_plane),
            (OnlyPorts(Default::default()), false),
            (OnlyPorts([open].into()), false),
            (OnlyPorts([open, blocked].into()), true),
        ] {
            manager.set_readiness_scope(scope.clone());
            let case = format!("{blocked_id} under {scope:?}");
            assert_eq!(manager.is_ready(), !required, "{case}");
            assert_eq!(
                manager.listener_failure_is_contained(blocked_id, blocked),
                !required,
                "{case}"
            );
            // Whatever readiness says, the listener is reported and retried.
            assert!(manager.has_degraded_listeners(), "{case}");
            assert_eq!(manager.overload_snapshot().bind_failures_total, 1, "{case}");

            let settled = manager.wait_until_settled(Duration::from_secs(5)).await;
            match settled {
                Ok(()) => assert!(!required, "{case}: a required listener is not serving"),
                Err(error) => {
                    assert!(required, "{case}: {error}");
                    assert!(
                        error.to_string().contains(&format!("\"{blocked}\"")),
                        "{case}: the error names the port: {error}"
                    );
                }
            }
            // The other route serves in every case.
            tokio::net::TcpStream::connect(("127.0.0.1", open))
                .await
                .unwrap_or_else(|error| panic!("{case}: {error}"));
        }
        manager.shutdown_all().await;
        assert!(!manager.is_ready(), "{blocked_id}: a stopped manager");
    }
}

#[tokio::test]
async fn a_contained_listener_starts_once_its_port_is_free() {
    let (manager, blocker, _open) = start_beside_a_held_port(VS_L4_PROXY_ID).await;
    manager.set_readiness_scope(StreamListenerReadinessScope::ExceptVirtualServiceL4);
    assert!(manager.wait_until_started(Duration::ZERO).await.is_err());
    assert!(manager.is_ready());

    drop(blocker);
    manager.reconcile().await;
    manager
        .wait_until_started(Duration::from_secs(5))
        .await
        .expect("the listener opens on the next reconcile after its port is free");
    assert!(manager.is_ready());
    assert!(!manager.has_degraded_listeners());
    manager.shutdown_all().await;
}
