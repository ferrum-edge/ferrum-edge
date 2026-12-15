//! A request-path HTTP/3 failure moves a target onto the TCP bridge only when
//! its TCP side is proven by current evidence.
//!
//! The periodic refresh carries a target's HTTP/2-over-TLS verdict forward
//! when the HTTP/2 probe gets no answer (refused, timeout, DNS), so a blip does
//! not wipe a working classification. Such a carried verdict must not count as
//! a proven TCP fallback: a target that served HTTP/2 earlier and now serves
//! only HTTP/3 would otherwise be moved onto a TCP path that no longer
//! answers, and every request to it would fail until the next refresh.
//!
//! The registry-level rule is pinned without sockets in
//! `tests/unit/gateway_core/backend_capability_commit_tests.rs`; this test
//! drives the real probes.

use std::time::Duration;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityRecord, ProtocolSupport, capability_key_for_proxy_target,
};
use serde_json::json;

use crate::scaffolding::backends::{H3Step, H3TlsConfig, ScriptedH3Backend};
use crate::scaffolding::certs::TestCa;
use crate::scaffolding::reserve_colocated_tcp_udp;

const SUPPORTED: ProtocolSupport = ProtocolSupport::Supported;

/// The target once answered HTTP/2 over TLS (the seeded record says so) and
/// now serves only HTTP/3: its TCP port accepts connections in the kernel but
/// never completes a TLS handshake, so the HTTP/2 probe times out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carried_forward_tcp_verdict_does_not_move_an_h3_only_target_onto_tcp() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = TestCa::new("tcp-fallback-freshness").expect("backend CA");
    let (cert, key) = ca.valid().expect("backend leaf");
    let (tcp, udp) = reserve_colocated_tcp_udp()
        .await
        .expect("co-located TCP/UDP backend port");
    let backend_port = tcp.port;
    // Held for the whole test and never accepted from: the HTTP/2 probe's TCP
    // connect completes in the backlog and its TLS handshake gets no answer.
    let _silent_tcp = tcp.into_listener();
    let _h3_backend = ScriptedH3Backend::builder(udp.into_socket(), H3TlsConfig::new(cert, key))
        .step(H3Step::StallFor(Duration::from_secs(60)))
        .spawn()
        .expect("HTTP/3 backend");

    let mut config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": [{
            "id": "tcp-fallback-freshness",
            "listen_path": "/fresh",
            "backend_scheme": "https",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "backend_connect_timeout_ms": 1000,
            "backend_tls_verify_server_cert": false,
            "pool_http3_connections_per_backend": 1
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": []
    }))
    .expect("config");
    config.normalize_fields();
    let env = EnvConfig {
        tls_no_verify: true,
        pool_warmup_enabled: false,
        ..EnvConfig::default()
    };
    let (state, _health_checks) =
        ProxyState::new(config, DnsCache::new(DnsConfig::default()), env, None, None)
            .expect("proxy state");
    let proxy = state.config.load().proxies[0].clone();

    // An earlier refresh in this process saw both transports working.
    let mut earlier = BackendCapabilityRecord::default();
    earlier.plain_http.h2_tls = SUPPORTED;
    earlier.plain_http.h3 = SUPPORTED;
    earlier.grpc_transport.h2_tls = SUPPORTED;
    state
        .backend_capabilities
        .upsert(capability_key_for_proxy_target(&proxy, None), earlier);

    tokio::time::timeout(
        Duration::from_secs(20),
        state.refresh_backend_capabilities(),
    )
    .await
    .expect("refresh finishes");

    let refreshed = state
        .backend_capabilities
        .get(&proxy, None)
        .expect("refreshed record");
    assert_eq!(
        refreshed.plain_http.h3, SUPPORTED,
        "the HTTP/3 probe answered: {refreshed:?}"
    );
    assert_eq!(
        refreshed.plain_http.h2_tls, SUPPORTED,
        "a timed-out HTTP/2 probe carries the earlier verdict forward: {refreshed:?}"
    );
    assert!(
        refreshed.plain_http.tcp_verdict_unconfirmed,
        "the carried verdict is marked as not re-confirmed: {refreshed:?}"
    );
    assert!(
        !refreshed.plain_http.has_proven_tcp_fallback(),
        "a carried TCP verdict is not a proven fallback"
    );

    // A request-path HTTP/3 stream or protocol error must not move the target
    // onto the TCP bridge.
    state.backend_capabilities.mark_h3_unsupported(&proxy, None);
    let after = state
        .backend_capabilities
        .get(&proxy, None)
        .expect("record after the failure");
    assert_eq!(
        after.plain_http.h3, SUPPORTED,
        "an HTTP/3-only target must stay on HTTP/3 when its TCP verdict is stale: {after:?}"
    );
}
