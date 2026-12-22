//! Tests for pool key construction in `ConnectionPool` and `Http2ConnectionPool`.
//!
//! Pool keys determine whether two proxies can share a pooled connection.
//! Getting the key wrong causes either pool poisoning (missing a field) or
//! unnecessary fragmentation (including a field that doesn't affect identity).
//! These tests verify the key format, delimiter safety, and field inclusion.

use ferrum_edge::config::PoolConfig;
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, BackendTlsConfig, DispatchKind, GatewayConfig, LoadBalancerAlgorithm,
    Proxy, ResolvedPortOverride, ResponseBodyMode, Upstream, UpstreamTarget,
};
use ferrum_edge::connection_pool::ConnectionPool;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::http3::client::Http3ConnectionPool;
use ferrum_edge::proxy::backend_capabilities::{
    BackendCapabilityProbeTarget, capability_key, capability_key_for_proxy_target,
};
use ferrum_edge::proxy::grpc_proxy::GrpcConnectionPool;
use ferrum_edge::proxy::http2_pool::Http2ConnectionPool;
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::tls::backend::{
    BackendTlsConfigCache, SvidGenerationMatcher, pool_key_host_port_prefix,
};
use ferrum_edge::tls::source::SYSTEM_TRUST_ROOTS_SOURCE;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Once};
use std::time::Duration;

/// Build a minimal `Proxy` with sensible defaults for pool key testing.
fn minimal_proxy() -> Proxy {
    let now = UtcTimestamp::now();
    Proxy {
        labels: Default::default(),
        id: "test-proxy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        hosts: vec![],
        listen_path: Some("/test".to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "backend.example.com".to_string(),
        backend_port: 8080,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: 30000,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: BackendTlsConfig::default_verify(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: AuthMode::Single,
        plugins: vec![],
        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        pool_http1_max_pending_requests: None,
        upstream_id: None,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: ResponseBodyMode::default(),
        listen_port: None,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        tcp_idle_timeout_seconds: Some(300),
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters: false,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        created_at: now,
        updated_at: now,
        pending_limit_scope: None,
    }
}

/// Build a `ConnectionPool` with default config for testing pool key generation.
/// Requires a tokio runtime because `ConnectionPool::new` spawns a cleanup task.
fn pool_with_defaults() -> ConnectionPool {
    let dns = DnsCache::new(DnsConfig::default());
    let env_config = ferrum_edge::config::EnvConfig::default();
    ConnectionPool::new(
        PoolConfig::default(),
        env_config,
        dns,
        None,
        Arc::new(Vec::new()),
    )
}

/// Build a `ConnectionPool` with custom global mTLS/TLS settings.
fn pool_with_global_tls(
    cert: Option<&str>,
    key: Option<&str>,
    ca: Option<&str>,
    no_verify: bool,
) -> ConnectionPool {
    let env_config = ferrum_edge::config::EnvConfig {
        backend_tls_client_cert_path: cert.map(|s| s.to_string()),
        backend_tls_client_key_path: key.map(|s| s.to_string()),
        tls_ca_bundle_path: ca.map(|s| s.to_string()),
        tls_no_verify: no_verify,
        ..Default::default()
    };
    let dns = DnsCache::new(DnsConfig::default());
    ConnectionPool::new(
        PoolConfig::default(),
        env_config,
        dns,
        None,
        Arc::new(Vec::new()),
    )
}

fn pool_with_workload_svid_generation(generation: Arc<AtomicU64>) -> ConnectionPool {
    let env_config = ferrum_edge::config::EnvConfig {
        gateway_svid_cert_path: Some("/var/run/ferrum/svid.pem".to_string()),
        gateway_svid_key_path: Some("/var/run/ferrum/svid.key".to_string()),
        ..Default::default()
    };
    let dns = DnsCache::new(DnsConfig::default());
    ConnectionPool::new_with_svid_generation(
        PoolConfig::default(),
        env_config,
        dns,
        None,
        Arc::new(Vec::new()),
        generation,
    )
}

fn runtime_pool_keys(pool: &ConnectionPool, proxy: &Proxy) -> Vec<(&'static str, String)> {
    vec![
        ("ConnectionPool", pool.pool_key_for_warmup(proxy)),
        ("H2 pool", Http2ConnectionPool::pool_key_for_warmup(proxy)),
        ("gRPC pool", GrpcConnectionPool::pool_key_for_warmup(proxy)),
        ("H3 pool", Http3ConnectionPool::pool_key(proxy, 0)),
    ]
}

fn pool_family_keys(pool: &ConnectionPool, proxy: &Proxy) -> Vec<(&'static str, String)> {
    let mut keys = runtime_pool_keys(pool, proxy);
    keys.push(("capabilities", capability_key(proxy)));
    keys
}

// ---------------------------------------------------------------------------
// ConnectionPool pool key tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connection_pool_key_direct_backend_format() {
    let pool = pool_with_defaults();
    let proxy = minimal_proxy();
    let key = pool.pool_key_for_warmup(&proxy);
    // Direct backend:
    // d=host:port|protocol|h1?|dns|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N|rcfg=…
    assert!(
        key.starts_with("d=backend.example.com:8080|"),
        "key should start with d= prefix: {key}"
    );
    // BackendScheme::Http = 0
    assert!(key.contains("|0|"), "key should contain protocol 0: {key}");
    // No DNS override, no subset, no CA, no mTLS, no SNI, no SAN digest, verify=true (1)
    assert!(
        key.contains("||||||||1|svidg=static|rcfg="),
        "key should carry empty dns/subset/ca/mtls/sni/sans, verify=1, SVID generation, and rcfg: {key}"
    );
    // Defaults (issue #5464): adaptive window off → the fixed 8 MiB stream /
    // 32 MiB connection windows are part of the client behavior.
    assert!(
        key.ends_with("|rcfg=i90;ka60;h2=1;h2i30;h2t45;aw0;sw8388608;cw33554432;mf1048576"),
        "default client-behavior suffix mismatch: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_uses_numeric_generation_only_for_workload_svid() {
    let generation = Arc::new(AtomicU64::new(7));
    let pool = pool_with_workload_svid_generation(generation);
    let mut svid_proxy = minimal_proxy();
    svid_proxy.resolved_tls.client_cert_path = Some("/var/run/ferrum/svid.pem".to_string());
    svid_proxy.resolved_tls.client_key_path = Some("/var/run/ferrum/svid.key".to_string());
    let svid_key = pool.pool_key_for_warmup(&svid_proxy);
    assert!(
        svid_key.contains("|svidg=7|rcfg="),
        "workload SVID client cert should partition by numeric generation: {svid_key}"
    );
    assert!(SvidGenerationMatcher::new(7).matches(&svid_key));
    assert!(!SvidGenerationMatcher::new(70).matches(&svid_key));

    let mut static_proxy = minimal_proxy();
    static_proxy.resolved_tls.client_cert_path = Some("/operator/client.pem".to_string());
    static_proxy.resolved_tls.client_key_path = Some("/operator/client.key".to_string());
    let static_key = pool.pool_key_for_warmup(&static_proxy);
    assert!(
        static_key.contains("|svidg=static|rcfg="),
        "operator-supplied client cert should not partition on SVID rotation: {static_key}"
    );
    assert!(!SvidGenerationMatcher::new(7).matches(&static_key));
}

#[test]
fn svid_drain_matches_complete_generation_fields_across_pool_key_layouts() {
    let matcher = SvidGenerationMatcher::new(7);
    for key in [
        "backend|svidg=7",
        "backend|svidg=7#3",
        "backend|svidg=7|rcfg=i3600;aw1",
        "backend|svidg=7|future=field#3",
    ] {
        assert!(matcher.matches(key), "must drain {key}");
    }
    for key in [
        "backend|svidg=70|rcfg=i3600",
        "backend|svidg=70#3",
        "backend|svidg=70",
        "backend|svidg=static|rcfg=i3600",
        "backend|svidg=7x|rcfg=i3600",
        "backend|svidg=07|rcfg=i3600",
        "backend|svidg=|rcfg=i3600",
        "backend|svidg=7|other|svidg=8|rcfg=i3600",
        "backend%7Csvidg=7|rcfg=i3600",
        "backend",
    ] {
        assert!(!matcher.matches(key), "must retain {key}");
    }
    let maximum = SvidGenerationMatcher::new(u64::MAX);
    assert!(maximum.matches("backend|svidg=18446744073709551615|rcfg=i3600"));
    assert!(!maximum.matches("backend|svidg=184467440737095516150|rcfg=i3600"));
}

#[tokio::test]
async fn connection_pool_key_upstream_id_prefix() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.upstream_id = Some("my-upstream".to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.starts_with("u=my-upstream|"),
        "upstream-backed proxy should use u= prefix: {key}"
    );
    // Should NOT contain backend_host:port
    assert!(
        !key.contains("backend.example.com"),
        "upstream key should not contain backend_host"
    );
}

#[tokio::test]
async fn connection_pool_key_with_dns_override() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.dns_override = Some("10.0.0.1".to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|10.0.0.1|"),
        "key should contain DNS override: {key}"
    );
}

#[tokio::test]
async fn connection_pool_upstream_dns_override_identity_is_proxy_scoped_not_target_scoped() {
    // Issue #2414 pool-identity contract:
    // - upstream-keyed reqwest clients are shared across LB targets (no target
    //   hostname in the key), so a hostname-specific resolve() hint would freeze
    //   one target's mapping onto siblings;
    // - dns_override remains in the key so two proxies with different overrides
    //   never share a client;
    // - the dial override itself is installed hostname-independently on
    //   DnsCacheResolver (covered in dns_tests).
    let pool = pool_with_defaults();

    let mut template = minimal_proxy();
    template.upstream_id = Some("shared-upstream".to_string());
    template.backend_host = "route-template.internal".to_string();
    template.dns_override = Some("192.0.2.10".to_string());

    let mut other_template_host = template.clone();
    other_template_host.backend_host = "other-template.internal".to_string();

    let mut other_override = template.clone();
    other_override.dns_override = Some("192.0.2.11".to_string());

    let k1 = pool.pool_key_for_warmup(&template);
    let k2 = pool.pool_key_for_warmup(&other_template_host);
    let k3 = pool.pool_key_for_warmup(&other_override);

    assert_eq!(
        k1, k2,
        "upstream + dns_override identity must not include backend_host/target hostname: {k1} vs {k2}"
    );
    assert!(
        !k1.contains("route-template.internal") && !k1.contains("other-template.internal"),
        "upstream key must not embed template host: {k1}"
    );
    assert_ne!(
        k1, k3,
        "distinct dns_override values must partition shared upstream clients"
    );
    assert!(
        k1.contains("|192.0.2.10|") && k3.contains("|192.0.2.11|"),
        "keys must carry their proxy dns_override: {k1} / {k3}"
    );
}

/// codex round-1 Finding 1: a `DO_NOT_UPGRADE` (force-H1) proxy builds a
/// reqwest client with ALPN restricted to `http/1.1`, which is a different,
/// protocol-incompatible client from the default (h2-capable) one — so it must
/// get a DISTINCT reqwest pool key (an `h1` discriminator), or the two would
/// share a connection and `DO_NOT_UPGRADE` would not actually force H1 on a
/// TLS backend.
#[tokio::test]
async fn connection_pool_key_force_http1_discriminator() {
    use ferrum_edge::config::types::H2UpgradePolicy;
    let pool = pool_with_defaults();

    let default_proxy = minimal_proxy();
    let default_key = pool.pool_key_for_warmup(&default_proxy);

    let mut force_h1_proxy = minimal_proxy();
    force_h1_proxy.h2_upgrade_policy = Some(H2UpgradePolicy::DoNotUpgrade);
    let force_h1_key = pool.pool_key_for_warmup(&force_h1_proxy);

    assert_ne!(
        default_key, force_h1_key,
        "DO_NOT_UPGRADE (force-H1) must NOT share a reqwest pool key with the \
         default h2-capable client: default={default_key} force_h1={force_h1_key}"
    );
    assert!(
        force_h1_key.contains("|h1|"),
        "force-H1 key must carry the h1 ALPN discriminator: {force_h1_key}"
    );
    assert!(
        !default_key.contains("|h1|"),
        "default key must NOT carry the h1 discriminator: {default_key}"
    );

    let mut default_https_proxy = minimal_proxy();
    default_https_proxy.backend_scheme = Some(BackendScheme::Https);
    default_https_proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    default_https_proxy.backend_port = 443;
    let default_https_key = pool.pool_key_for_warmup(&default_https_proxy);

    let mut disabled_h2_proxy = default_https_proxy.clone();
    disabled_h2_proxy.pool_enable_http2 = Some(false);
    let disabled_h2_key = pool.pool_key_for_warmup(&disabled_h2_proxy);
    assert_ne!(
        default_https_key, disabled_h2_key,
        "pool_enable_http2=false on a TLS backend must not share the default \
         h2-capable reqwest key: default={default_https_key} disabled_h2={disabled_h2_key}"
    );
    assert!(
        disabled_h2_key.contains("|h1|"),
        "backend-H2-disabled TLS key must carry the h1 ALPN discriminator: {disabled_h2_key}"
    );

    let mut http_disabled_h2_proxy = minimal_proxy();
    http_disabled_h2_proxy.pool_enable_http2 = Some(false);
    let http_disabled_h2_key = pool.pool_key_for_warmup(&http_disabled_h2_proxy);
    assert_ne!(
        default_key, http_disabled_h2_key,
        "pool_enable_http2=false still changes create_client (skips H2 client knobs) \
         and must partition via rcfg even on plaintext HTTP"
    );
    assert!(
        http_disabled_h2_key.contains("|rcfg=") && http_disabled_h2_key.contains(";h2=0"),
        "plaintext H2-disabled key must carry rcfg h2=0: {http_disabled_h2_key}"
    );
    assert!(
        !http_disabled_h2_key.contains("|h1|"),
        "plaintext HTTP must not use the TLS force-H1 ALPN discriminator: {http_disabled_h2_key}"
    );

    // `Upgrade` and `Default` are probe-driven — they stay h2-capable and must
    // share the default client's key (no fragmentation, no force-H1).
    for probe_driven in [H2UpgradePolicy::Upgrade, H2UpgradePolicy::Default] {
        let mut p = minimal_proxy();
        p.h2_upgrade_policy = Some(probe_driven);
        let k = pool.pool_key_for_warmup(&p);
        assert_eq!(
            k, default_key,
            "{probe_driven:?} must share the default (h2-capable) reqwest key: {k}"
        );
    }
}

#[tokio::test]
async fn connection_pool_key_with_backend_ca_cert() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.backend_tls_server_ca_cert_path = Some("/path/to/ca.pem".to_string());
    proxy.resolved_tls.server_ca_cert_path = Some("/path/to/ca.pem".to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/path/to/ca.pem|"),
        "key should contain CA cert path: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_with_mtls_client_cert() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.backend_tls_client_cert_path = Some("/path/to/client.pem".to_string());
    proxy.resolved_tls.client_cert_path = Some("/path/to/client.pem".to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/path/to/client.pem|"),
        "key should contain mTLS cert path: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_with_backend_tls_sni_and_sans() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
    p1.resolved_tls.san_allow_list = vec!["reviews.mesh.internal".to_string()];
    p1.resolved_tls.recompute_san_digest();
    let mut p2 = p1.clone();
    p2.resolved_tls.sni = Some("ratings.mesh.internal".to_string());

    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "backend TLS SNI must separate generic HTTP pool keys"
    );

    p2.resolved_tls.sni = p1.resolved_tls.sni.clone();
    p2.resolved_tls.san_allow_list = vec!["ratings.mesh.internal".to_string()];
    p2.resolved_tls.recompute_san_digest();
    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "backend TLS SAN allow-list must separate generic HTTP pool keys"
    );
}

#[tokio::test]
async fn connection_pool_key_canonicalizes_backend_tls_san_allow_list() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
    p1.resolved_tls.san_allow_list = vec![
        "ratings.mesh.internal".to_string(),
        "reviews.mesh.internal".to_string(),
        "reviews.mesh.internal".to_string(),
    ];
    p1.resolved_tls.recompute_san_digest();

    let mut p2 = p1.clone();
    p2.resolved_tls.san_allow_list = vec![
        "reviews.mesh.internal".to_string(),
        "ratings.mesh.internal".to_string(),
    ];
    p2.resolved_tls.recompute_san_digest();

    assert_eq!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "backend TLS SAN allow-list order and duplicates must not fragment generic HTTP pools"
    );
}

#[tokio::test]
async fn connection_pool_key_verify_disabled() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.backend_tls_verify_server_cert = false;
    proxy.resolved_tls.verify_server_cert = false;
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|0|svidg=static|rcfg="),
        "key should carry verify=0 when disabled: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_global_no_verify_overrides_proxy() {
    let pool = pool_with_global_tls(None, None, None, true);
    let proxy = minimal_proxy(); // proxy has verify=true
    let key = pool.pool_key_for_warmup(&proxy);
    // Global tls_no_verify=true should force effective verify to false
    assert!(
        key.contains("|0|svidg=static|rcfg="),
        "global no_verify should override proxy verify=true: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_system_roots_ignore_global_no_verify() {
    let pool = pool_with_global_tls(None, None, None, true);
    let mut proxy = minimal_proxy();
    proxy.resolved_tls.server_ca_cert_path = Some(SYSTEM_TRUST_ROOTS_SOURCE.to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|1|svidg=static|rcfg="),
        "system:// must retain effective verification in the inspectable pool key: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_pipe_delimiter_count() {
    let pool = pool_with_defaults();
    let proxy = minimal_proxy();
    let key = pool.pool_key_for_warmup(&proxy);
    let pipe_count = key.chars().filter(|c| *c == '|').count();
    // 13 fields (dest, protocol, force-H1 ALPN discriminator, dns, subset, ca,
    // mtls_cert, mtls_key, sni, san_digest, verify, svid_generation, rcfg) need
    // 12 pipe delimiters.
    assert_eq!(
        pipe_count, 12,
        "13 fields need 12 pipe delimiters, got {pipe_count} in key: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_different_protocols_differ() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Http);
    let mut p2 = minimal_proxy();
    p2.backend_scheme = Some(BackendScheme::Https);
    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "different protocols should produce different keys"
    );
}

#[tokio::test]
async fn connection_pool_key_same_config_same_key() {
    let pool = pool_with_defaults();
    let p1 = minimal_proxy();
    let p2 = minimal_proxy();
    assert_eq!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "identical proxies should produce identical keys"
    );
}

#[tokio::test]
async fn connection_pool_key_global_mtls_fallback() {
    let pool = pool_with_global_tls(
        Some("/global/client.pem"),
        Some("/global/key.pem"),
        None,
        false,
    );
    let proxy = minimal_proxy(); // no per-proxy mTLS
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/global/client.pem|"),
        "should fall back to global mTLS cert: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_per_proxy_mtls_overrides_global() {
    let pool = pool_with_global_tls(
        Some("/global/client.pem"),
        Some("/global/key.pem"),
        None,
        false,
    );
    let mut proxy = minimal_proxy();
    proxy.backend_tls_client_cert_path = Some("/proxy/client.pem".to_string());
    proxy.resolved_tls.client_cert_path = Some("/proxy/client.pem".to_string());
    let key = pool.pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/proxy/client.pem|"),
        "per-proxy cert should override global: {key}"
    );
    assert!(
        !key.contains("/global/client.pem"),
        "global cert should not appear when per-proxy is set"
    );
}

#[tokio::test]
async fn connection_pool_key_ipv6_backend_no_collision() {
    let pool = pool_with_defaults();
    let mut proxy = minimal_proxy();
    proxy.backend_host = "::1".to_string();
    proxy.backend_port = 8080;
    let key = pool.pool_key_for_warmup(&proxy);
    // IPv6 contains colons but delimiter is | so no ambiguity
    assert!(
        key.starts_with("d=::1:8080|"),
        "IPv6 address should be safe with pipe delimiter: {key}"
    );
}

#[tokio::test]
async fn connection_pool_key_different_hosts_differ() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.backend_host = "host-a.example.com".to_string();
    let mut p2 = minimal_proxy();
    p2.backend_host = "host-b.example.com".to_string();
    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "different hosts should produce different keys"
    );
}

#[tokio::test]
async fn connection_pool_key_different_ports_differ() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.backend_port = 8080;
    let mut p2 = minimal_proxy();
    p2.backend_port = 9090;
    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "different ports should produce different keys"
    );
}

#[tokio::test]
async fn connection_pool_key_different_ca_paths_differ() {
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.backend_tls_server_ca_cert_path = Some("/ca/one.pem".to_string());
    p1.resolved_tls.server_ca_cert_path = Some("/ca/one.pem".to_string());
    let mut p2 = minimal_proxy();
    p2.backend_tls_server_ca_cert_path = Some("/ca/two.pem".to_string());
    p2.resolved_tls.server_ca_cert_path = Some("/ca/two.pem".to_string());
    assert_ne!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "different CA paths should produce different keys"
    );
}

#[tokio::test]
async fn connection_pool_key_request_only_policy_does_not_fragment() {
    // Request-only timeouts stay out of the reqwest pool key (applied per
    // request). Client-baked settings are covered by dedicated isolation tests.
    let pool = pool_with_defaults();
    let mut p1 = minimal_proxy();
    p1.backend_connect_timeout_ms = 1000;
    p1.backend_read_timeout_ms = 5_000;
    let mut p2 = minimal_proxy();
    p2.backend_connect_timeout_ms = 30_000;
    p2.backend_read_timeout_ms = 60_000;
    assert_eq!(
        pool.pool_key_for_warmup(&p1),
        pool.pool_key_for_warmup(&p2),
        "request-only connect/read timeouts must not affect the reqwest pool key"
    );
}

#[tokio::test]
async fn connection_pool_key_client_level_settings_partition() {
    let pool = pool_with_defaults();
    let baseline = minimal_proxy();
    let baseline_key = pool.pool_key_for_warmup(&baseline);

    let mut idle = minimal_proxy();
    idle.pool_idle_timeout_seconds = Some(30);
    assert_ne!(
        baseline_key,
        pool.pool_key_for_warmup(&idle),
        "divergent pool_idle_timeout_seconds must partition the reqwest key"
    );

    let mut stream_window = minimal_proxy();
    // Adaptive replaces fixed windows when on — pin it off so the window
    // override is material to create_client behavior regardless of default.
    stream_window.pool_http2_adaptive_window = Some(false);
    stream_window.pool_http2_initial_stream_window_size = Some(65_535);
    let mut other_window = minimal_proxy();
    other_window.pool_http2_adaptive_window = Some(false);
    other_window.pool_http2_initial_stream_window_size = Some(8_388_608);
    assert_ne!(
        pool.pool_key_for_warmup(&stream_window),
        pool.pool_key_for_warmup(&other_window),
        "divergent H2 stream windows (adaptive off) must partition the reqwest key"
    );

    let mut aw_a = minimal_proxy();
    aw_a.pool_http2_adaptive_window = Some(true);
    aw_a.pool_http2_initial_stream_window_size = Some(65_535);
    let mut aw_b = minimal_proxy();
    aw_b.pool_http2_adaptive_window = Some(true);
    aw_b.pool_http2_initial_stream_window_size = Some(8_388_608);
    assert_eq!(
        pool.pool_key_for_warmup(&aw_a),
        pool.pool_key_for_warmup(&aw_b),
        "with adaptive window on, fixed window overrides must not fragment (adaptive precedence)"
    );

    let mut tcp_ka = minimal_proxy();
    tcp_ka.pool_tcp_keepalive_seconds = Some(15);
    assert_ne!(
        baseline_key,
        pool.pool_key_for_warmup(&tcp_ka),
        "divergent TCP keepalive must partition the reqwest key"
    );
}

// ---------------------------------------------------------------------------
// Http2ConnectionPool pool key tests
// ---------------------------------------------------------------------------

#[test]
fn h2_pool_key_basic_format() {
    let proxy = minimal_proxy();
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    // Format: host|port|dns|subset|h2mcs|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N
    assert_eq!(
        key, "backend.example.com|8080|||1000||||||1|svidg=static",
        "basic H2 key format mismatch"
    );
}

#[test]
fn h2_pool_key_with_dns_override() {
    let mut proxy = minimal_proxy();
    proxy.dns_override = Some("10.0.0.5".to_string());
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|10.0.0.5|"),
        "H2 key should contain DNS override: {key}"
    );
}

#[test]
fn h2_pool_key_with_ca_cert() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_server_ca_cert_path = Some("/certs/ca.pem".to_string());
    proxy.resolved_tls.server_ca_cert_path = Some("/certs/ca.pem".to_string());
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/certs/ca.pem|"),
        "H2 key should contain CA path: {key}"
    );
}

#[test]
fn h2_pool_key_with_mtls_cert() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_client_cert_path = Some("/certs/client.pem".to_string());
    proxy.resolved_tls.client_cert_path = Some("/certs/client.pem".to_string());
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    assert!(
        key.contains("|/certs/client.pem|"),
        "H2 key should contain mTLS cert path: {key}"
    );
}

#[test]
fn h2_pool_key_with_backend_tls_sni_and_sans() {
    let mut p1 = minimal_proxy();
    p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
    p1.resolved_tls.san_allow_list = vec!["reviews.mesh.internal".to_string()];
    p1.resolved_tls.recompute_san_digest();
    let mut p2 = p1.clone();
    p2.resolved_tls.sni = Some("ratings.mesh.internal".to_string());

    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "backend TLS SNI must separate H2 pool keys"
    );

    p2.resolved_tls.sni = p1.resolved_tls.sni.clone();
    p2.resolved_tls.san_allow_list = vec!["ratings.mesh.internal".to_string()];
    p2.resolved_tls.recompute_san_digest();
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "backend TLS SAN allow-list must separate H2 pool keys"
    );
}

#[test]
fn h2_pool_key_verify_disabled() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_verify_server_cert = false;
    proxy.resolved_tls.verify_server_cert = false;
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    assert!(
        key.ends_with("|0|svidg=static"),
        "H2 key should end with verify=0: {key}"
    );
}

#[test]
fn h2_pool_key_same_config_same_key() {
    let p1 = minimal_proxy();
    let p2 = minimal_proxy();
    assert_eq!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "identical proxies should produce identical H2 keys"
    );
}

#[test]
fn h2_pool_key_different_hosts_differ() {
    let mut p1 = minimal_proxy();
    p1.backend_host = "host-a.com".to_string();
    let mut p2 = minimal_proxy();
    p2.backend_host = "host-b.com".to_string();
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "different hosts should produce different H2 keys"
    );
}

#[test]
fn h2_pool_key_different_ports_differ() {
    let mut p1 = minimal_proxy();
    p1.backend_port = 443;
    let mut p2 = minimal_proxy();
    p2.backend_port = 8443;
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "different ports should produce different H2 keys"
    );
}

#[test]
fn h2_pool_key_pipe_delimiter_count() {
    let proxy = minimal_proxy();
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    let pipe_count = key.chars().filter(|c| *c == '|').count();
    assert_eq!(
        pipe_count, 11,
        "12 fields need 11 pipe delimiters in H2 key, got {pipe_count}: {key}"
    );
}

#[test]
fn h2_pool_key_no_protocol_field() {
    // H2 pool is always TLS, so there's no protocol field in the key
    // (unlike ConnectionPool which includes the backend scheme).
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Http);
    let mut p2 = minimal_proxy();
    p2.backend_scheme = Some(BackendScheme::Https);
    assert_eq!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "H2 pool key should not include protocol (always TLS)"
    );
}

#[test]
fn h2_pool_key_ipv6_no_collision() {
    let mut proxy = minimal_proxy();
    proxy.backend_host = "::1".to_string();
    proxy.backend_port = 443;
    let key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    assert!(
        key.starts_with("::1|443|"),
        "IPv6 should be safe with pipe delimiter: {key}"
    );
}

#[test]
fn h2_pool_key_policy_fields_do_not_fragment() {
    let mut p1 = minimal_proxy();
    p1.pool_http2_keep_alive_interval_seconds = Some(10);
    p1.backend_connect_timeout_ms = 500;
    let p2 = minimal_proxy();
    assert_eq!(
        Http2ConnectionPool::pool_key_for_warmup(&p1),
        Http2ConnectionPool::pool_key_for_warmup(&p2),
        "request-only / non-keyed H2 keepalive policy must not affect H2 pool key"
    );
}

// ---------------------------------------------------------------------------
// Http2ConnectionPool::write_shard_key tests
// ---------------------------------------------------------------------------

#[test]
fn write_shard_key_single_digit() {
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, "base|key", 3);
    assert_eq!(buf, "base|key#3");
}

#[test]
fn write_shard_key_zero() {
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, "base|key", 0);
    assert_eq!(buf, "base|key#0");
}

#[test]
fn write_shard_key_nine() {
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, "base|key", 9);
    assert_eq!(buf, "base|key#9");
}

#[test]
fn write_shard_key_double_digit() {
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, "base|key", 15);
    assert_eq!(buf, "base|key#15");
}

#[test]
fn write_shard_key_large_shard() {
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, "base|key", 1024);
    assert_eq!(buf, "base|key#1024");
}

#[test]
fn write_shard_key_clears_buffer_before_writing() {
    let mut buf = String::from("stale data that should be cleared");
    Http2ConnectionPool::write_shard_key(&mut buf, "new|key", 7);
    assert_eq!(buf, "new|key#7", "buffer should be cleared before writing");
}

#[test]
fn write_shard_key_reuses_buffer_across_calls() {
    let mut buf = String::with_capacity(64);
    Http2ConnectionPool::write_shard_key(&mut buf, "first", 1);
    assert_eq!(buf, "first#1");

    Http2ConnectionPool::write_shard_key(&mut buf, "second", 2);
    assert_eq!(buf, "second#2");

    // Capacity should still be the original allocation (no realloc)
    assert!(
        buf.capacity() >= 64,
        "buffer should retain its pre-allocated capacity"
    );
}

#[test]
fn write_shard_key_with_realistic_pool_key() {
    let proxy = minimal_proxy();
    let base_key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    let mut buf = String::new();
    Http2ConnectionPool::write_shard_key(&mut buf, &base_key, 0);
    assert_eq!(
        buf,
        format!("{}#0", base_key),
        "shard key should be base_key#shard"
    );
}

// ---------------------------------------------------------------------------
// Cross-pool key consistency tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connection_pool_key_no_upstream_vs_upstream_namespace_collision() {
    // A proxy with backend_host="upstream" port=1234 should NOT collide with
    // a proxy that has upstream_id="upstream:1234"
    let pool = pool_with_defaults();

    let mut direct = minimal_proxy();
    direct.backend_host = "upstream".to_string();
    direct.backend_port = 1234;

    let mut upstream = minimal_proxy();
    upstream.upstream_id = Some("upstream:1234".to_string());

    let k1 = pool.pool_key_for_warmup(&direct);
    let k2 = pool.pool_key_for_warmup(&upstream);
    assert_ne!(
        k1, k2,
        "d= and u= prefixes should prevent namespace collisions"
    );
    assert!(k1.starts_with("d="));
    assert!(k2.starts_with("u="));
}

#[tokio::test]
async fn connection_pool_and_h2_pool_keys_have_same_delimiter() {
    // Both pools must use | as delimiter for IPv6 safety. The exact field count
    // differs (the reqwest key carries an extra force-H1 ALPN discriminator
    // segment added in F5.1 — the direct-H2 pool already partitions H1-vs-H2 by
    // construction, so it needs none), so assert delimiter USAGE, not an equal
    // pipe count between the two pools.
    let pool = pool_with_defaults();
    let proxy = minimal_proxy();

    let conn_key = pool.pool_key_for_warmup(&proxy);
    let h2_key = Http2ConnectionPool::pool_key_for_warmup(&proxy);

    // Both must use | as the field delimiter (>= the documented minimum field
    // counts), confirming neither switched to a colon-based delimiter that
    // would be IPv6-unsafe.
    let conn_pipes = conn_key.chars().filter(|c| *c == '|').count();
    let h2_pipes = h2_key.chars().filter(|c| *c == '|').count();
    assert_eq!(
        conn_pipes, 12,
        "reqwest key should use | as delimiter: {conn_key}"
    );
    assert!(h2_pipes >= 9, "H2 key should use | as delimiter: {h2_key}");
}

// ---------------------------------------------------------------------------
// Http3ConnectionPool pool key tests
// ---------------------------------------------------------------------------

#[test]
fn h3_pool_key_basic_format() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    // Format: host|port|index|dns_override|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N
    // (all TLS fields empty by default, verify=true, static SVID segment)
    assert_eq!(
        key, "backend.example.com|8080|0||||||||1|svidg=static",
        "basic H3 key format mismatch"
    );
}

#[test]
fn h3_pool_key_with_index() {
    let proxy = minimal_proxy();
    let key0 = Http3ConnectionPool::pool_key(&proxy, 0);
    let key3 = Http3ConnectionPool::pool_key(&proxy, 3);
    assert_ne!(
        key0, key3,
        "different indices should produce different keys"
    );
    assert!(key0.contains("|0|"), "key should contain index 0: {key0}");
    assert!(key3.contains("|3|"), "key should contain index 3: {key3}");
}

#[test]
fn h3_warmup_shards_cover_configured_global_pool() {
    let proxy = minimal_proxy();

    let shards: Vec<_> = Http3ConnectionPool::warmup_shard_indices(&proxy, 4).collect();
    assert_eq!(shards, vec![0, 1, 2, 3]);

    let keys: Vec<_> = shards
        .iter()
        .map(|index| Http3ConnectionPool::pool_key(&proxy, *index))
        .collect();
    let unique_keys: std::collections::HashSet<_> = keys.iter().collect();
    assert_eq!(
        unique_keys.len(),
        keys.len(),
        "warmup should plan a distinct H3 pool key per shard"
    );
    assert!(
        keys.iter().any(|key| key.contains("|3|")),
        "warmup should include the highest configured shard: {keys:?}"
    );
}

#[test]
fn h3_warmup_shards_honor_proxy_override() {
    let mut proxy = minimal_proxy();
    proxy.pool_http3_connections_per_backend = Some(2);

    let shards: Vec<_> = Http3ConnectionPool::warmup_shard_indices(&proxy, 8).collect();
    assert_eq!(shards, vec![0, 1]);
}

#[test]
fn h3_warmup_shards_never_empty() {
    let mut proxy = minimal_proxy();
    proxy.pool_http3_connections_per_backend = Some(0);

    let shards: Vec<_> = Http3ConnectionPool::warmup_shard_indices(&proxy, 0).collect();
    assert_eq!(shards, vec![0]);
}

#[test]
fn h3_pool_key_with_ca_cert() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_server_ca_cert_path = Some("/certs/ca.pem".to_string());
    proxy.resolved_tls.server_ca_cert_path = Some("/certs/ca.pem".to_string());
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        key.contains("|/certs/ca.pem|"),
        "H3 key should contain CA path: {key}"
    );
}

#[test]
fn h3_pool_key_with_mtls_cert() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_client_cert_path = Some("/certs/client.pem".to_string());
    proxy.resolved_tls.client_cert_path = Some("/certs/client.pem".to_string());
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        key.contains("|/certs/client.pem|"),
        "H3 key should contain mTLS cert path: {key}"
    );
}

#[test]
fn h3_pool_key_with_backend_tls_sni_and_sans() {
    let mut p1 = minimal_proxy();
    p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
    p1.resolved_tls.san_allow_list = vec!["reviews.mesh.internal".to_string()];
    p1.resolved_tls.recompute_san_digest();
    let mut p2 = p1.clone();
    p2.resolved_tls.sni = Some("ratings.mesh.internal".to_string());

    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "backend TLS SNI must separate H3 pool keys"
    );

    p2.resolved_tls.sni = p1.resolved_tls.sni.clone();
    p2.resolved_tls.san_allow_list = vec!["ratings.mesh.internal".to_string()];
    p2.resolved_tls.recompute_san_digest();
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "backend TLS SAN allow-list must separate H3 pool keys"
    );
}

#[test]
fn h3_pool_key_verify_disabled() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_verify_server_cert = false;
    proxy.resolved_tls.verify_server_cert = false;
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        key.ends_with("|0|svidg=static"),
        "H3 key should end with verify=0: {key}"
    );
}

#[test]
fn h3_pool_key_verify_enabled() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        key.ends_with("|1|svidg=static"),
        "H3 key should end with verify=1: {key}"
    );
}

#[test]
fn h3_pool_key_same_config_same_key() {
    let p1 = minimal_proxy();
    let p2 = minimal_proxy();
    assert_eq!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "identical proxies should produce identical H3 keys"
    );
}

#[test]
fn h3_pool_key_different_hosts_differ() {
    let mut p1 = minimal_proxy();
    p1.backend_host = "host-a.com".to_string();
    let mut p2 = minimal_proxy();
    p2.backend_host = "host-b.com".to_string();
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "different hosts should produce different H3 keys"
    );
}

#[test]
fn h3_pool_key_different_ports_differ() {
    let mut p1 = minimal_proxy();
    p1.backend_port = 443;
    let mut p2 = minimal_proxy();
    p2.backend_port = 8443;
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "different ports should produce different H3 keys"
    );
}

#[test]
fn h3_pool_key_different_ca_paths_differ() {
    let mut p1 = minimal_proxy();
    p1.backend_tls_server_ca_cert_path = Some("/ca/one.pem".to_string());
    p1.resolved_tls.server_ca_cert_path = Some("/ca/one.pem".to_string());
    let mut p2 = minimal_proxy();
    p2.backend_tls_server_ca_cert_path = Some("/ca/two.pem".to_string());
    p2.resolved_tls.server_ca_cert_path = Some("/ca/two.pem".to_string());
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "different CA paths should produce different H3 keys"
    );
}

#[test]
fn h3_pool_key_pipe_delimiter_count() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    let pipe_count = key.chars().filter(|c| *c == '|').count();
    // Shape: host|port|index|dns_override|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N = 12 fields → 11 pipes.
    assert_eq!(
        pipe_count, 11,
        "12 fields need 11 pipe delimiters in H3 key, got {pipe_count}: {key}"
    );
}

#[test]
fn h3_pool_key_no_protocol_field() {
    // H3 pool key does not include the backend scheme (always QUIC/TLS).
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Http);
    let mut p2 = minimal_proxy();
    p2.backend_scheme = Some(BackendScheme::Https);
    assert_eq!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "H3 pool key should not include protocol (always QUIC)"
    );
}

#[test]
fn h3_pool_key_distinguishes_dns_override() {
    // H3 pool key MUST include `dns_override` so a proxy pinning a specific
    // resolved IP does not share a QUIC connection with a proxy that
    // resolves through the default path. Mirrors HTTP and the backend
    // capability registry key.
    let mut p1 = minimal_proxy();
    p1.dns_override = Some("10.0.0.1".to_string());
    let p2 = minimal_proxy();
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "dns_override must separate H3 pool keys"
    );
}

#[test]
fn h3_pool_key_distinguishes_client_key_path() {
    // The `client_key_path` (mTLS private key) must be part of the H3 pool
    // key alongside `client_cert_path`, so two proxies presenting different
    // signed certs — but with the same cert file path or with swapped
    // cert/key pairings — don't inadvertently share a QUIC connection.
    let mut p1 = minimal_proxy();
    p1.resolved_tls.client_cert_path = Some("/mtls/same.pem".to_string());
    p1.resolved_tls.client_key_path = Some("/mtls/key-a.key".to_string());
    let mut p2 = p1.clone();
    p2.resolved_tls.client_key_path = Some("/mtls/key-b.key".to_string());
    assert_ne!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "client_key_path must separate H3 pool keys"
    );
}

#[test]
fn h3_pool_key_ipv6_no_collision() {
    let mut proxy = minimal_proxy();
    proxy.backend_host = "::1".to_string();
    proxy.backend_port = 443;
    let key = Http3ConnectionPool::pool_key(&proxy, 0);
    assert!(
        key.starts_with("::1|443|"),
        "IPv6 should be safe with pipe delimiter: {key}"
    );
}

#[test]
fn h3_pool_key_policy_fields_do_not_fragment() {
    let mut p1 = minimal_proxy();
    p1.pool_http3_connections_per_backend = Some(8);
    p1.backend_connect_timeout_ms = 500;
    p1.pool_idle_timeout_seconds = Some(30);
    let p2 = minimal_proxy();
    assert_eq!(
        Http3ConnectionPool::pool_key(&p1, 0),
        Http3ConnectionPool::pool_key(&p2, 0),
        "policy fields should not affect H3 pool key"
    );
}

#[test]
fn h3_pool_key_full_tls_config() {
    let mut proxy = minimal_proxy();
    proxy.backend_tls_server_ca_cert_path = Some("/ca/bundle.pem".to_string());
    proxy.backend_tls_client_cert_path = Some("/client/cert.pem".to_string());
    proxy.backend_tls_client_key_path = Some("/client/key.pem".to_string());
    proxy.backend_tls_verify_server_cert = false;
    proxy.resolved_tls.server_ca_cert_path = Some("/ca/bundle.pem".to_string());
    proxy.resolved_tls.client_cert_path = Some("/client/cert.pem".to_string());
    proxy.resolved_tls.client_key_path = Some("/client/key.pem".to_string());
    proxy.resolved_tls.verify_server_cert = false;
    let key = Http3ConnectionPool::pool_key(&proxy, 2);
    // Shape: host|port|index|dns_override|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N
    // dns_override and subset are empty here, so we get two empty fields between index and CA.
    assert_eq!(
        key,
        "backend.example.com|8080|2|||/ca/bundle.pem|/client/cert.pem|/client/key.pem|||0|svidg=static",
        "full TLS config H3 key format mismatch"
    );
}

// ---------------------------------------------------------------------------
// Http3ConnectionPool::pool_key_for_target tests
// ---------------------------------------------------------------------------

#[test]
fn h3_pool_key_for_target_starts_with_host_port_index() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key_for_target(&proxy, "upstream.example.com", 443, 0);
    assert!(
        key.starts_with("upstream.example.com|443|0|"),
        "target key should start with host|port|index: {key}"
    );
}

#[test]
fn h3_pool_key_for_target_different_index() {
    let proxy = minimal_proxy();
    let k0 = Http3ConnectionPool::pool_key_for_target(&proxy, "host.com", 443, 0);
    let k5 = Http3ConnectionPool::pool_key_for_target(&proxy, "host.com", 443, 5);
    assert_ne!(
        k0, k5,
        "different indices should produce different target keys"
    );
}

#[test]
fn h3_pool_key_for_target_different_hosts() {
    let proxy = minimal_proxy();
    let k1 = Http3ConnectionPool::pool_key_for_target(&proxy, "host-a.com", 443, 0);
    let k2 = Http3ConnectionPool::pool_key_for_target(&proxy, "host-b.com", 443, 0);
    assert_ne!(
        k1, k2,
        "different hosts should produce different target keys"
    );
}

#[test]
fn h3_pool_key_for_target_different_ports() {
    let proxy = minimal_proxy();
    let k1 = Http3ConnectionPool::pool_key_for_target(&proxy, "host.com", 443, 0);
    let k2 = Http3ConnectionPool::pool_key_for_target(&proxy, "host.com", 8443, 0);
    assert_ne!(
        k1, k2,
        "different ports should produce different target keys"
    );
}

#[test]
fn h3_pool_key_for_target_pipe_delimiter_count() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key_for_target(&proxy, "host.com", 443, 0);
    // Shape: host|port|index|dns_override|subset|ca|mtls_cert|mtls_key|sni|sans|verify|svidg=N = 11 pipes.
    let pipe_count = key.chars().filter(|c| *c == '|').count();
    assert_eq!(
        pipe_count, 11,
        "12 fields need 11 pipe delimiters in target key, got {pipe_count}: {key}"
    );
}

#[test]
fn h3_pool_key_for_target_ipv6() {
    let proxy = minimal_proxy();
    let key = Http3ConnectionPool::pool_key_for_target(&proxy, "::1", 443, 0);
    assert!(
        key.starts_with("::1|443|0|"),
        "IPv6 target key should be safe: {key}"
    );
}

#[test]
fn h3_pool_key_for_target_separates_distinct_dns_overrides() {
    // Regression guard: two proxies with different `dns_override` values
    // pointed at the same load-balanced target must NOT share a pooled
    // QUIC connection — they resolve to different backend IPs.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.dns_override = Some("10.0.0.1".to_string());

    let mut p2 = p1.clone();
    p2.dns_override = Some("10.0.0.2".to_string());

    let k1 = Http3ConnectionPool::pool_key_for_target(&p1, "shared.backend", 443, 0);
    let k2 = Http3ConnectionPool::pool_key_for_target(&p2, "shared.backend", 443, 0);
    assert_ne!(k1, k2, "dns_override must separate H3 target pool keys");
}

#[test]
fn h3_pool_key_for_target_separates_distinct_mtls_identities() {
    // Regression guard: two proxies with different mTLS client certs must
    // NOT share a QUIC connection — the backend sees a different client
    // identity on each.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.client_cert_path = Some("/mtls/tenant-a.pem".to_string());
    p1.resolved_tls.client_key_path = Some("/mtls/tenant-a.key".to_string());

    let mut p2 = p1.clone();
    p2.resolved_tls.client_cert_path = Some("/mtls/tenant-b.pem".to_string());
    p2.resolved_tls.client_key_path = Some("/mtls/tenant-b.key".to_string());

    let k1 = Http3ConnectionPool::pool_key_for_target(&p1, "shared.backend", 443, 0);
    let k2 = Http3ConnectionPool::pool_key_for_target(&p2, "shared.backend", 443, 0);
    assert_ne!(
        k1, k2,
        "mTLS client identity must separate H3 target pool keys"
    );
}

#[test]
fn h3_pool_key_for_target_separates_verify_toggle() {
    // Regression guard: a proxy with verify=true must not share a pooled
    // QUIC connection with a proxy that accepted the cert without
    // verification.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.verify_server_cert = true;
    let mut p2 = p1.clone();
    p2.resolved_tls.verify_server_cert = false;

    let k1 = Http3ConnectionPool::pool_key_for_target(&p1, "shared.backend", 443, 0);
    let k2 = Http3ConnectionPool::pool_key_for_target(&p2, "shared.backend", 443, 0);
    assert_ne!(
        k1, k2,
        "verify_server_cert must separate H3 target pool keys"
    );
}

#[test]
fn h3_pool_key_matches_target_key_when_host_port_match() {
    // The proxy-level H3 pool key and the target-level H3 pool key must
    // converge to the same string when the target is the proxy's own
    // backend_host/backend_port — otherwise the retry path and the
    // warmup path would create duplicate pool entries for the same
    // connection identity.
    let proxy = minimal_proxy();
    let proxy_key = Http3ConnectionPool::pool_key(&proxy, 0);
    let target_key = Http3ConnectionPool::pool_key_for_target(
        &proxy,
        &proxy.backend_host,
        proxy.backend_port,
        0,
    );
    assert_eq!(
        proxy_key, target_key,
        "proxy-level and target-level H3 keys must agree when host/port match"
    );
}

// ---------------------------------------------------------------------------
// Cross-pool key consistency: H3 uses same delimiter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_three_pools_use_pipe_delimiter() {
    let conn_pool = pool_with_defaults();
    let proxy = minimal_proxy();

    let conn_key = conn_pool.pool_key_for_warmup(&proxy);
    let h2_key = Http2ConnectionPool::pool_key_for_warmup(&proxy);
    let h3_key = Http3ConnectionPool::pool_key(&proxy, 0);

    for (name, key) in [
        ("ConnectionPool", &conn_key),
        ("H2 pool", &h2_key),
        ("H3 pool", &h3_key),
    ] {
        assert!(
            key.contains('|'),
            "{name} key should use | delimiter: {key}"
        );
        assert!(
            key.contains("||"),
            "{name} key should include empty SAN-digest field: {key}"
        );
    }
}

#[tokio::test]
async fn pool_keys_escape_reserved_dns_subset_components() {
    let conn_pool = pool_with_defaults();

    let mut left = minimal_proxy();
    left.upstream_id = Some("shared|upstream".to_string());
    left.dns_override = Some("10.0.0.1|blue".to_string());
    left.upstream_subset = Some("canary#1%live".to_string());

    let mut right = minimal_proxy();
    right.upstream_id = left.upstream_id.clone();
    right.dns_override = Some("10.0.0.1".to_string());
    right.upstream_subset = Some("blue|canary#1%live".to_string());

    let left_keys = runtime_pool_keys(&conn_pool, &left);
    let right_keys = runtime_pool_keys(&conn_pool, &right);

    for ((left_name, left_key), (right_name, right_key)) in left_keys.iter().zip(right_keys.iter())
    {
        assert_eq!(left_name, right_name);
        assert_ne!(
            left_key, right_key,
            "{left_name} must not let dns_override/upstream_subset delimiters collide: {left_key} vs {right_key}"
        );
        assert!(
            left_key.contains("%7C") && left_key.contains("%23") && left_key.contains("%25"),
            "{left_name} should escape reserved key delimiters: {left_key}"
        );
    }
}

#[tokio::test]
async fn pool_keys_escape_reserved_tls_identity_components() {
    let conn_pool = pool_with_defaults();

    let mut left = minimal_proxy();
    left.backend_scheme = Some(BackendScheme::Https);
    left.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    left.resolved_tls.server_ca_cert_path = Some("/ca|client".to_string());
    left.resolved_tls.client_cert_path = Some("/cert#blue".to_string());
    left.resolved_tls.client_key_path = Some("/key%raw".to_string());

    let mut right = minimal_proxy();
    right.backend_scheme = Some(BackendScheme::Https);
    right.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    right.resolved_tls.server_ca_cert_path = Some("/ca".to_string());
    right.resolved_tls.client_cert_path = Some("client|/cert#blue".to_string());
    right.resolved_tls.client_key_path = Some("/key%raw".to_string());

    let left_keys = pool_family_keys(&conn_pool, &left);
    let right_keys = pool_family_keys(&conn_pool, &right);

    for ((left_name, left_key), (right_name, right_key)) in left_keys.iter().zip(right_keys.iter())
    {
        assert_eq!(left_name, right_name);
        assert_ne!(
            left_key, right_key,
            "{left_name} must not let backend TLS identity delimiters collide: {left_key} vs {right_key}"
        );
        assert!(
            left_key.contains("%7C") && left_key.contains("%23") && left_key.contains("%25"),
            "{left_name} should escape reserved TLS key delimiters: {left_key}"
        );
    }
}

// ---------------------------------------------------------------------------
// Backend capability registry key tests
// ---------------------------------------------------------------------------

#[test]
fn backend_capability_key_uses_target_host_and_port() {
    let proxy = minimal_proxy();
    let target = UpstreamTarget {
        host: "target.backend.internal".to_string(),
        port: 9443,
        service_port_policy_key: None,
        weight: 1,
        tags: Default::default(),
        locality: None,
        path: None,
    };

    let key = capability_key_for_proxy_target(&proxy, Some(&target));

    assert!(
        key.starts_with("http|target.backend.internal|9443|"),
        "capability key should be keyed by the real backend target identity: {key}"
    );
}

/// Issue #7166: the HBONE peer segment of a capability key is the raw
/// `mesh.hbone_peer_spiffe_id` (else `mesh.spiffe_id`) tag, borrowed rather
/// than parsed and re-rendered. A valid and an invalid tag are both keyed by
/// their exact value, and distinct peers never share a key.
#[test]
fn backend_capability_key_uses_the_raw_hbone_peer_spiffe_tag() {
    let proxy = minimal_proxy();
    let hbone_target = |tags: &[(&str, &str)]| UpstreamTarget {
        host: "10.0.0.7".to_string(),
        port: 9080,
        service_port_policy_key: None,
        weight: 1,
        tags: std::iter::once(("mesh.hbone".to_string(), "true".to_string()))
            .chain(tags.iter().map(|(k, v)| (k.to_string(), v.to_string())))
            .collect(),
        locality: None,
        path: None,
    };

    let valid = "spiffe://cluster.local/ns/default/sa/reviews";
    let peer_key = capability_key_for_proxy_target(
        &proxy,
        Some(&hbone_target(&[
            ("mesh.hbone_peer_spiffe_id", valid),
            (
                "mesh.spiffe_id",
                "spiffe://cluster.local/ns/default/sa/ignored",
            ),
        ])),
    );
    assert!(
        peer_key.ends_with(&format!("|15008|10.0.0.7|{valid}")),
        "the peer tag wins over the workload tag and is keyed verbatim: {peer_key}"
    );

    let workload_key =
        capability_key_for_proxy_target(&proxy, Some(&hbone_target(&[("mesh.spiffe_id", valid)])));
    assert_eq!(
        workload_key, peer_key,
        "the same identity from the workload tag yields the same key"
    );

    let other_key = capability_key_for_proxy_target(
        &proxy,
        Some(&hbone_target(&[(
            "mesh.hbone_peer_spiffe_id",
            "spiffe://cluster.local/ns/default/sa/ratings",
        )])),
    );
    assert_ne!(other_key, peer_key, "distinct peers must not share probes");

    let invalid = "spiffe://Not A Trust Domain/x";
    let invalid_key = capability_key_for_proxy_target(
        &proxy,
        Some(&hbone_target(&[("mesh.hbone_peer_spiffe_id", invalid)])),
    );
    assert!(
        invalid_key.ends_with(&format!("|{invalid}")),
        "malformed metadata is keyed by its raw value: {invalid_key}"
    );

    let no_peer_key = capability_key_for_proxy_target(&proxy, Some(&hbone_target(&[])));
    assert!(
        no_peer_key.ends_with("|15008|10.0.0.7|"),
        "an HBONE target without a peer tag has an empty peer segment: {no_peer_key}"
    );
}

#[test]
fn backend_capability_key_includes_tls_identity_fields() {
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.server_ca_cert_path = Some("/ca/a.pem".to_string());
    p1.resolved_tls.client_cert_path = Some("/mtls/client.pem".to_string());
    p1.resolved_tls.client_key_path = Some("/mtls/client.key".to_string());

    let mut p2 = p1.clone();
    p2.resolved_tls.client_key_path = Some("/mtls/other.key".to_string());

    let key1 = capability_key(&p1);
    let key2 = capability_key(&p2);

    assert_ne!(
        key1, key2,
        "capability key must distinguish different TLS identities"
    );
}

#[test]
fn backend_capability_key_includes_backend_tls_sni_and_sans() {
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.sni = Some("reviews.mesh.internal".to_string());
    p1.resolved_tls.san_allow_list = vec!["reviews.mesh.internal".to_string()];
    p1.resolved_tls.recompute_san_digest();

    let mut p2 = p1.clone();
    p2.resolved_tls.sni = Some("ratings.mesh.internal".to_string());
    assert_ne!(
        capability_key(&p1),
        capability_key(&p2),
        "capability key must distinguish backend TLS SNI"
    );

    p2.resolved_tls.sni = p1.resolved_tls.sni.clone();
    p2.resolved_tls.san_allow_list = vec!["ratings.mesh.internal".to_string()];
    p2.resolved_tls.recompute_san_digest();
    assert_ne!(
        capability_key(&p1),
        capability_key(&p2),
        "capability key must distinguish backend TLS SAN allow-lists"
    );
}

#[test]
fn backend_capability_key_separates_distinct_dns_overrides() {
    // Two otherwise-identical proxies pointed at the same logical backend
    // must NOT share a capability entry when they pin different resolved
    // IPs via `dns_override`: the probe result for one resolution target
    // is not a valid proxy for the other.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.dns_override = Some("10.0.0.1".to_string());

    let mut p2 = p1.clone();
    p2.dns_override = Some("10.0.0.2".to_string());

    assert_ne!(
        capability_key(&p1),
        capability_key(&p2),
        "dns_override must segregate capability entries"
    );
}

#[test]
fn backend_capability_key_separates_verify_server_cert_toggles() {
    // Whether the backend cert is actually validated is part of the
    // trust chain; probes with and without verification are not
    // interchangeable observations.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.verify_server_cert = true;

    let mut p2 = p1.clone();
    p2.resolved_tls.verify_server_cert = false;

    assert_ne!(
        capability_key(&p1),
        capability_key(&p2),
        "verify_server_cert must segregate capability entries"
    );
}

#[test]
fn backend_capability_key_reuses_entry_across_equivalent_proxies() {
    // Two proxies with the same resolved identity (scheme, host, port,
    // dns_override, TLS fields) must hash to the exact same key so they
    // share one probe result in the registry.
    let mut p1 = minimal_proxy();
    p1.backend_scheme = Some(BackendScheme::Https);
    p1.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    p1.resolved_tls.server_ca_cert_path = Some("/ca/shared.pem".to_string());
    p1.resolved_tls.verify_server_cert = true;

    let mut p2 = p1.clone();
    p2.id = "different-proxy-id".to_string();
    p2.listen_path = Some("/other".to_string());
    p2.strip_listen_path = !p1.strip_listen_path;

    assert_eq!(
        capability_key(&p1),
        capability_key(&p2),
        "proxy identity / path fields must not leak into the capability key"
    );
}

#[test]
fn backend_capability_key_prefers_upstream_target_over_proxy_backend() {
    // When an upstream target is supplied, it completely replaces the
    // proxy's template host/port in the key. Probes are keyed by the
    // real connection endpoint, not the proxy's fallback values.
    let proxy = minimal_proxy();
    let target = UpstreamTarget {
        host: "lb-member.internal".to_string(),
        port: 7443,
        service_port_policy_key: None,
        weight: 1,
        tags: Default::default(),
        locality: None,
        path: None,
    };

    let key_with_target = capability_key_for_proxy_target(&proxy, Some(&target));
    let key_without_target = capability_key_for_proxy_target(&proxy, None);

    assert!(
        key_with_target.starts_with("http|lb-member.internal|7443|"),
        "upstream target host/port should appear first: {key_with_target}"
    );
    assert!(
        key_without_target.starts_with("http|backend.example.com|8080|"),
        "proxy backend host/port should appear when no target is supplied: {key_without_target}"
    );
}

#[test]
fn backend_capability_probe_target_applies_per_port_tls_before_keying() {
    let mut proxy = minimal_proxy();
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy.resolved_tls.sni = Some("base.mesh.internal".to_string());

    let mut per_port_tls = BackendTlsConfig::default_verify();
    per_port_tls.sni = Some("reviews.mesh.internal".to_string());
    per_port_tls.server_ca_cert_path = Some("/mesh/reviews-ca.pem".to_string());
    proxy.dispatch_port_overrides = Some(HashMap::from([(
        8080,
        ResolvedPortOverride {
            tls: Some(per_port_tls),
            ..Default::default()
        },
    )]));

    let target = UpstreamTarget {
        host: "reviews-v1.mesh.internal".to_string(),
        port: 9443,
        service_port_policy_key: Some(8080),
        weight: 1,
        tags: Default::default(),
        locality: None,
        path: None,
    };

    let probe = BackendCapabilityProbeTarget::from_proxy(&proxy, Some(&target));
    let base_key = capability_key_for_proxy_target(&proxy, Some(&target));

    assert_eq!(probe.host(), "reviews-v1.mesh.internal");
    assert_eq!(probe.port(), 9443);
    assert_eq!(
        probe.proxy.resolved_tls.sni.as_deref(),
        Some("reviews.mesh.internal"),
        "capability probes must use the same per-port backend TLS SNI as dispatch"
    );
    assert_eq!(
        probe.proxy.resolved_tls.server_ca_cert_path.as_deref(),
        Some("/mesh/reviews-ca.pem")
    );
    assert_ne!(
        probe.key, base_key,
        "probe key must be built from the per-target effective proxy, not the base proxy"
    );
    assert_eq!(
        probe.key,
        capability_key(&probe.proxy),
        "ordinary probe target key should match the effective probe proxy identity"
    );
}

// ── Per-subset pool key partitioning (GAP-3B regression guard) ─────────
//
// Two proxies pointing at the same `(host, port, dns_override, tls)` but
// selecting different DestinationRule subsets MUST land on distinct pool
// entries. The subset segment is independently written by each of the four
// pool key builders (HTTP/H2/gRPC/H3); if any builder is refactored and
// forgets the segment, two subsets with distinct TLS material would silently
// share a connection. These four tests pin every builder.

#[tokio::test]
async fn connection_pool_key_partitions_by_upstream_subset() {
    let pool = pool_with_defaults();
    let mut p_v1 = minimal_proxy();
    p_v1.upstream_subset = Some("v1".to_string());
    let mut p_v2 = minimal_proxy();
    p_v2.upstream_subset = Some("v2".to_string());
    let mut p_none = minimal_proxy();
    p_none.upstream_subset = None;

    let key_v1 = pool.pool_key_for_warmup(&p_v1);
    let key_v2 = pool.pool_key_for_warmup(&p_v2);
    let key_none = pool.pool_key_for_warmup(&p_none);

    assert_ne!(
        key_v1, key_v2,
        "v1 and v2 subsets must not share HTTP pool entries: {key_v1} vs {key_v2}"
    );
    assert_ne!(
        key_v1, key_none,
        "v1 subset and no-subset must not share: {key_v1} vs {key_none}"
    );
    assert_ne!(
        key_v2, key_none,
        "v2 subset and no-subset must not share: {key_v2} vs {key_none}"
    );
}

#[test]
fn http2_pool_key_partitions_by_upstream_subset() {
    let mut p_v1 = minimal_proxy();
    p_v1.upstream_subset = Some("v1".to_string());
    let mut p_v2 = minimal_proxy();
    p_v2.upstream_subset = Some("v2".to_string());
    let mut p_none = minimal_proxy();
    p_none.upstream_subset = None;

    let key_v1 = Http2ConnectionPool::pool_key_for_warmup(&p_v1);
    let key_v2 = Http2ConnectionPool::pool_key_for_warmup(&p_v2);
    let key_none = Http2ConnectionPool::pool_key_for_warmup(&p_none);

    assert_ne!(
        key_v1, key_v2,
        "v1 and v2 subsets must not share H2 pool entries: {key_v1} vs {key_v2}"
    );
    assert_ne!(
        key_v1, key_none,
        "v1 subset and no-subset must not share H2 pool: {key_v1} vs {key_none}"
    );
    assert_ne!(
        key_v2, key_none,
        "v2 subset and no-subset must not share H2 pool: {key_v2} vs {key_none}"
    );
}

#[test]
fn grpc_pool_key_partitions_by_upstream_subset() {
    use ferrum_edge::proxy::grpc_proxy::GrpcConnectionPool;

    let mut p_v1 = minimal_proxy();
    p_v1.upstream_subset = Some("v1".to_string());
    let mut p_v2 = minimal_proxy();
    p_v2.upstream_subset = Some("v2".to_string());
    let mut p_none = minimal_proxy();
    p_none.upstream_subset = None;

    let key_v1 = GrpcConnectionPool::pool_key_for_warmup(&p_v1);
    let key_v2 = GrpcConnectionPool::pool_key_for_warmup(&p_v2);
    let key_none = GrpcConnectionPool::pool_key_for_warmup(&p_none);

    assert_ne!(
        key_v1, key_v2,
        "v1 and v2 subsets must not share gRPC pool entries: {key_v1} vs {key_v2}"
    );
    assert_ne!(
        key_v1, key_none,
        "v1 subset and no-subset must not share gRPC pool: {key_v1} vs {key_none}"
    );
    assert_ne!(
        key_v2, key_none,
        "v2 subset and no-subset must not share gRPC pool: {key_v2} vs {key_none}"
    );
}

#[test]
fn http3_pool_key_partitions_by_upstream_subset() {
    let mut p_v1 = minimal_proxy();
    p_v1.upstream_subset = Some("v1".to_string());
    let mut p_v2 = minimal_proxy();
    p_v2.upstream_subset = Some("v2".to_string());
    let mut p_none = minimal_proxy();
    p_none.upstream_subset = None;

    let key_v1 = Http3ConnectionPool::pool_key(&p_v1, 0);
    let key_v2 = Http3ConnectionPool::pool_key(&p_v2, 0);
    let key_none = Http3ConnectionPool::pool_key(&p_none, 0);

    assert_ne!(
        key_v1, key_v2,
        "v1 and v2 subsets must not share H3 pool entries: {key_v1} vs {key_v2}"
    );
    assert_ne!(
        key_v1, key_none,
        "v1 subset and no-subset must not share H3 pool: {key_v1} vs {key_none}"
    );
    assert_ne!(
        key_v2, key_none,
        "v2 subset and no-subset must not share H3 pool: {key_v2} vs {key_none}"
    );
}

/// Same backend host:port with divergent subset `idleTimeout` /
/// `http2MaxRequests` must not first-materialize each other. Reqwest isolates
/// via `upstream_subset` plus the idle `rcfg` segment; direct-H2 / gRPC isolate
/// via `upstream_subset` and the keyed H2 stream-cap segment.
#[tokio::test]
async fn same_endpoint_subset_idle_and_h2_caps_partition_pool_keys() {
    let pool = pool_with_defaults();

    let mut v1 = minimal_proxy();
    v1.upstream_subset = Some("v1".to_string());
    v1.pool_idle_timeout_seconds = Some(45);
    v1.pool_http2_max_concurrent_streams = Some(10);

    let mut v2 = minimal_proxy();
    v2.upstream_subset = Some("v2".to_string());
    v2.pool_idle_timeout_seconds = Some(12);
    v2.pool_http2_max_concurrent_streams = Some(40);

    let mut unmatched = minimal_proxy();
    unmatched.upstream_subset = None;
    unmatched.pool_idle_timeout_seconds = Some(60);
    unmatched.pool_http2_max_concurrent_streams = Some(200);

    let reqwest_v1 = pool.pool_key_for_warmup(&v1);
    let reqwest_v2 = pool.pool_key_for_warmup(&v2);
    let reqwest_none = pool.pool_key_for_warmup(&unmatched);
    assert_ne!(reqwest_v1, reqwest_v2);
    assert_ne!(reqwest_v1, reqwest_none);
    assert!(
        reqwest_v1.contains("|rcfg=i45;"),
        "v1 idleTimeout must participate in reqwest rcfg: {reqwest_v1}"
    );
    assert!(
        reqwest_v2.contains("|rcfg=i12;"),
        "v2 idleTimeout must participate in reqwest rcfg: {reqwest_v2}"
    );

    let h2_v1 = Http2ConnectionPool::pool_key_for_warmup(&v1);
    let h2_v2 = Http2ConnectionPool::pool_key_for_warmup(&v2);
    assert_ne!(
        h2_v1, h2_v2,
        "same-endpoint subsets must not share direct-H2 connections: {h2_v1} vs {h2_v2}"
    );

    let grpc_v1 = GrpcConnectionPool::pool_key_for_warmup(&v1);
    let grpc_v2 = GrpcConnectionPool::pool_key_for_warmup(&v2);
    assert_ne!(
        grpc_v1, grpc_v2,
        "same-endpoint subsets must not share native-gRPC connections: {grpc_v1} vs {grpc_v2}"
    );
}

/// Same backend host:port and same `upstream_subset` with divergent
/// `pool_http2_max_concurrent_streams` must produce distinct direct-H2 and
/// native-gRPC keys so a DestinationRule http2MaxRequests update cannot reuse
/// a connection built under the prior Hyper builder limit.
#[test]
fn same_subset_divergent_h2_caps_partition_direct_h2_and_grpc_keys() {
    let mut low = minimal_proxy();
    low.upstream_subset = Some("canary".to_string());
    low.pool_http2_max_concurrent_streams = Some(10);

    let mut high = minimal_proxy();
    high.upstream_subset = Some("canary".to_string());
    high.pool_http2_max_concurrent_streams = Some(40);

    let h2_low = Http2ConnectionPool::pool_key_for_warmup(&low);
    let h2_high = Http2ConnectionPool::pool_key_for_warmup(&high);
    assert_ne!(
        h2_low, h2_high,
        "same-subset divergent H2 caps must not share direct-H2 keys: {h2_low} vs {h2_high}"
    );
    assert!(
        h2_low.contains("|10|") && h2_high.contains("|40|"),
        "H2 keys must embed the configured stream caps: {h2_low} / {h2_high}"
    );

    let grpc_low = GrpcConnectionPool::pool_key_for_warmup(&low);
    let grpc_high = GrpcConnectionPool::pool_key_for_warmup(&high);
    assert_ne!(
        grpc_low, grpc_high,
        "same-subset divergent H2 caps must not share gRPC keys: {grpc_low} vs {grpc_high}"
    );
    assert!(
        grpc_low.contains("|10|") && grpc_high.contains("|40|"),
        "gRPC keys must embed the configured stream caps: {grpc_low} / {grpc_high}"
    );
}

/// Configured-versus-removed/default H2 caps must differ so DestinationRule
/// update/delete of maxConcurrentStreams retires the prior builder connection.
#[test]
fn h2_and_grpc_pool_keys_partition_configured_versus_default_h2_cap() {
    let mut configured = minimal_proxy();
    configured.upstream_subset = Some("v1".to_string());
    configured.pool_http2_max_concurrent_streams = Some(64);

    let mut removed = minimal_proxy();
    removed.upstream_subset = Some("v1".to_string());
    removed.pool_http2_max_concurrent_streams = None;

    let h2_configured = Http2ConnectionPool::pool_key_for_warmup(&configured);
    let h2_default = Http2ConnectionPool::pool_key_for_warmup(&removed);
    assert_ne!(
        h2_configured, h2_default,
        "configured vs removed H2 cap must not share direct-H2 keys: {h2_configured} vs {h2_default}"
    );
    assert!(
        h2_configured.contains("|64|") && h2_default.contains("|1000|"),
        "configured/default H2 keys must encode the effective stream cap: {h2_configured} / {h2_default}"
    );

    let grpc_configured = GrpcConnectionPool::pool_key_for_warmup(&configured);
    let grpc_default = GrpcConnectionPool::pool_key_for_warmup(&removed);
    assert_ne!(
        grpc_configured, grpc_default,
        "configured vs removed H2 cap must not share gRPC keys: {grpc_configured} vs {grpc_default}"
    );
    assert!(
        grpc_configured.contains("|64|") && grpc_default.contains("|1000|"),
        "configured/default gRPC keys must encode the effective stream cap: {grpc_configured} / {grpc_default}"
    );
}

/// Direct-H2 and gRPC keys encode `PoolConfig::for_proxy` stream caps, not the
/// raw per-proxy `Option`. Inheriting the process-wide global must share a
/// key with an explicit setting of that same number.
#[test]
fn h2_and_grpc_pool_keys_share_when_inherit_equals_explicit_global() {
    let global = PoolConfig::default();
    assert_eq!(global.http2_max_concurrent_streams, Some(1000));

    let inherit = minimal_proxy();
    assert!(inherit.pool_http2_max_concurrent_streams.is_none());

    let mut explicit = minimal_proxy();
    explicit.pool_http2_max_concurrent_streams = global.http2_max_concurrent_streams;

    assert_eq!(
        global.for_proxy(&inherit).http2_max_concurrent_streams,
        global.for_proxy(&explicit).http2_max_concurrent_streams,
    );
    assert_eq!(
        global.effective_http2_max_concurrent_streams(&inherit),
        global.effective_http2_max_concurrent_streams(&explicit),
    );

    let h2_inherit = Http2ConnectionPool::pool_key_for_warmup(&inherit);
    let h2_explicit = Http2ConnectionPool::pool_key_for_warmup(&explicit);
    assert_eq!(
        h2_inherit, h2_explicit,
        "inherit-global and explicit-global must share a direct-H2 key: {h2_inherit} vs {h2_explicit}"
    );
    assert!(
        h2_inherit.contains("|1000|"),
        "inherited default must encode the effective decimal, not `none`: {h2_inherit}"
    );

    let grpc_inherit = GrpcConnectionPool::pool_key_for_warmup(&inherit);
    let grpc_explicit = GrpcConnectionPool::pool_key_for_warmup(&explicit);
    assert_eq!(
        grpc_inherit, grpc_explicit,
        "inherit-global and explicit-global must share a gRPC key: {grpc_inherit} vs {grpc_explicit}"
    );
    assert!(
        grpc_inherit.contains("|1000|"),
        "inherited default must encode the effective decimal, not `none`: {grpc_inherit}"
    );
}

/// `apply_proxy_overrides` clamps a present stream cap with `.max(1)`, so
/// `Some(0)` and `Some(1)` must produce byte-identical H2/gRPC keys.
#[test]
fn h2_and_grpc_pool_keys_share_after_zero_clamp() {
    let global = PoolConfig::default();
    let mut zero = minimal_proxy();
    zero.pool_http2_max_concurrent_streams = Some(0);
    let mut one = minimal_proxy();
    one.pool_http2_max_concurrent_streams = Some(1);

    assert_eq!(
        global.for_proxy(&zero).http2_max_concurrent_streams,
        Some(1)
    );
    assert_eq!(global.for_proxy(&one).http2_max_concurrent_streams, Some(1));
    assert_eq!(
        Http2ConnectionPool::pool_key_for_warmup(&zero),
        Http2ConnectionPool::pool_key_for_warmup(&one),
        "Some(0) and Some(1) must share a direct-H2 key after clamp"
    );
    assert_eq!(
        GrpcConnectionPool::pool_key_for_warmup(&zero),
        GrpcConnectionPool::pool_key_for_warmup(&one),
        "Some(0) and Some(1) must share a gRPC key after clamp"
    );
    let h2_key = Http2ConnectionPool::pool_key_for_warmup(&zero);
    let h2mcs = h2_key.split('|').nth(4);
    assert_eq!(
        h2mcs,
        Some("1"),
        "clamped zero must encode 1, not 0: {h2_key}"
    );
}

/// A customized global layer must also collapse inherit vs explicit-equal,
/// encode `none` only when the effective cap is unlimited, and keep a
/// mismatched explicit value partitioned.
#[test]
fn h2_and_grpc_pool_keys_follow_custom_global_effective_stream_cap() {
    let mut global = PoolConfig {
        http2_max_concurrent_streams: Some(42),
        ..Default::default()
    };

    let inherit = minimal_proxy();
    let mut explicit_42 = minimal_proxy();
    explicit_42.pool_http2_max_concurrent_streams = Some(42);
    let mut explicit_1000 = minimal_proxy();
    explicit_1000.pool_http2_max_concurrent_streams = Some(1000);

    let h2_inherit = Http2ConnectionPool::pool_key_with_global(&inherit, None, &global);
    let h2_explicit_42 = Http2ConnectionPool::pool_key_with_global(&explicit_42, None, &global);
    let h2_explicit_1000 = Http2ConnectionPool::pool_key_with_global(&explicit_1000, None, &global);
    assert_eq!(h2_inherit, h2_explicit_42);
    assert_ne!(h2_inherit, h2_explicit_1000);
    assert!(h2_inherit.contains("|42|"), "{h2_inherit}");
    assert!(h2_explicit_1000.contains("|1000|"), "{h2_explicit_1000}");

    let grpc_inherit = GrpcConnectionPool::pool_key_with_global(&inherit, None, &global);
    let grpc_explicit_42 = GrpcConnectionPool::pool_key_with_global(&explicit_42, None, &global);
    assert_eq!(grpc_inherit, grpc_explicit_42);

    global.http2_max_concurrent_streams = None;
    let h2_unlimited = Http2ConnectionPool::pool_key_with_global(&inherit, None, &global);
    let grpc_unlimited = GrpcConnectionPool::pool_key_with_global(&inherit, None, &global);
    assert!(
        h2_unlimited.contains("|none|"),
        "unlimited effective cap must keep the none sentinel: {h2_unlimited}"
    );
    assert!(
        grpc_unlimited.contains("|none|"),
        "unlimited effective cap must keep the none sentinel: {grpc_unlimited}"
    );
}

// ---------------------------------------------------------------------------
// TLS-config cache keys are TLS identity, not per-endpoint pool keys
// ---------------------------------------------------------------------------

fn tls_cache_key(proxy: &Proxy) -> String {
    Http2ConnectionPool::tls_config_cache_key_for_warmup(proxy, None)
}

#[test]
fn tls_config_cache_key_ignores_host_port_dns_override_and_subset() {
    let mut host_a = minimal_proxy();
    host_a.backend_host = "10.0.0.1".to_string();
    host_a.backend_port = 8080;
    let mut host_b = host_a.clone();
    host_b.backend_host = "10.0.0.2".to_string();
    host_b.backend_port = 9090;

    assert_eq!(
        tls_cache_key(&host_a),
        tls_cache_key(&host_b),
        "TLS cache key must not partition on backend_host/backend_port"
    );
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&host_a),
        Http2ConnectionPool::pool_key_for_warmup(&host_b),
        "connection pool keys must still partition on host/port"
    );
    assert_ne!(
        GrpcConnectionPool::pool_key_for_warmup(&host_a),
        GrpcConnectionPool::pool_key_for_warmup(&host_b),
        "gRPC connection pool keys must still partition on host/port"
    );

    let mut dns = host_a.clone();
    dns.dns_override = Some("192.0.2.10".to_string());
    assert_eq!(
        tls_cache_key(&host_a),
        tls_cache_key(&dns),
        "TLS cache key must not partition on dns_override"
    );
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&host_a),
        Http2ConnectionPool::pool_key_for_warmup(&dns),
        "connection pool keys must still partition on dns_override"
    );

    let mut subset = host_a.clone();
    subset.upstream_subset = Some("v2".to_string());
    assert_eq!(
        tls_cache_key(&host_a),
        tls_cache_key(&subset),
        "TLS cache key must not partition on upstream_subset"
    );
    assert_ne!(
        Http2ConnectionPool::pool_key_for_warmup(&host_a),
        Http2ConnectionPool::pool_key_for_warmup(&subset),
        "connection pool keys must still partition on subset"
    );

    assert_eq!(
        GrpcConnectionPool::tls_config_cache_key_for_warmup(&host_a, None),
        GrpcConnectionPool::tls_config_cache_key_for_warmup(&host_b, None),
        "gRPC TLS cache key must match H2: host/port are not TLS identity"
    );
}

#[test]
fn tls_config_cache_key_partitions_on_resolved_tls_and_svid_generation() {
    let mut base = minimal_proxy();
    base.resolved_tls.server_ca_cert_path = Some("/certs/ca.pem".to_string());
    let mut other_ca = base.clone();
    other_ca.resolved_tls.server_ca_cert_path = Some("/certs/other-ca.pem".to_string());

    assert_ne!(
        tls_cache_key(&base),
        tls_cache_key(&other_ca),
        "distinct CA paths must partition the TLS cache"
    );

    let mut no_verify = base.clone();
    no_verify.resolved_tls.verify_server_cert = false;
    assert_ne!(
        tls_cache_key(&base),
        tls_cache_key(&no_verify),
        "verify flag must partition the TLS cache"
    );

    assert_ne!(
        Http2ConnectionPool::tls_config_cache_key_for_warmup(&base, Some(1)),
        Http2ConnectionPool::tls_config_cache_key_for_warmup(&base, Some(2)),
        "SVID generation must partition the TLS cache"
    );
    assert_eq!(
        Http2ConnectionPool::tls_config_cache_key_for_warmup(&base, Some(1)),
        GrpcConnectionPool::tls_config_cache_key_for_warmup(&base, Some(1)),
        "H2 and gRPC TLS cache keys must agree for the same trust identity"
    );
}

#[tokio::test]
async fn reqwest_tls_config_cache_key_ignores_host_when_direct_backend() {
    let pool = pool_with_defaults();
    let mut host_a = minimal_proxy();
    host_a.backend_scheme = Some(BackendScheme::Https);
    host_a.backend_host = "10.0.0.1".to_string();
    let mut host_b = host_a.clone();
    host_b.backend_host = "10.0.0.2".to_string();

    assert_eq!(
        pool.tls_config_cache_key_for_warmup(&host_a),
        pool.tls_config_cache_key_for_warmup(&host_b),
        "H3/reqwest TLS cache key must not partition on backend_host"
    );
    assert_ne!(
        pool.pool_key_for_warmup(&host_a),
        pool.pool_key_for_warmup(&host_b),
        "direct reqwest pool keys must still partition on host"
    );
}

#[test]
fn pool_key_host_port_prefix_reads_first_two_fields() {
    let key = Http2ConnectionPool::pool_key_for_warmup(&minimal_proxy());
    assert_eq!(
        pool_key_host_port_prefix(&key),
        Some("backend.example.com|8080|"),
        "prefix must be escaped_host|port|: {key}"
    );
    assert_eq!(pool_key_host_port_prefix("no-delimiter"), None);
}

// ---------------------------------------------------------------------------
// Config-reload reclaim: endpoint churn must not grow side maps unbounded
// ---------------------------------------------------------------------------

static INIT_CRYPTO: Once = Once::new();

fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = crate::ring_provider::provider().install_default();
    });
}

fn test_client_config() -> rustls::ClientConfig {
    let provider = Arc::new(ferrum_edge::fips::base_crypto_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth()
}

fn make_upstream(id: &str, targets: Vec<UpstreamTarget>) -> Upstream {
    let now = UtcTimestamp::now();
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        targets,
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: HashMap::new(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn make_target(host: &str, port: u16) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }
}

fn proxy_at(host: &str, port: u16) -> Proxy {
    let mut proxy = minimal_proxy();
    proxy.backend_host = host.to_string();
    proxy.backend_port = port;
    proxy
}

#[tokio::test]
async fn backend_tls_config_cache_shares_arc_across_hosts() {
    ensure_crypto_provider();
    let pool = Http2ConnectionPool::default();
    let cache = pool.backend_tls_config_cache();
    let builds = AtomicUsize::new(0);

    let mut first_arc = None;
    for i in 0..16 {
        let proxy = proxy_at(&format!("10.0.0.{i}"), 8080);
        let key = tls_cache_key(&proxy);
        let config = cache
            .get_or_try_build(key, || {
                builds.fetch_add(1, Ordering::Relaxed);
                Ok::<_, String>(test_client_config())
            })
            .expect("tls config");
        first_arc.get_or_insert(config);
    }

    assert_eq!(
        builds.load(Ordering::Relaxed),
        1,
        "identical trust configs must not rebuild per pod IP"
    );
    assert_eq!(cache.len(), 1);
    let first = first_arc.expect("inserted");
    let shared = cache
        .get_or_try_build(tls_cache_key(&proxy_at("10.0.0.99", 8080)), || {
            Ok::<_, String>(test_client_config())
        })
        .expect("shared lookup");
    assert!(Arc::ptr_eq(&first, &shared));
}

/// The H3 backend TLS lookup builds a cold miss once on the TLS source
/// executor: concurrent misses share one `Arc`, the result is cached, and no
/// build is left in flight.
#[tokio::test]
async fn h3_backend_tls_cold_misses_share_one_cached_build() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let proxy = minimal_proxy();

    let (first, second) = tokio::join!(
        pool.get_tls_config_for_backend(&proxy),
        pool.get_tls_config_for_backend(&proxy)
    );
    let first = first.expect("cold H3 backend TLS build");
    let second = second.expect("coalesced H3 backend TLS build");

    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.alpn_protocols, vec![b"h3".to_vec()]);
    let cache = pool.backend_tls_config_cache();
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.pending_builds(), 0);
}

/// Unreadable backend trust material still fails closed on the async path,
/// with the same diagnostic prefix, and the failure is not cached.
#[tokio::test]
async fn h3_backend_tls_cold_miss_with_missing_ca_fails_closed() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_ca = dir.path().join("missing-ca.pem");
    let missing_ca = missing_ca.to_str().expect("utf-8 temp path");
    let pool = pool_with_global_tls(None, None, Some(missing_ca), false);

    let error = pool
        .get_tls_config_for_backend(&minimal_proxy())
        .await
        .expect_err("a missing backend CA bundle must fail closed");
    assert!(
        error
            .to_string()
            .starts_with("Failed to build HTTP/3 backend TLS config"),
        "{error}"
    );
    // #6773: the failure is typed as a gateway-internal fault, so the native-H3
    // gRPC dispatch answers INTERNAL instead of UNAVAILABLE and keeps backend
    // health neutral.
    assert!(
        error
            .chain()
            .any(|cause| cause.is::<ferrum_edge::connection_pool::BackendTlsConfigUnavailable>()),
        "the TLS build failure must carry the typed marker: {error}"
    );
    assert!(ferrum_edge::http3::client::H3PoolError::pre_wire(error).is_gateway_internal());
    assert!(
        !ferrum_edge::http3::client::H3PoolError::pre_wire(anyhow::anyhow!("connection refused"))
            .is_gateway_internal()
    );
    let cache = pool.backend_tls_config_cache();
    assert!(cache.is_empty());
    assert_eq!(cache.pending_builds(), 0);
}

/// The reqwest pool builds its rustls config on the TLS source executor and
/// keeps the existing fail-closed error for unreadable trust material.
#[tokio::test]
async fn reqwest_cold_client_with_missing_ca_fails_closed() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_ca = dir.path().join("missing-ca.pem");
    let missing_ca = missing_ca.to_str().expect("utf-8 temp path");
    let pool = pool_with_global_tls(None, None, Some(missing_ca), false);

    let error = pool
        .get_client(&minimal_proxy())
        .await
        .expect_err("a missing backend CA bundle must fail closed");
    assert!(
        error
            .to_string()
            .starts_with("Failed to build reqwest backend TLS config"),
        "{error}"
    );
    let cache = pool.backend_reqwest_tls_config_cache();
    assert!(cache.is_empty(), "failures are never cached");
    assert_eq!(cache.pending_builds(), 0);
}

/// The reqwest pool caches its rustls config per TLS identity (plus ALPN
/// variant), so reqwest clients for two endpoints with the same trust material
/// share one cold build, and a backend TLS / CRL reload clears it.
#[tokio::test]
async fn reqwest_cold_clients_share_one_cached_rustls_build() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let first = proxy_at("10.0.0.1", 8080);
    let second = proxy_at("10.0.0.2", 8080);

    pool.get_client(&first).await.expect("first client");
    pool.get_client(&second).await.expect("second client");

    let tls_key = pool.tls_config_cache_key_for_warmup(&first);
    let cache = pool.backend_reqwest_tls_config_cache();
    assert_eq!(cache.len(), 1, "one rustls build per TLS identity");
    assert!(
        cache.contains_key(&format!("alpn=h2|{tls_key}"))
            || cache.contains_key(&format!("alpn=h1|{tls_key}")),
        "reqwest TLS cache key must be the TLS identity plus its ALPN variant"
    );
    assert_eq!(cache.pending_builds(), 0);

    pool.clear_backend_tls_config_cache();
    assert!(pool.backend_reqwest_tls_config_cache().is_empty());
}

fn https_proxy_at(host: &str, port: u16) -> Proxy {
    let mut proxy = proxy_at(host, port);
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    proxy
}

/// Config load / reload prebuilds the reqwest TLS config of every HTTPS proxy
/// (one build per TLS identity, in the ALPN variant its pool settings select),
/// so the first request is a cache hit rather than a cold build.
#[tokio::test]
async fn config_prebuild_warms_reqwest_tls_configs_per_identity() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let first = https_proxy_at("10.0.0.1", 8443);
    let second = https_proxy_at("10.0.0.2", 8443);
    let plaintext = proxy_at("10.0.0.3", 8080);
    let config = GatewayConfig {
        proxies: vec![first.clone(), second, plaintext],
        ..GatewayConfig::default()
    };

    pool.prebuild_tls_configs_from_config(&config).await;

    let tls_key = pool.tls_config_cache_key_for_warmup(&first);
    let cache = pool.backend_reqwest_tls_config_cache();
    assert_eq!(cache.len(), 1, "one prebuild per TLS identity");
    assert!(
        cache.contains_key(&format!("alpn=h2|{tls_key}")),
        "the prebuild must use the ALPN variant the pool settings select"
    );
    assert_eq!(cache.pending_builds(), 0);

    // The first request reuses the prebuilt config instead of building.
    pool.get_client(&first)
        .await
        .expect("client from prebuilt TLS");
    assert_eq!(pool.backend_reqwest_tls_config_cache().len(), 1);

    // A republication with nothing new is a no-op.
    pool.prebuild_tls_configs_from_config(&config).await;
    assert_eq!(pool.backend_reqwest_tls_config_cache().len(), 1);
}

/// Plaintext-only configs have no backend TLS to warm.
#[tokio::test]
async fn config_prebuild_skips_plaintext_proxies() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let config = GatewayConfig {
        proxies: vec![proxy_at("10.0.0.1", 8080)],
        ..GatewayConfig::default()
    };

    pool.prebuild_tls_configs_from_config(&config).await;

    assert!(pool.backend_reqwest_tls_config_cache().is_empty());
}

/// A prebuild that fails (here a missing CA bundle) caches nothing, leaving
/// the request path to fail closed exactly as before.
#[tokio::test]
async fn config_prebuild_failure_caches_nothing() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_ca = dir.path().join("missing-ca.pem");
    let missing_ca = missing_ca.to_str().expect("utf-8 temp path");
    let pool = pool_with_global_tls(None, None, Some(missing_ca), false);
    let config = GatewayConfig {
        proxies: vec![https_proxy_at("10.0.0.1", 8443)],
        ..GatewayConfig::default()
    };

    pool.prebuild_tls_configs_from_config(&config).await;

    let cache = pool.backend_reqwest_tls_config_cache();
    assert!(cache.is_empty(), "failures are never cached");
    assert_eq!(cache.pending_builds(), 0);
}

/// Two HTTPS proxies with distinct TLS identities: one only an older config
/// publication has, one the newer publication keeps.
fn removed_and_kept_https_proxies() -> (Proxy, Proxy) {
    let mut removed = https_proxy_at("10.0.0.1", 8443);
    removed.resolved_tls.verify_server_cert = false;
    let kept = https_proxy_at("10.0.0.2", 8443);
    (removed, kept)
}

fn single_proxy_config(proxy: &Proxy) -> GatewayConfig {
    GatewayConfig {
        proxies: vec![proxy.clone()],
        ..GatewayConfig::default()
    }
}

/// A newer config publication supersedes an older prebuild pass: the older
/// pass starts no further builds, so its config snapshot never warms an
/// identity the newer config dropped.
#[tokio::test]
async fn superseded_config_prebuild_pass_starts_no_builds() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let (removed, kept) = removed_and_kept_https_proxies();
    let stale_config = single_proxy_config(&removed);
    let current_config = single_proxy_config(&kept);

    let stale = pool.prebuild_tls_configs_from_config(&stale_config);
    let current = pool.prebuild_tls_configs_from_config(&current_config);
    stale.await;
    current.await;

    let removed_tls = pool.tls_config_cache_key_for_warmup(&removed);
    let removed_key = format!("alpn=h2|{removed_tls}");
    let kept_tls = pool.tls_config_cache_key_for_warmup(&kept);
    let kept_key = format!("alpn=h2|{kept_tls}");
    assert_ne!(removed_key, kept_key);
    let cache = pool.backend_reqwest_tls_config_cache();
    assert!(
        !cache.contains_key(&removed_key),
        "a superseded pass must not start builds"
    );
    assert!(
        cache.contains_key(&kept_key),
        "the newest pass still warms its identities"
    );
    assert_eq!(cache.pending_builds(), 0);
}

/// Background prebuild passes keep at most one alive: a newer publication
/// aborts the older pass, which releases its config snapshot, and only the
/// newest config is warmed.
#[tokio::test]
async fn spawned_config_prebuild_keeps_only_the_newest_pass() {
    ensure_crypto_provider();
    let pool = Arc::new(pool_with_defaults());
    let (removed, kept) = removed_and_kept_https_proxies();
    let stale_config = Arc::new(single_proxy_config(&removed));

    pool.spawn_tls_prebuild(Arc::clone(&stale_config));
    pool.spawn_tls_prebuild(Arc::new(single_proxy_config(&kept)));

    let removed_tls = pool.tls_config_cache_key_for_warmup(&removed);
    let removed_key = format!("alpn=h2|{removed_tls}");
    let kept_tls = pool.tls_config_cache_key_for_warmup(&kept);
    let kept_key = format!("alpn=h2|{kept_tls}");
    let cache = pool.backend_reqwest_tls_config_cache();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cache.contains_key(&kept_key) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the newest pass warms its identity");
    tokio::time::timeout(Duration::from_secs(10), async {
        while Arc::strong_count(&stale_config) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the superseded pass is aborted and drops its config");
    assert!(
        !cache.contains_key(&removed_key),
        "a superseded pass must not start builds"
    );
}

/// `wss://` backends reuse one cached rustls config per TLS identity instead
/// of building a connector for every upgrade; the config offers only HTTP/1.1,
/// and reload, SVID drain, and config retention manage it with the other
/// backend TLS caches.
#[tokio::test]
async fn websocket_backend_tls_config_is_cached_per_identity() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let first = https_proxy_at("10.0.0.1", 8443);
    let second = https_proxy_at("10.0.0.2", 8443);

    let a = pool
        .get_websocket_tls_config_for_backend(&first)
        .await
        .expect("first WebSocket TLS config");
    let b = pool
        .get_websocket_tls_config_for_backend(&second)
        .await
        .expect("second WebSocket TLS config");
    assert!(
        Arc::ptr_eq(&a, &b),
        "upgrades sharing trust material must share one cached config"
    );
    assert_eq!(
        a.alpn_protocols,
        vec![b"http/1.1".to_vec()],
        "the upgrade is spoken in HTTP/1.1, so a server without it must refuse by name"
    );
    let tls_key = pool.tls_config_cache_key_for_warmup(&first);
    let cache = pool.backend_websocket_tls_config_cache();
    assert_eq!(cache.len(), 1);
    assert!(cache.contains_key(&tls_key));
    assert!(
        pool.backend_reqwest_tls_config_cache().is_empty(),
        "the WebSocket cache must not be shared with the ALPN-bearing reqwest cache"
    );

    // Config retention drops identities no longer configured.
    pool.retain_live_tls_configs_from_config(&GatewayConfig {
        proxies: vec![first.clone()],
        ..GatewayConfig::default()
    });
    assert_eq!(pool.backend_websocket_tls_config_cache().len(), 1);
    pool.retain_live_tls_configs_from_config(&GatewayConfig::default());
    assert!(pool.backend_websocket_tls_config_cache().is_empty());

    // A backend TLS / CRL reload clears it.
    pool.get_websocket_tls_config_for_backend(&first)
        .await
        .expect("rebuilt WebSocket TLS config");
    assert_eq!(pool.backend_websocket_tls_config_cache().len(), 1);
    pool.clear_backend_tls_config_cache();
    assert!(pool.backend_websocket_tls_config_cache().is_empty());
}

/// A WebSocket TLS config that cannot be built fails closed and is not cached.
#[tokio::test]
async fn websocket_backend_tls_config_with_missing_ca_fails_closed() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_ca = dir.path().join("missing-ca.pem");
    let missing_ca = missing_ca.to_str().expect("utf-8 temp path");
    let pool = pool_with_global_tls(None, None, Some(missing_ca), false);

    let error = pool
        .get_websocket_tls_config_for_backend(&https_proxy_at("10.0.0.1", 8443))
        .await
        .expect_err("a missing backend CA bundle must fail closed");
    assert!(
        error
            .to_string()
            .starts_with("Failed to build WebSocket backend TLS config"),
        "{error}"
    );
    assert!(pool.backend_websocket_tls_config_cache().is_empty());
}

#[tokio::test]
async fn rr_counters_do_not_grow_unbounded_under_endpoint_churn() {
    let pool = Http2ConnectionPool::default();
    let live = proxy_at("10.0.0.1", 8080);
    let live_key = Http2ConnectionPool::pool_key_for_warmup(&live);

    for i in 1..=32 {
        pool.insert_rr_counter_for_tests(Http2ConnectionPool::pool_key_for_warmup(&proxy_at(
            &format!("10.0.0.{i}"),
            8080,
        )));
    }
    assert_eq!(pool.rr_counter_len(), 32);

    pool.retain_live_from_config(&GatewayConfig {
        proxies: vec![live.clone()],
        ..GatewayConfig::default()
    });

    assert_eq!(
        pool.rr_counter_len(),
        1,
        "withdrawn pod IPs must not retain rr_counters"
    );
    assert!(
        pool.contains_rr_counter(&live_key),
        "the still-configured endpoint must keep its rr_counter"
    );
}

#[tokio::test]
async fn rr_counters_keep_live_upstream_target_and_drop_churned_pods() {
    let pool = Http2ConnectionPool::default();
    let mut proxy = proxy_at("reviews.default.svc", 8080);
    proxy.upstream_id = Some("reviews".to_string());

    let live_target_key = Http2ConnectionPool::pool_key_for_warmup(&proxy_at("10.0.0.7", 8080));
    let stale_target_key = Http2ConnectionPool::pool_key_for_warmup(&proxy_at("10.0.0.8", 8080));
    let service_key = Http2ConnectionPool::pool_key_for_warmup(&proxy);

    pool.insert_rr_counter_for_tests(live_target_key.clone());
    pool.insert_rr_counter_for_tests(stale_target_key.clone());
    pool.insert_rr_counter_for_tests(service_key.clone());

    pool.retain_live_from_config(&GatewayConfig {
        proxies: vec![proxy],
        upstreams: vec![make_upstream(
            "reviews",
            vec![make_target("10.0.0.7", 8080)],
        )],
        ..GatewayConfig::default()
    });

    assert!(pool.contains_rr_counter(&live_target_key));
    assert!(pool.contains_rr_counter(&service_key));
    assert!(
        !pool.contains_rr_counter(&stale_target_key),
        "a withdrawn pod IP must lose its rr_counter"
    );
    assert_eq!(pool.rr_counter_len(), 2);
}

#[tokio::test]
async fn grpc_rr_counters_and_tls_cache_reclaim_stale_endpoints() {
    ensure_crypto_provider();
    let pool = GrpcConnectionPool::default();
    let live = proxy_at("10.0.0.1", 8080);
    let live_key = GrpcConnectionPool::pool_key_for_warmup(&live);

    for i in 1..=8 {
        pool.insert_rr_counter_for_tests(GrpcConnectionPool::pool_key_for_warmup(&proxy_at(
            &format!("10.1.0.{i}"),
            8080,
        )));
    }
    pool.insert_rr_counter_for_tests(live_key.clone());
    assert_eq!(pool.rr_counter_len(), 9);

    let cache = pool.backend_tls_config_cache();
    let live_tls = GrpcConnectionPool::tls_config_cache_key_for_warmup(&live, None);
    let mut stale_tls_proxy = live.clone();
    stale_tls_proxy.resolved_tls.server_ca_cert_path = Some("/certs/stale-ca.pem".to_string());
    let stale_tls = GrpcConnectionPool::tls_config_cache_key_for_warmup(&stale_tls_proxy, None);
    cache
        .get_or_try_build(live_tls.clone(), || Ok::<_, String>(test_client_config()))
        .expect("live tls");
    cache
        .get_or_try_build(stale_tls.clone(), || Ok::<_, String>(test_client_config()))
        .expect("stale tls");
    assert_eq!(cache.len(), 2);

    pool.retain_live_from_config(&GatewayConfig {
        proxies: vec![live],
        ..GatewayConfig::default()
    });

    assert_eq!(pool.rr_counter_len(), 1);
    assert!(pool.contains_rr_counter(&live_key));
    assert!(cache.contains_key(&live_tls));
    assert!(
        !cache.contains_key(&stale_tls),
        "withdrawn TLS identity must not stay cached"
    );
}

#[tokio::test]
async fn h2_tls_cache_retain_keeps_live_identity() {
    ensure_crypto_provider();
    let pool = Http2ConnectionPool::default();
    let live = minimal_proxy();
    let mut stale = live.clone();
    stale.resolved_tls.client_cert_path = Some("/certs/client.pem".to_string());
    stale.resolved_tls.client_key_path = Some("/certs/client.key".to_string());

    let cache = pool.backend_tls_config_cache();
    let live_key = tls_cache_key(&live);
    let stale_key = tls_cache_key(&stale);
    cache
        .get_or_try_build(live_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("live");
    cache
        .get_or_try_build(stale_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("stale");

    pool.retain_live_from_config(&GatewayConfig {
        proxies: vec![live],
        ..GatewayConfig::default()
    });

    assert!(cache.contains_key(&live_key));
    assert!(!cache.contains_key(&stale_key));
    assert_eq!(cache.len(), 1);
}

#[tokio::test]
async fn h3_tls_cache_retain_keeps_live_identity() {
    ensure_crypto_provider();
    let pool = pool_with_defaults();
    let live = minimal_proxy();
    let mut stale = live.clone();
    stale.resolved_tls.server_ca_cert_path = Some("/certs/stale-ca.pem".to_string());

    let cache = pool.backend_tls_config_cache();
    let live_key = pool.tls_config_cache_key_for_warmup(&live);
    let stale_key = pool.tls_config_cache_key_for_warmup(&stale);
    cache
        .get_or_try_build(live_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("live");
    cache
        .get_or_try_build(stale_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("stale");

    pool.retain_live_tls_configs_from_config(&GatewayConfig {
        proxies: vec![live],
        ..GatewayConfig::default()
    });

    assert!(cache.contains_key(&live_key));
    assert!(!cache.contains_key(&stale_key));
    assert_eq!(cache.len(), 1);
}

/// A build that starts under generation N, is paused while N is retired,
/// then finishes must still hand the caller a usable `Arc` without caching
/// the retired key. Current-generation and `svidg=static` keys stay cached.
/// Generation 0 is cacheable until a drain publishes retirement.
#[tokio::test]
async fn backend_tls_config_cache_late_insert_after_retire_is_not_cached() {
    ensure_crypto_provider();
    let cache = BackendTlsConfigCache::new();
    let proxy = minimal_proxy();
    let gen0_key = Http2ConnectionPool::tls_config_cache_key_for_warmup(&proxy, Some(0));
    let retired_key = Http2ConnectionPool::tls_config_cache_key_for_warmup(&proxy, Some(4));
    let live_key = Http2ConnectionPool::tls_config_cache_key_for_warmup(&proxy, Some(5));
    let static_key = Http2ConnectionPool::tls_config_cache_key_for_warmup(&proxy, None);

    let gen0 = cache
        .get_or_try_build(gen0_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("generation 0 is cacheable before any drain");
    assert!(cache.contains_key(&gen0_key));
    assert!(Arc::strong_count(&gen0) >= 1);

    let entered = Arc::new(Barrier::new(2));
    let released = Arc::new(Barrier::new(2));
    let cache_for_build = cache.clone();
    let retired_for_build = retired_key.clone();
    let handle = std::thread::spawn({
        let entered = Arc::clone(&entered);
        let released = Arc::clone(&released);
        move || {
            cache_for_build.get_or_try_build(retired_for_build, || {
                entered.wait();
                released.wait();
                Ok::<_, String>(test_client_config())
            })
        }
    });
    entered.wait();
    cache.drain_svid_generation(4);
    released.wait();
    let returned = handle
        .join()
        .expect("builder thread")
        .expect("in-flight build must still return an Arc");
    assert!(
        !cache.contains_key(&retired_key),
        "retired generation must not be re-inserted after the drain"
    );
    let usable = Arc::clone(&returned);
    assert!(Arc::ptr_eq(&returned, &usable));

    let live_builds = AtomicUsize::new(0);
    let live = cache
        .get_or_try_build(live_key.clone(), || {
            live_builds.fetch_add(1, Ordering::Relaxed);
            Ok::<_, String>(test_client_config())
        })
        .expect("current generation");
    let live_again = cache
        .get_or_try_build(live_key.clone(), || {
            live_builds.fetch_add(1, Ordering::Relaxed);
            Ok::<_, String>(test_client_config())
        })
        .expect("current generation hit");
    assert_eq!(live_builds.load(Ordering::Relaxed), 1);
    assert!(cache.contains_key(&live_key));
    assert!(Arc::ptr_eq(&live, &live_again));

    let static_builds = AtomicUsize::new(0);
    let static_cfg = cache
        .get_or_try_build(static_key.clone(), || {
            static_builds.fetch_add(1, Ordering::Relaxed);
            Ok::<_, String>(test_client_config())
        })
        .expect("static");
    let static_again = cache
        .get_or_try_build(static_key.clone(), || {
            static_builds.fetch_add(1, Ordering::Relaxed);
            Ok::<_, String>(test_client_config())
        })
        .expect("static hit");
    assert_eq!(static_builds.load(Ordering::Relaxed), 1);
    assert!(cache.contains_key(&static_key));
    assert!(Arc::ptr_eq(&static_cfg, &static_again));

    cache.drain_svid_generation(0);
    assert!(!cache.contains_key(&gen0_key));
    let gen0_late = cache
        .get_or_try_build(gen0_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("in-flight Arc for retired generation 0");
    assert!(
        !cache.contains_key(&gen0_key),
        "generation 0 must not re-enter the cache after drain(0)"
    );
    assert!(Arc::strong_count(&gen0_late) >= 1);

    let max_key = Http2ConnectionPool::tls_config_cache_key_for_warmup(&proxy, Some(u64::MAX));
    cache.drain_svid_generation(u64::MAX);
    let max_cfg = cache
        .get_or_try_build(max_key.clone(), || Ok::<_, String>(test_client_config()))
        .expect("in-flight Arc for retired u64::MAX");
    assert!(
        !cache.contains_key(&max_key),
        "u64::MAX retirement must not be encoded as an un-retired wrap"
    );
    assert!(Arc::strong_count(&max_cfg) >= 1);
}
