//! Tests for [`ProxyState::apply_incremental`] outcome semantics.
//!
//! Regression guard for the bug where the DB polling loop unconditionally
//! advanced `last_poll_at` after `apply_incremental` returned, even when the
//! patched config was rejected by validation. With the previous boolean
//! return type, callers could not distinguish "nothing to apply" from
//! "rejected by validation", so the cursor advanced past rows that needed
//! retry — and the 1-second `since_safe` margin was too narrow to ever
//! re-fetch them, leaving permanent divergence between DB and in-memory
//! config.
//!
//! These tests assert the three [`ConfigApplyOutcome`] variants are
//! returned correctly, and simulate a `last_poll_at` update logic identical
//! to the polling loop in `src/modes/database.rs` to verify the cursor only
//! advances on `Applied`/`Unchanged`, never on `Rejected`.

use crate::scaffolding::port_registry::TestSocket;

use std::{collections::HashMap, sync::Arc};

use base64::Engine;

use ferrum_edge::config::db_loader::{IncrementalResult, NamespacedResourceId};
use ferrum_edge::config::file_loader::load_config_from_file;
use ferrum_edge::config::gateway_trust::GatewayTrustBundleRecord;
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, Consumer, DispatchKind, GatewayConfig, LoadBalancerAlgorithm,
    PluginConfig, PluginScope, Proxy, Upstream, UpstreamTarget,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::identity::{
    TrustBundle as RuntimeTrustBundle, TrustBundleSet as RuntimeTrustBundleSet, TrustDomain,
};
use ferrum_edge::modes::mesh::config::{TrustBundle, TrustBundleSet};
use ferrum_edge::plugins::{PluginResult, ProxyProtocol, REQUEST_ID_METADATA_KEY, RequestContext};
use ferrum_edge::proxy::{ConfigApplyOutcome, GatewayTrustCommit, ProxyState};
use tempfile::TempDir;

use crate::scaffolding::ports::{BIND_DROP_SPAWN_ATTEMPTS, reserve_port};
use ferrum_edge::time_compat::UtcTimestamp;

const COUNTRY_MMDB_B64: &str = include_str!("../fixtures/maxmind/GeoIP2-Country-Test.mmdb.b64");

fn country_mmdb_bytes() -> Vec<u8> {
    let encoded: String = COUNTRY_MMDB_B64.lines().collect();
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("MaxMind fixture base64 decodes")
}

fn country_mmdb_with_country(replacement: &[u8; 2]) -> Vec<u8> {
    let mut bytes = country_mmdb_bytes();
    let mut replacements = 0;
    for offset in 0..bytes.len().saturating_sub(1) {
        if &bytes[offset..offset + 2] == b"SE" {
            bytes[offset..offset + 2].copy_from_slice(replacement);
            replacements += 1;
        }
    }
    assert!(replacements > 0, "fixture contains the SE country code");
    bytes
}

/// Minimal test proxy with safe defaults.
fn test_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Test Proxy {}", id)),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "localhost".to_string(),
        backend_port: 3000,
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
        resolved_tls: Default::default(),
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
        response_body_mode: Default::default(),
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
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        pending_limit_scope: None,
    }
}

fn test_consumer(id: &str, username: &str) -> Consumer {
    Consumer {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.to_string(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn test_plugin_config(id: &str, enabled: bool) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "stdout_logging".to_string(),
        config: serde_json::Value::Object(serde_json::Map::new()),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn test_upstream(id: &str, host: &str, port: u16) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        targets: vec![UpstreamTarget {
            host: host.to_string(),
            port,
            service_port_policy_key: None,
            weight: 100,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }],
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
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
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

/// Minimal `EnvConfig` for in-process `ProxyState` construction (file mode).
fn test_env_config() -> ferrum_edge::config::EnvConfig {
    ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::env_config::OperatingMode::File,
        log_level: "info".into(),
        enable_streaming_latency_tracking: false,
        proxy_http_port: 8000,
        proxy_https_port: 8443,
        frontend_tls_cert_path: None,
        frontend_tls_key_path: None,
        proxy_bind_address: "0.0.0.0".into(),
        admin_http_port: 9000,
        admin_https_port: 9443,
        admin_tls_cert_path: None,
        admin_tls_key_path: None,
        admin_bind_address: "0.0.0.0".into(),
        allow_insecure_admin_http: false,
        admin_jwt_secret: None,
        db_type: None,
        db_url: None,
        db_poll_interval: 30,
        db_rejected_delta_backoff_initial_seconds: 1,
        db_rejected_delta_backoff_max_seconds: 30,
        db_rejected_delta_full_reload_threshold: 3,
        db_tls_mode: None,
        db_tls_ca_cert_path: None,
        db_tls_client_cert_path: None,
        db_tls_client_key_path: None,
        file_config_path: Some("/tmp/test-config.json".into()),
        db_config_backup_path: None,
        db_failover_urls: Vec::new(),
        db_read_replica_url: None,
        cp_grpc_listen_addr: None,
        cp_dp_grpc_jwt_secret: None,
        dp_cp_grpc_urls: Vec::new(),
        dp_cp_failover_primary_retry_secs: 300,
        cp_grpc_tls_cert_path: None,
        cp_grpc_tls_key_path: None,
        cp_grpc_tls_client_ca_path: None,
        dp_grpc_tls_ca_cert_path: None,
        dp_grpc_tls_client_cert_path: None,
        dp_grpc_tls_client_key_path: None,
        dp_grpc_tls_no_verify: false,
        max_header_size_bytes: 32768,
        max_single_header_size_bytes: 16384,
        max_request_body_size_bytes: 10_485_760,
        max_response_body_size_bytes: 10_485_760,
        response_buffer_cutoff_bytes: 65_536,
        h2_coalesce_target_bytes: 131_072,
        dns_ttl_override: None,
        dns_overrides: HashMap::new(),
        dns_resolver_address: None,
        dns_resolver_hosts_file: None,
        dns_order: None,
        dns_min_ttl: 5,
        dns_stale_ttl: 3600,
        dns_error_ttl: 1,
        dns_failed_retry_interval: 10,
        dns_warmup_concurrency: 500,
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        tls_ca_bundle_path: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        frontend_tls_client_ca_bundle_path: None,
        admin_tls_client_ca_bundle_path: None,
        tls_no_verify: false,
        admin_read_only: false,
        admin_audit_enabled: false,
        admin_tls_no_verify: false,
        enable_http3: false,
        http3_idle_timeout: 30,
        http3_max_streams: 1000,
        http3_stream_receive_window: 8_388_608,
        http3_receive_window: 33_554_432,
        http3_send_window: 8_388_608,
        http3_connections_per_backend: 4,
        http3_pool_idle_timeout_seconds: 120,
        pool_cleanup_interval_seconds: 30,
        tcp_idle_timeout_seconds: 300,
        udp_max_sessions: 10_000,
        udp_cleanup_interval_seconds: 10,
        tls_min_version: "1.2".into(),
        tls_max_version: "1.3".into(),
        tls_cipher_suites: None,
        tls_prefer_server_cipher_order: true,
        tls_curves: None,
        tls_session_cache_size: 4096,
        stream_proxy_bind_address: "0.0.0.0".into(),
        admin_allowed_cidrs: String::new(),
        trusted_proxies: String::new(),
        dns_cache_max_size: 10_000,
        dns_slow_threshold_ms: None,
        real_ip_header: None,
        dtls_cert_path: None,
        dtls_key_path: None,
        dtls_client_ca_cert_path: None,
        plugin_http_slow_threshold_ms: 1000,
        admin_restore_max_body_size_mib: 100,
        migrate_action: "up".into(),
        migrate_dry_run: false,
        worker_threads: None,
        blocking_threads: None,
        max_connections: 0,
        tcp_listen_backlog: 2048,
        server_http2_max_concurrent_streams: 250,
        ..Default::default()
    }
}

fn proxy_state_with_config(config: GatewayConfig) -> ProxyState {
    proxy_state_with_config_and_mode(config, ferrum_edge::config::env_config::OperatingMode::File)
}

fn proxy_state_with_config_and_mode(
    config: GatewayConfig,
    mode: ferrum_edge::config::env_config::OperatingMode,
) -> ProxyState {
    let mut env_config = test_env_config();
    env_config.mode = mode;
    proxy_state_with_config_and_env(config, env_config)
}

fn proxy_state_with_config_and_env(
    mut config: GatewayConfig,
    env_config: ferrum_edge::config::EnvConfig,
) -> ProxyState {
    // Production loaders normalize before `ProxyState::new`. Without that, the
    // stored snapshot keeps Default `resolved_tls` (verify=false) while the
    // first `apply_incremental` re-resolves verify=true and falsely rebuilds
    // the route table on plugin-only deltas.
    config.normalize_fields();
    let dns_cache = DnsCache::new(DnsConfig {
        global_overrides: HashMap::new(),
        resolver_addresses: None,
        hosts_file_path: None,
        dns_order: None,
        ttl_override_seconds: None,
        min_ttl_seconds: 5,
        stale_ttl_seconds: 3600,
        error_ttl_seconds: 1,
        max_cache_size: 10_000,
        warmup_concurrency: 500,
        backend_allow_ips: ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        slow_threshold_ms: None,
        refresh_threshold_percent: 90,
        failed_retry_interval_seconds: 10,
        try_tcp_on_error: true,
        num_concurrent_reqs: 3,
        max_active_requests: 512,
        max_concurrent_refreshes: 64,
        shard_amount: 0,
    });
    let (state, _health_check_handles) =
        ProxyState::new(config, dns_cache, env_config, None, None).unwrap();
    state
}

fn empty_proxy_state() -> ProxyState {
    proxy_state_with_config(GatewayConfig::default())
}

fn empty_delta_at(poll_timestamp: UtcTimestamp) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp,
    }
}

fn delta_with_proxy(proxy: Proxy, poll_timestamp: UtcTimestamp) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![proxy],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp,
    }
}

fn delta_with_plugin(
    plugin_config: PluginConfig,
    poll_timestamp: UtcTimestamp,
) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![plugin_config],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_empty_candidate_returns_unchanged() {
    let state = empty_proxy_state();
    let outcome = state.update_config(GatewayConfig::default());
    assert_eq!(outcome, ConfigApplyOutcome::Unchanged);
    assert!(
        state.config.load().proxies.is_empty(),
        "unchanged full candidate must not mutate runtime config"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_empty_candidate_is_stored_as_the_delta_base() {
    // Issue #7571: an accepted empty snapshot is still the document every
    // later resource delta is applied to. Dropping it kept the startup
    // default `version` / `known_namespaces` / `loaded_at`, so a DP whose first
    // CP snapshot was empty never matched an equivalent fallback CP snapshot.
    let state = empty_proxy_state();
    let committed = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let candidate = GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        loaded_at: committed,
        ..GatewayConfig::default()
    };

    assert_eq!(
        state.update_config(candidate),
        ConfigApplyOutcome::Unchanged,
        "an empty-to-empty apply publishes no new resource generation"
    );
    let stored = state.config.load_full();
    assert_eq!(stored.version, "1");
    assert_eq!(stored.known_namespaces, vec!["ferrum".to_string()]);
    assert_eq!(stored.loaded_at, committed);

    let delta_at = "2026-07-01T12:01:00Z".parse::<UtcTimestamp>().unwrap();
    let outcome = state
        .apply_incremental(delta_with_proxy(test_proxy("r1", "/r1"), delta_at))
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    let patched = state.config.load_full();
    assert_eq!(patched.proxies.len(), 1);
    assert_eq!(
        patched.version, "1",
        "the delta must patch the stored snapshot, not the startup default"
    );
    assert_eq!(patched.known_namespaces, vec!["ferrum".to_string()]);
    assert_eq!(patched.loaded_at, delta_at);
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_empty_resource_mesh_update_reaches_the_request_epoch() {
    // The empty-snapshot fast path stores its candidate without publishing a
    // request epoch, so it is limited to metadata-only differences. A
    // resource-free candidate whose mesh block changed must be published like
    // any other request-visible change: the stored document and the request
    // epoch must agree.
    let state = empty_proxy_state();
    let mesh = ferrum_edge::modes::mesh::config::MeshConfig {
        istio_root_namespace: "mesh-root".to_string(),
        ..Default::default()
    };
    let candidate = GatewayConfig {
        version: "1".to_string(),
        mesh: Some(Box::new(mesh.clone())),
        ..GatewayConfig::default()
    };

    let outcome = state.update_config(candidate);
    assert!(
        outcome.accepted(),
        "mesh-only candidate must be accepted: {outcome:?}"
    );
    assert_eq!(
        state.config.load().mesh.as_deref(),
        Some(&mesh),
        "the stored document must carry the new mesh block"
    );
    assert_eq!(
        state.request_epoch.load().config().mesh.as_deref(),
        Some(&mesh),
        "the request epoch must serve the same mesh block as the stored document"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_publishes_trust_only_create_rotation_and_revocation() {
    let state = empty_proxy_state();
    let authority = {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "trust-only-publication");
        let cert = params.self_signed(&key).unwrap();
        base64::engine::general_purpose::STANDARD.encode(cert.der())
    };
    let bundle = TrustBundleSet {
        local: TrustBundle {
            trust_domain: TrustDomain::new("cluster.local").unwrap(),
            x509_authorities: vec![authority],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        },
        federated: Vec::new(),
    };
    let mut record = GatewayTrustBundleRecord::new("ferrum", "ferrum", bundle);
    record.revision = 1;

    let created = GatewayConfig {
        gateway_trust_bundles: vec![record.clone()],
        ..Default::default()
    };
    assert_eq!(state.update_config(created), ConfigApplyOutcome::Applied);
    assert_eq!(state.config.load().gateway_trust_bundles[0].revision, 1);

    record.revision = 2;
    let rotated = GatewayConfig {
        gateway_trust_bundles: vec![record],
        ..Default::default()
    };
    assert_eq!(state.update_config(rotated), ConfigApplyOutcome::Applied);
    assert_eq!(state.config.load().gateway_trust_bundles[0].revision, 2);

    assert_eq!(
        state.update_config(GatewayConfig::default()),
        ConfigApplyOutcome::Applied
    );
    assert!(state.config.load().gateway_trust_bundles.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial(country_mmdb_validation_handoff)]
async fn update_config_applies_accepted_mmdb_only_reload_without_config_delta() {
    let directory = TempDir::new().unwrap();
    let mmdb_path = directory.path().join("country.mmdb");
    let config_path = directory.path().join("ferrum.json");
    let original_bytes = country_mmdb_bytes();
    std::fs::write(&mmdb_path, &original_bytes).unwrap();

    let config = GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![test_proxy("geo-proxy", "/geo")],
        plugin_configs: vec![
            PluginConfig {
                labels: Default::default(),
                id: "geo-policy".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "geo_restriction".to_string(),
                config: serde_json::json!({
                    "db_path": mmdb_path.to_str().unwrap(),
                    "deny_countries": ["SE"],
                    "on_lookup_failure": "deny"
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            test_plugin_config("unrelated-logging", true),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let load = || {
        load_config_from_file(
            config_path.to_str().unwrap(),
            30,
            &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
            "ferrum",
        )
        .unwrap()
    };

    let state = proxy_state_with_config(load());
    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let unrelated_before = plugins
        .iter()
        .find(|plugin| plugin.name() == "stdout_logging")
        .cloned()
        .unwrap();
    let mut before = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut before).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    let replacement_bytes = country_mmdb_with_country(b"US");
    assert_eq!(replacement_bytes.len(), original_bytes.len());
    std::fs::write(&mmdb_path, replacement_bytes).unwrap();
    assert_eq!(state.update_config(load()), ConfigApplyOutcome::Applied);

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let unrelated_after = plugins
        .iter()
        .find(|plugin| plugin.name() == "stdout_logging")
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&unrelated_before, unrelated_after));
    let mut after = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut after).await,
        PluginResult::Continue
    ));
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial(country_mmdb_validation_handoff)]
async fn incremental_preloads_geo_for_adaptive_route_rebuild_scope_expansion() {
    let directory = TempDir::new().unwrap();
    let mmdb_path = directory.path().join("country.mmdb");
    std::fs::write(&mmdb_path, country_mmdb_bytes()).unwrap();

    let mut p1 = test_proxy("adaptive-route-1", "/one");
    let mut p2 = test_proxy("adaptive-route-2", "/two");
    p2.plugins.push(
        serde_json::from_value(serde_json::json!({"plugin_config_id": "geo-policy"})).unwrap(),
    );
    let config = GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![p1.clone(), p2],
        plugin_configs: vec![
            PluginConfig {
                labels: Default::default(),
                id: "adaptive-policy".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "adaptive_concurrency".to_string(),
                config: serde_json::json!({
                    "min_limit": 1,
                    "initial_limit": 2,
                    "max_limit": 2,
                    "shadow_mode": true
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            PluginConfig {
                labels: Default::default(),
                id: "geo-policy".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "geo_restriction".to_string(),
                config: serde_json::json!({
                    "db_path": mmdb_path.to_str().unwrap(),
                    "deny_countries": ["SE"],
                    "on_lookup_failure": "allow"
                }),
                scope: PluginScope::Proxy,
                proxy_id: Some("adaptive-route-2".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let state = proxy_state_with_config(config);

    // Only proxy 1 appears in the prospective ConfigDelta. Its destination
    // change alters the global adaptive-concurrency route definition, which
    // expands the actual plugin rebuild scope to every proxy, including proxy
    // 2's geo policy. Remove the file so the accepted off-thread handoff must
    // carry a lookup-failure result; a synchronous fallback is forbidden by
    // the incremental build session and would reject this update.
    std::fs::remove_file(&mmdb_path).unwrap();
    p1.backend_host = "replacement.local".to_string();
    p1.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state
        .apply_incremental(delta_with_proxy(p1, UtcTimestamp::now()))
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "adaptive-route-2", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let mut request = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/two".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut request).await,
        PluginResult::Continue
    ));
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial(country_mmdb_validation_handoff)]
async fn incremental_preloaded_geo_handoff_normalizes_padded_db_path() {
    let directory = TempDir::new().unwrap();
    let mmdb_path = directory.path().join("country.mmdb");
    std::fs::write(&mmdb_path, country_mmdb_bytes()).unwrap();
    let padded_path = format!("  {}\t", mmdb_path.to_str().unwrap());

    let mut proxy = test_proxy("geo-proxy", "/geo");
    proxy.plugins.push(
        serde_json::from_value(serde_json::json!({"plugin_config_id": "geo-policy"})).unwrap(),
    );
    let geo_policy = PluginConfig {
        labels: Default::default(),
        id: "geo-policy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "geo_restriction".to_string(),
        config: serde_json::json!({
            "db_path": padded_path,
            "deny_countries": ["US"],
            "on_lookup_failure": "deny"
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy.id.clone()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = proxy_state_with_config(GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![proxy],
        plugin_configs: vec![geo_policy.clone()],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    });

    let mut updated_policy = geo_policy;
    updated_policy.config["deny_countries"] = serde_json::json!(["SE"]);
    updated_policy.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    assert_eq!(
        state
            .apply_incremental(delta_with_plugin(updated_policy, UtcTimestamp::now()))
            .await,
        ConfigApplyOutcome::Applied,
        "the incremental PreloadedOnly cache stage must claim the trimmed validation handoff"
    );

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let mut request = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut request).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial(country_mmdb_validation_handoff)]
async fn incremental_geo_refresh_preserves_out_of_scope_policy_snapshot() {
    let directory = TempDir::new().unwrap();
    let first_mmdb_path = directory.path().join("first.mmdb");
    let second_mmdb_path = directory.path().join("second.mmdb");
    std::fs::write(&first_mmdb_path, country_mmdb_bytes()).unwrap();
    std::fs::write(&second_mmdb_path, country_mmdb_bytes()).unwrap();

    let mut first_proxy = test_proxy("first-geo-proxy", "/first");
    first_proxy.plugins.push(
        serde_json::from_value(serde_json::json!({"plugin_config_id": "first-geo-policy"}))
            .unwrap(),
    );
    let mut second_proxy = test_proxy("second-geo-proxy", "/second");
    second_proxy.plugins.push(
        serde_json::from_value(serde_json::json!({"plugin_config_id": "second-geo-policy"}))
            .unwrap(),
    );
    let first_policy = PluginConfig {
        labels: Default::default(),
        id: "first-geo-policy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "geo_restriction".to_string(),
        config: serde_json::json!({
            "db_path": first_mmdb_path.to_str().unwrap(),
            "deny_countries": ["US"],
            "on_lookup_failure": "deny"
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(first_proxy.id.clone()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let second_policy = PluginConfig {
        labels: Default::default(),
        id: "second-geo-policy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "geo_restriction".to_string(),
        config: serde_json::json!({
            "db_path": second_mmdb_path.to_str().unwrap(),
            "deny_countries": ["SE"],
            "on_lookup_failure": "deny"
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(second_proxy.id.clone()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let state = proxy_state_with_config(GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![first_proxy, second_proxy],
        plugin_configs: vec![first_policy.clone(), second_policy],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    });
    let unaffected_before = state
        .plugin_cache
        .request_view("ferrum", "second-geo-proxy", ProxyProtocol::Http)
        .plugins()
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .cloned()
        .unwrap();

    std::fs::write(&second_mmdb_path, b"corrupt replacement").unwrap();
    let mut updated_first_policy = first_policy;
    updated_first_policy.config["deny_countries"] = serde_json::json!(["SE"]);
    updated_first_policy.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    assert_eq!(
        state
            .apply_incremental(delta_with_plugin(updated_first_policy, UtcTimestamp::now()))
            .await,
        ConfigApplyOutcome::Applied,
        "an out-of-scope corrupt MMDB must not reject another geo policy's delta"
    );

    let selected_plugins = state
        .plugin_cache
        .request_view("ferrum", "first-geo-proxy", ProxyProtocol::Http)
        .plugins();
    let selected_after = selected_plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let mut selected_request = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/first".to_string(),
    );
    assert!(matches!(
        selected_after
            .on_request_received(&mut selected_request)
            .await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "second-geo-proxy", ProxyProtocol::Http)
        .plugins();
    let unaffected_after = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&unaffected_before, unaffected_after));
    let mut request = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/second".to_string(),
    );
    assert!(matches!(
        unaffected_after.on_request_received(&mut request).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn dp_full_snapshots_refresh_mmdb_with_and_without_serialized_delta() {
    let directory = TempDir::new().unwrap();
    let mmdb_path = directory.path().join("country.mmdb");
    let config = GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![test_proxy("geo-proxy", "/geo")],
        plugin_configs: vec![
            PluginConfig {
                labels: Default::default(),
                id: "geo-policy".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "geo_restriction".to_string(),
                config: serde_json::json!({
                    "db_path": mmdb_path.to_str().unwrap(),
                    "deny_countries": ["SE"],
                    "on_lookup_failure": "allow"
                }),
                scope: PluginScope::Global,
                proxy_id: None,
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            test_plugin_config("unrelated-logging", true),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let mut candidate = config.clone();
    candidate
        .consumers
        .push(test_consumer("unrelated-consumer", "unrelated-user"));
    let state = proxy_state_with_config_and_mode(
        config,
        ferrum_edge::config::env_config::OperatingMode::DataPlane,
    );

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let unrelated_before = plugins
        .iter()
        .find(|plugin| plugin.name() == "stdout_logging")
        .cloned()
        .unwrap();
    let mut before = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut before).await,
        PluginResult::Continue
    ));

    std::fs::write(&mmdb_path, country_mmdb_bytes()).unwrap();
    assert_eq!(
        state.update_config(candidate.clone()),
        ConfigApplyOutcome::Applied,
        "a DP full snapshot with an unrelated delta must refresh node-local plugin files"
    );

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let unrelated_after_delta = plugins
        .iter()
        .find(|plugin| plugin.name() == "stdout_logging")
        .cloned()
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &unrelated_before,
        &unrelated_after_delta
    ));
    let mut after = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut after).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    let rejecting_geo_after_delta = Arc::clone(geo);

    std::fs::remove_file(&mmdb_path).unwrap();
    let mut missing_candidate = candidate.clone();
    missing_candidate.consumers.push(test_consumer(
        "second-unrelated-consumer",
        "second-unrelated-user",
    ));
    assert_eq!(
        state.update_config(missing_candidate),
        ConfigApplyOutcome::Applied,
        "an unrelated DP full snapshot must not replace a loaded MMDB with a missing fail-open plugin"
    );

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    assert!(
        !Arc::ptr_eq(&rejecting_geo_after_delta, geo),
        "the refresh still rebuilds the instance from the incoming config; only the validated \
         snapshot is retained"
    );
    let mut after_missing_refresh = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut after_missing_refresh).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    std::fs::write(&mmdb_path, country_mmdb_with_country(b"US")).unwrap();
    assert_eq!(
        state.update_config(candidate),
        ConfigApplyOutcome::Applied,
        "an unchanged DP full snapshot must also refresh node-local plugin files"
    );

    let plugins = state
        .plugin_cache
        .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
        .plugins();
    let geo = plugins
        .iter()
        .find(|plugin| plugin.name() == "geo_restriction")
        .unwrap();
    let unrelated_after_no_delta = plugins
        .iter()
        .find(|plugin| plugin.name() == "stdout_logging")
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &unrelated_after_delta,
        unrelated_after_no_delta
    ));
    let mut after_replacement = RequestContext::new(
        "89.160.20.112".to_string(),
        "GET".to_string(),
        "/geo".to_string(),
    );
    assert!(matches!(
        geo.on_request_received(&mut after_replacement).await,
        PluginResult::Continue
    ));
}

/// A DP full snapshot that changes the geo policy while the node-local `.mmdb`
/// is temporarily unreadable must apply the *incoming* policy over the retained
/// last-known-good snapshot. Preserving the previous instance wholesale would
/// silently keep stale `allow_countries`/`deny_countries`/`on_lookup_failure`
/// while still reporting the update as `Applied`.
///
/// Retention is keyed on `db_path`, so a snapshot repointed at a different file
/// is never inherited: that instance falls back to `on_lookup_failure` exactly
/// as the documented first-load behavior does.
#[tokio::test(flavor = "multi_thread")]
async fn dp_full_snapshot_applies_new_geo_policy_over_retained_mmdb() {
    let directory = TempDir::new().unwrap();
    let mmdb_path = directory.path().join("country.mmdb");
    std::fs::write(&mmdb_path, country_mmdb_bytes()).unwrap();

    let geo_plugin_config = |config: serde_json::Value| PluginConfig {
        labels: Default::default(),
        id: "geo-policy".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "geo_restriction".to_string(),
        config,
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let geo_request = || {
        RequestContext::new(
            "89.160.20.112".to_string(),
            "GET".to_string(),
            "/geo".to_string(),
        )
    };
    let live_geo_plugin = |state: &ProxyState| {
        state
            .plugin_cache
            .request_view("ferrum", "geo-proxy", ProxyProtocol::Http)
            .plugins()
            .iter()
            .find(|plugin| plugin.name() == "geo_restriction")
            .cloned()
            .unwrap()
    };

    let config = GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![test_proxy("geo-proxy", "/geo")],
        plugin_configs: vec![geo_plugin_config(serde_json::json!({
            "db_path": mmdb_path.to_str().unwrap(),
            "deny_countries": ["SE"],
            "on_lookup_failure": "allow"
        }))],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let state = proxy_state_with_config_and_mode(
        config.clone(),
        ferrum_edge::config::env_config::OperatingMode::DataPlane,
    );

    // The snapshot resolves 89.160.20.112 to SE, which the initial policy denies.
    let geo = live_geo_plugin(&state);
    assert!(matches!(
        geo.on_request_received(&mut geo_request()).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    // The file disappears and the policy simultaneously stops denying SE. The
    // retained snapshot still resolves the IP, but the *new* policy governs, so
    // the request is now allowed.
    std::fs::remove_file(&mmdb_path).unwrap();
    let mut repolicied = config.clone();
    repolicied.plugin_configs = vec![geo_plugin_config(serde_json::json!({
        "db_path": mmdb_path.to_str().unwrap(),
        "deny_countries": ["US"],
        "on_lookup_failure": "allow"
    }))];
    assert_eq!(
        state.update_config(repolicied.clone()),
        ConfigApplyOutcome::Applied
    );
    let geo = live_geo_plugin(&state);
    assert!(
        matches!(
            geo.on_request_received(&mut geo_request()).await,
            PluginResult::Continue
        ),
        "a geo policy change applied while the .mmdb was unavailable must take effect rather than \
         silently preserving the previous instance's deny list"
    );

    // Tightening the policy while the file is still unavailable must also take
    // effect: SE is denied again, resolved from the retained snapshot.
    let mut retightened = config.clone();
    retightened.plugin_configs = vec![geo_plugin_config(serde_json::json!({
        "db_path": mmdb_path.to_str().unwrap(),
        "deny_countries": ["SE"],
        "on_lookup_failure": "allow"
    }))];
    assert_eq!(
        state.update_config(retightened),
        ConfigApplyOutcome::Applied
    );
    let geo = live_geo_plugin(&state);
    assert!(matches!(
        geo.on_request_received(&mut geo_request()).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    // Repointing `db_path` at a different, absent file must not inherit the
    // retained snapshot: with no resolvable country the instance follows the
    // configured `on_lookup_failure` fallback, here `deny`.
    let repointed_path = directory.path().join("other-country.mmdb");
    let mut repointed = config.clone();
    repointed.plugin_configs = vec![geo_plugin_config(serde_json::json!({
        "db_path": repointed_path.to_str().unwrap(),
        "deny_countries": ["US"],
        "on_lookup_failure": "deny"
    }))];
    assert_eq!(state.update_config(repointed), ConfigApplyOutcome::Applied);
    let geo = live_geo_plugin(&state);
    assert!(
        matches!(
            geo.on_request_received(&mut geo_request()).await,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "a repointed db_path must fall back to on_lookup_failure, never inherit the previous \
         file's snapshot"
    );

    // Once a file exists at the new path its own snapshot is adopted: the IP
    // resolves to SE again, which the repointed policy denies. Use
    // `on_lookup_failure: allow` so a 403 can only come from that successful SE
    // lookup — a reader-less miss would Continue instead.
    std::fs::write(&repointed_path, country_mmdb_bytes()).unwrap();
    let mut repointed_present = config.clone();
    repointed_present.plugin_configs = vec![geo_plugin_config(serde_json::json!({
        "db_path": repointed_path.to_str().unwrap(),
        "deny_countries": ["SE"],
        "on_lookup_failure": "allow"
    }))];
    assert_eq!(
        state.update_config(repointed_present),
        ConfigApplyOutcome::Applied
    );
    let geo = live_geo_plugin(&state);
    assert!(
        matches!(
            geo.on_request_received(&mut geo_request()).await,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "a newly available repointed db_path must load its own snapshot; with \
         on_lookup_failure=allow, 403 proves SE was resolved rather than a \
         reader-less lookup failure"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_rejected_candidate_reports_rejected() {
    let state = empty_proxy_state();

    let mut p1 = test_proxy("p1", "/dup");
    let mut p2 = test_proxy("p2", "/dup");
    p1.hosts = vec![];
    p2.hosts = vec![];

    let candidate = GatewayConfig {
        proxies: vec![p1, p2],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let outcome = state.update_config(candidate);

    assert!(matches!(outcome, ConfigApplyOutcome::Rejected { .. }));
    assert!(
        state.config.load().proxies.is_empty(),
        "rejected full candidate must not mutate runtime config"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_quarantines_invalid_hmac_credentials_before_full_snapshot_swap() {
    let state = empty_proxy_state();
    let shared_secret = "shared-hmac-secret-at-least-32-characters";
    let mut first = test_consumer("c1", "alice");
    first.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": shared_secret}]),
    );
    let mut duplicate = test_consumer("c2", "bob");
    duplicate.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": shared_secret}]),
    );
    let mut weak = test_consumer("c3", "carol");
    weak.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": "too-short"}]),
    );
    let mut malformed = test_consumer("c4", "dave");
    malformed.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{
            "secret": "strong-hmac-secret-at-least-32-characters",
            "unexpected": true
        }]),
    );

    let outcome = state.update_config(GatewayConfig {
        consumers: vec![first, duplicate, weak, malformed],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    });

    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    let config = state.config.load();
    assert!(config.consumers[0].has_credential("hmac_auth"));
    assert!(!config.consumers[1].has_credential("hmac_auth"));
    assert!(!config.consumers[2].has_credential("hmac_auth"));
    assert!(!config.consumers[3].has_credential("hmac_auth"));
}

#[tokio::test(flavor = "multi_thread")]
async fn update_config_preserves_same_hmac_secret_across_namespaces() {
    let state = empty_proxy_state();
    let shared_secret = "namespace-reusable-hmac-secret-at-least-32-characters";
    let mut tenant_a = test_consumer("c1", "alice");
    tenant_a.namespace = "tenant-a".to_string();
    tenant_a.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": shared_secret}]),
    );
    let mut tenant_b = test_consumer("c2", "bob");
    tenant_b.namespace = "tenant-b".to_string();
    tenant_b.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": shared_secret}]),
    );

    assert_eq!(
        state.update_config(GatewayConfig {
            consumers: vec![tenant_a, tenant_b],
            loaded_at: UtcTimestamp::now(),
            ..GatewayConfig::default()
        }),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .config
            .load()
            .consumers
            .iter()
            .all(|consumer| consumer.has_credential("hmac_auth"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn full_snapshot_rehydrates_quarantined_hmac_after_conflict_repair() {
    let state = empty_proxy_state();
    let original_secret = "shared-hmac-secret-at-least-32-characters";
    let mut first = test_consumer("c1", "alice");
    first.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": original_secret}]),
    );
    let mut second = test_consumer("c2", "bob");
    second.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": original_secret}]),
    );
    assert_eq!(
        state.update_config(GatewayConfig {
            consumers: vec![first, second],
            loaded_at: UtcTimestamp::now(),
            ..GatewayConfig::default()
        }),
        ConfigApplyOutcome::Applied
    );
    assert!(!state.config.load().consumers[1].has_credential("hmac_auth"));

    let mut repaired_first = test_consumer("c1", "alice");
    repaired_first.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": "rotated-hmac-secret-at-least-32-characters"}]),
    );
    let mut rehydrated_second = test_consumer("c2", "bob");
    rehydrated_second.credentials.insert(
        "hmac_auth".to_string(),
        serde_json::json!([{"secret": original_secret}]),
    );
    assert_eq!(
        state.update_config(GatewayConfig {
            consumers: vec![repaired_first, rehydrated_second],
            loaded_at: UtcTimestamp::now(),
            ..GatewayConfig::default()
        }),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .config
            .load()
            .consumers
            .iter()
            .all(|consumer| consumer.has_credential("hmac_auth"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn request_termination_invalid_reload_keeps_last_known_good_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("termination-policy", true);
    plugin.plugin_name = "request_termination".to_string();
    plugin.config = serde_json::json!({
        "status_code": 451,
        "trigger": {"path_prefix": "/maintenance"}
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "request_termination")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "status_code": 451,
        "triger": {"path_prefix": "/must-not-publish"}
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state.update_config(invalid);
    let ConfigApplyOutcome::Rejected { errors } = outcome else {
        panic!("misspelled request_termination trigger must reject reload");
    };
    assert!(
        errors
            .iter()
            .any(|error| { error.contains("request_termination") && error.contains("triger") })
    );
    assert_eq!(
        state.config.load().plugin_configs[0].config["trigger"]["path_prefix"],
        "/maintenance"
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "request_termination"),
        "rejected reload must retain the last-known-good termination policy"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn security_headers_unknown_key_reload_keeps_last_known_good_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("security-policy", true);
    plugin.plugin_name = "security_headers".to_string();
    plugin.config = serde_json::json!({
        "hsts": { "max_age": 300, "include_subdomains": true },
        "set": { "X-Policy": "last-known-good" }
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "security_headers")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "hsts": {
            "max_age": 300,
            "include_subdomains": true,
            "include_subdomain": true
        },
        "set": { "X-Policy": "must-not-publish" }
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state.update_config(invalid);
    let ConfigApplyOutcome::Rejected { errors } = outcome else {
        panic!("unknown nested security_headers key must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("security_headers.hsts") && error.contains("include_subdomain")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["set"]["X-Policy"],
        "last-known-good"
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "security_headers"),
        "rejected reload must retain the last-known-good plugin cache"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn load_testing_unknown_key_reload_keeps_last_known_good_generation() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("load-testing-policy", true);
    plugin.plugin_name = "load_testing".to_string();
    plugin.config = serde_json::json!({
        "key": "stable-load-key-0123456789abcdef!",
        "concurrent_clients": 5,
        "duration_seconds": 10,
        "ramp": true
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "load_testing")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "key": "must-not-publish-load-key-0123456789!",
        "concurrent_clients": 50,
        "duration_seconds": 30,
        "rmap": true,
        "request_timeot_ms": 5000
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state.update_config(invalid);
    let ConfigApplyOutcome::Rejected { errors } = outcome else {
        panic!("unknown load_testing keys must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("load_testing")
            && error.contains("unknown configuration key")
            && (error.contains("request_timeot_ms") || error.contains("rmap"))
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["key"],
        "stable-load-key-0123456789abcdef!"
    );
    assert_eq!(state.config.load().plugin_configs[0].config["ramp"], true);
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "load_testing"),
        "rejected reload must retain the last-known-good load_testing generation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_stream_router_unknown_key_reload_keeps_last_known_good_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("stream-router-policy", true);
    plugin.plugin_name = "ai_stream_router".to_string();
    plugin.config = serde_json::json!({
        "enabled": true,
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "endpoint": "https://api.openai.com/v1/chat/completions",
            "api_key": "sk-last-known-good",
            "model_patterns": ["gpt-*"]
        }]
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ai_stream_router")
    );

    for (label, bad_config, expected) in [
        (
            "enabled-typo",
            serde_json::json!({
                "enabeld": false,
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-must-not-publish",
                    "model_patterns": ["gpt-*"]
                }]
            }),
            &["unknown configuration key", "config.enabeld"][..],
        ),
        (
            "provider-typo",
            serde_json::json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-must-not-publish",
                    "model_patterns": ["gpt-*"],
                    "inherit_backend_tl": true
                }]
            }),
            &[
                "unknown configuration key",
                "config.providers[0].inherit_backend_tl",
            ][..],
        ),
        (
            "fallback-block",
            serde_json::json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-must-not-publish",
                    "model_patterns": ["gpt-*"]
                }],
                "fallback": {"on_connect_error": true}
            }),
            &[
                "unsupported field `fallback`",
                "provider fallback is not implemented",
            ][..],
        ),
    ] {
        let mut invalid = valid.clone();
        invalid.plugin_configs[0].config = bad_config;
        invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
            .updated_at
            .checked_add(::time::SignedDuration::milliseconds(1))
            .unwrap();
        let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
            panic!("{label}: unknown ai_stream_router key must reject reload");
        };
        assert!(
            errors.iter().any(|error| {
                error.contains("ai_stream_router")
                    && expected.iter().all(|needle| error.contains(needle))
            }),
            "{label}: unexpected rejection errors: {errors:?}"
        );
        assert_eq!(
            state.config.load().plugin_configs[0].config["providers"][0]["api_key"],
            "sk-last-known-good",
            "{label}: rejected candidate must not replace last-known-good config"
        );
        assert!(
            state
                .plugin_cache
                .request_view("ferrum", "p1", ProxyProtocol::Http)
                .plugins()
                .iter()
                .any(|plugin| plugin.name() == "ai_stream_router"),
            "{label}: rejected reload must retain last-known-good plugin cache"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn compression_unknown_key_reload_keeps_last_known_good_generation() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("compression-policy", true);
    plugin.plugin_name = "compression".to_string();
    plugin.config = serde_json::json!({
        "min_content_length": 512,
        "gzip_level": 4,
        "remove_accept_encoding": true
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "compression")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "min_content_lenght": 4096,
        "gzip_leveel": 1
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
        panic!("unknown compression keys must reject database/CP-DP reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("config.gzip_leveel") && error.contains("config.min_content_lenght")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["min_content_length"],
        512
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "compression"),
        "rejected reload must retain the last-known-good compression generation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn correlation_id_invalid_reload_keeps_last_known_good_plugin_generation() {
    let state = empty_proxy_state();
    let mut internal = test_plugin_config("internal-request-id-policy", true);
    internal.plugin_name = "correlation_id".to_string();
    internal.priority_override = Some(40);
    internal.config = serde_json::json!({
        "header_name": "x-stable-request-id",
        "echo_downstream": true
    });
    let mut external = test_plugin_config("external-request-id-policy", true);
    external.plugin_name = "correlation_id".to_string();
    external.priority_override = Some(60);
    external.config = serde_json::json!({
        "header_name": "x-external-correlation-id",
        "echo_downstream": true
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![internal, external],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );

    let mut invalid = valid.clone();
    invalid.plugin_configs[0].config = serde_json::json!({
        "header_name": "x-must-not-publish",
        "echo_downsteam": false
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
        panic!("unknown correlation_id field must reject reload");
    };
    assert!(
        errors
            .iter()
            .any(|error| { error.contains("correlation_id") && error.contains("echo_downsteam") })
    );
    assert_eq!(
        state.config.load().plugin_configs[0].config["header_name"],
        "x-stable-request-id"
    );
    assert_eq!(
        state.config.load().plugin_configs[1].config["header_name"],
        "x-external-correlation-id"
    );

    let mut duplicate = valid.clone();
    duplicate.plugin_configs[1].config = serde_json::json!({
        "header_name": " X-Stable-Request-ID ",
        "echo_downstream": true
    });
    duplicate.plugin_configs[1].updated_at = duplicate.plugin_configs[1]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(duplicate) else {
        panic!("duplicate effective correlation header must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("correlation_id") && error.contains("duplicate effective header_name")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["header_name"],
        "x-stable-request-id"
    );
    assert_eq!(
        state.config.load().plugin_configs[1].config["header_name"],
        "x-external-correlation-id"
    );

    let mut priority_tie = valid;
    priority_tie.plugin_configs[1].priority_override = Some(40);
    priority_tie.plugin_configs[1].updated_at = priority_tie.plugin_configs[1]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(priority_tie) else {
        panic!("equal effective correlation priorities must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("correlation_id") && error.contains("duplicate effective priority \"40\"")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].priority_override,
        Some(40)
    );
    assert_eq!(
        state.config.load().plugin_configs[1].priority_override,
        Some(60)
    );

    let request_view = state
        .plugin_cache
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let request_plugins = request_view.plugins();
    let correlations: Vec<_> = request_plugins
        .iter()
        .filter(|plugin| plugin.name() == "correlation_id")
        .collect();
    assert_eq!(correlations.len(), 2);
    let mut ctx = RequestContext::new(
        "198.51.100.44".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    ctx.headers.insert(
        "x-external-correlation-id".to_string(),
        "attacker-preserved-id".to_string(),
    );
    for correlation in correlations {
        assert!(matches!(
            correlation.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
    }
    let internal_id = ctx
        .headers
        .get("x-stable-request-id")
        .expect("last-known-good internal correlation header");
    assert!(uuid::Uuid::parse_str(internal_id).is_ok());
    assert_eq!(ctx.metadata.get(REQUEST_ID_METADATA_KEY), Some(internal_id));
    assert_eq!(
        ctx.headers
            .get("x-external-correlation-id")
            .map(String::as_str),
        Some("attacker-preserved-id")
    );
    assert!(!ctx.headers.contains_key("x-must-not-publish"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ip_restriction_typo_reload_keeps_last_known_good_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("ip-policy", true);
    plugin.plugin_name = "ip_restriction".to_string();
    plugin.config = serde_json::json!({"allow": ["10.0.0.0/8"]});
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "alow": ["192.0.2.0/24"],
        "deny": ["203.0.113.0/24"]
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
        panic!("misspelled ip_restriction allow list must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("ip_restriction")
            && error.contains("unknown configuration key(s): \"config.alow\"")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config,
        serde_json::json!({"allow": ["10.0.0.0/8"]})
    );

    let request_view = state
        .plugin_cache
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let mut ctx = RequestContext::new(
        "198.51.100.44".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    let result = request_view.plugins()[0]
        .on_request_received(&mut ctx)
        .await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "rejected candidate must not replace the last-known-good allow policy"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_tool_governor_unknown_key_reload_keeps_last_known_good_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("tool-policy", true);
    plugin.plugin_name = "ai_tool_governor".to_string();
    plugin.config = serde_json::json!({
        "default_action": "deny",
        "tools": {
            "github.create_pr": {
                "action": "allow",
                "required_args": ["ticket_id"]
            }
        }
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ai_tool_governor")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "default_action": "deny",
        "tools": {
            "github.create_pr": {
                "action": "allow",
                "required_arg": ["ticket_id"]
            }
        }
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
        panic!("unknown ai_tool_governor tool-policy key must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("ai_tool_governor")
            && error.contains("unknown configuration key")
            && error.contains("config.tools.github.create_pr.required_arg")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["tools"]["github.create_pr"]["required_args"],
        serde_json::json!(["ticket_id"])
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ai_tool_governor"),
        "rejected reload must retain the last-known-good plugin cache"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_typo_reload_keeps_last_known_good_expose_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("grpc-web-policy", true);
    plugin.plugin_name = "grpc_web".to_string();
    plugin.config = serde_json::json!({
        "expose_headers": ["x-request-id", "custom-header-bin"]
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "grpc_web"),
        "baseline cache must include grpc_web"
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "expose_header": ["x-must-not-publish"]
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let ConfigApplyOutcome::Rejected { errors } = state.update_config(invalid) else {
        panic!("misspelled grpc_web expose_headers must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("grpc_web")
            && error.contains("config.expose_header")
            && error.contains("did you mean `expose_headers`")
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config,
        serde_json::json!({
            "expose_headers": ["x-request-id", "custom-header-bin"]
        })
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "grpc_web"),
        "rejected reload must retain the last-known-good grpc_web generation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ldap_plaintext_reload_keeps_last_known_good_dial_policy() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("directory-policy", true);
    plugin.plugin_name = "ldap_auth".to_string();
    plugin.config = serde_json::json!({
        "ldap_url": "ldaps://directory.example.test:636",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=test",
        "canonical_identity_attribute": "uid"
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ldap_auth")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "ldap_url": "ldap://directory.example.test:389",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=test",
        "canonical_identity_attribute": "uid"
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state.update_config(invalid);
    let ConfigApplyOutcome::Rejected { errors } = outcome else {
        panic!("remote plaintext LDAP reload must be rejected");
    };
    assert!(
        errors
            .iter()
            .any(|error| { error.contains("ldap_auth") && error.contains("STARTTLS or LDAPS") })
    );
    assert_eq!(
        state.config.load().plugin_configs[0].config["ldap_url"],
        "ldaps://directory.example.test:636"
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ldap_auth"),
        "rejected LDAP reload must retain the last-known-good dial policy"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_transcript_audit_unknown_key_reload_keeps_last_known_good_instance() {
    let state = empty_proxy_state();
    let mut plugin = test_plugin_config("ai-audit-policy", true);
    plugin.plugin_name = "ai_transcript_audit".to_string();
    plugin.config = serde_json::json!({
        "privacy": { "include_consumer_username": false },
        "sink": {
            "type": "http",
            "endpoint_url": "https://audit.example.com/ingest",
            "on_buffer_full": "reject",
            "on_sink_error": "reject"
        }
    });
    let valid = GatewayConfig {
        proxies: vec![test_proxy("p1", "/api")],
        plugin_configs: vec![plugin],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert_eq!(
        state.update_config(valid.clone()),
        ConfigApplyOutcome::Applied
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ai_transcript_audit")
    );

    let mut invalid = valid;
    invalid.plugin_configs[0].config = serde_json::json!({
        "privacy": { "include_consumer_usernme": false },
        "sink": {
            "type": "http",
            "endpoint_url": "https://audit.example.com/must-not-publish",
            "on_buffer_ful": "reject",
            "on_sink_eror": "reject"
        }
    });
    invalid.plugin_configs[0].updated_at = invalid.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state.update_config(invalid);
    let ConfigApplyOutcome::Rejected { errors } = outcome else {
        panic!("unknown ai_transcript_audit keys must reject reload");
    };
    assert!(errors.iter().any(|error| {
        error.contains("ai_transcript_audit")
            && (error.contains("include_consumer_usernme")
                || error.contains("on_buffer_ful")
                || error.contains("on_sink_eror"))
    }));
    assert_eq!(
        state.config.load().plugin_configs[0].config["sink"]["endpoint_url"],
        "https://audit.example.com/ingest"
    );
    assert_eq!(
        state.config.load().plugin_configs[0].config["privacy"]["include_consumer_username"],
        false
    );
    assert!(
        state
            .plugin_cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "ai_transcript_audit"),
        "rejected reload must retain the last-known-good ai_transcript_audit instance"
    );
}

/// Empty incremental result returns `Unchanged` so the polling loop can still
/// advance `last_poll_at` (no work to retry).
#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_empty_result_returns_unchanged() {
    let state = empty_proxy_state();
    let result = state
        .apply_incremental(empty_delta_at(UtcTimestamp::now()))
        .await;
    assert_eq!(result, ConfigApplyOutcome::Unchanged);
}

/// A valid incremental result returns `Applied` and the config is patched.
#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_valid_changes_returns_applied() {
    let state = empty_proxy_state();
    assert!(state.config.load().proxies.is_empty());

    let delta = delta_with_proxy(test_proxy("p1", "/api/v1"), UtcTimestamp::now());
    let result = state.apply_incremental(delta).await;

    assert_eq!(result, ConfigApplyOutcome::Applied);
    let cfg = state.config.load();
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].id, "p1");
}

/// Mixed incremental mutations must replace by ID, append new IDs, and remove
/// deleted IDs across every runtime config vector without duplicating stale
/// entries.
#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_mixed_resource_mutations_are_atomic() {
    let initial_config = GatewayConfig {
        proxies: vec![test_proxy("p1", "/one"), test_proxy("p2", "/two")],
        consumers: vec![test_consumer("c1", "alice"), test_consumer("c2", "bob")],
        plugin_configs: vec![
            test_plugin_config("pc1", true),
            test_plugin_config("pc2", true),
        ],
        upstreams: vec![
            test_upstream("u1", "old.example.test", 8080),
            test_upstream("u2", "remove.example.test", 8080),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let state = proxy_state_with_config(initial_config);

    let mut p1 = test_proxy("p1", "/one-updated");
    p1.backend_port = 4001;
    let p3 = test_proxy("p3", "/three");
    let mut c1 = test_consumer("c1", "alice-updated");
    c1.acl_groups = vec!["paid".to_string()];
    let mut pc1 = test_plugin_config("pc1", false);
    pc1.priority_override = Some(50);
    let u1 = test_upstream("u1", "new.example.test", 9090);
    let poll_timestamp = UtcTimestamp::now();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![p1, p3],
        removed_proxy_ids: vec![NamespacedResourceId::new("ferrum", "p2")],
        added_or_modified_consumers: vec![c1],
        removed_consumer_ids: vec![NamespacedResourceId::new("ferrum", "c2")],
        added_or_modified_plugin_configs: vec![pc1],
        removed_plugin_config_ids: vec![NamespacedResourceId::new("ferrum", "pc2")],
        added_or_modified_upstreams: vec![u1],
        removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "u2")],
        sequence_cursor: 0,
        poll_timestamp,
    };

    let result = state.apply_incremental(delta).await;
    assert_eq!(result, ConfigApplyOutcome::Applied);

    let cfg = state.config.load();
    assert_eq!(cfg.loaded_at, poll_timestamp);
    assert_eq!(cfg.proxies.len(), 2);
    assert!(cfg.proxies.iter().all(|proxy| proxy.id != "p2"));
    let p1 = cfg
        .proxies
        .iter()
        .find(|proxy| proxy.id == "p1")
        .expect("p1 should be modified in place");
    assert_eq!(p1.listen_path.as_deref(), Some("/one-updated"));
    assert_eq!(p1.backend_port, 4001);
    assert!(cfg.proxies.iter().any(|proxy| proxy.id == "p3"));

    assert_eq!(cfg.consumers.len(), 1);
    assert_eq!(cfg.consumers[0].id, "c1");
    assert_eq!(cfg.consumers[0].username, "alice-updated");
    assert_eq!(cfg.consumers[0].acl_groups, vec!["paid".to_string()]);

    assert_eq!(cfg.plugin_configs.len(), 1);
    assert_eq!(cfg.plugin_configs[0].id, "pc1");
    assert!(!cfg.plugin_configs[0].enabled);
    assert_eq!(cfg.plugin_configs[0].priority_override, Some(50));

    assert_eq!(cfg.upstreams.len(), 1);
    assert_eq!(cfg.upstreams[0].id, "u1");
    assert_eq!(cfg.upstreams[0].targets[0].host, "new.example.test");
    assert_eq!(cfg.upstreams[0].targets[0].port, 9090);
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_consumer_keys_include_namespace() {
    let mut prod = test_consumer("c1", "prod-user");
    prod.namespace = "prod".to_string();
    let mut staging = test_consumer("c1", "staging-user");
    staging.namespace = "staging".to_string();
    let state = proxy_state_with_config(GatewayConfig {
        consumers: vec![prod, staging],
        ..GatewayConfig::default()
    });
    let mut updated_staging = test_consumer("c1", "updated-staging-user");
    updated_staging.namespace = "staging".to_string();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![updated_staging],
        removed_consumer_ids: vec![NamespacedResourceId::new("staging", "c1")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 1,
        poll_timestamp: UtcTimestamp::now(),
    };

    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied
    );
    let config = state.config.load();
    assert_eq!(config.consumers.len(), 2);
    assert!(
        config
            .consumers
            .iter()
            .any(|consumer| consumer.namespace == "prod" && consumer.username == "prod-user")
    );
    assert!(config.consumers.iter().any(|consumer| {
        consumer.namespace == "staging" && consumer.username == "updated-staging-user"
    }));
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_proxy_upsert_keys_include_namespace() {
    let mut prod = test_proxy("shared", "/prod");
    prod.namespace = "prod".to_string();
    let mut staging = test_proxy("shared", "/staging");
    staging.namespace = "staging".to_string();
    let state = proxy_state_with_config(GatewayConfig {
        proxies: vec![prod, staging],
        ..GatewayConfig::default()
    });

    let mut updated_staging = test_proxy("shared", "/staging-updated");
    updated_staging.namespace = "staging".to_string();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![updated_staging],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 1,
        poll_timestamp: UtcTimestamp::now(),
    };

    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied
    );
    let config = state.config.load();
    assert_eq!(config.proxies.len(), 2);
    assert!(config.proxies.iter().any(|p| {
        p.namespace == "prod" && p.id == "shared" && p.listen_path.as_deref() == Some("/prod")
    }));
    assert!(config.proxies.iter().any(|p| {
        p.namespace == "staging"
            && p.id == "shared"
            && p.listen_path.as_deref() == Some("/staging-updated")
    }));
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_plugin_config_upsert_keys_include_namespace() {
    let mut prod = test_plugin_config("shared-pc", true);
    prod.namespace = "prod".to_string();
    let mut staging = test_plugin_config("shared-pc", true);
    staging.namespace = "staging".to_string();
    let state = proxy_state_with_config(GatewayConfig {
        plugin_configs: vec![prod, staging],
        ..GatewayConfig::default()
    });

    let mut updated_staging = test_plugin_config("shared-pc", false);
    updated_staging.namespace = "staging".to_string();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![updated_staging],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 1,
        poll_timestamp: UtcTimestamp::now(),
    };

    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied
    );
    let config = state.config.load();
    assert_eq!(config.plugin_configs.len(), 2);
    assert!(
        config
            .plugin_configs
            .iter()
            .any(|pc| pc.namespace == "prod" && pc.id == "shared-pc" && pc.enabled)
    );
    assert!(
        config
            .plugin_configs
            .iter()
            .any(|pc| pc.namespace == "staging" && pc.id == "shared-pc" && !pc.enabled)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_upstream_upsert_keys_include_namespace() {
    let mut prod = test_upstream("shared-u", "prod.example.test", 8080);
    prod.namespace = "prod".to_string();
    let mut staging = test_upstream("shared-u", "staging.example.test", 8080);
    staging.namespace = "staging".to_string();
    let state = proxy_state_with_config(GatewayConfig {
        upstreams: vec![prod, staging],
        ..GatewayConfig::default()
    });

    let mut updated_staging = test_upstream("shared-u", "staging-updated.example.test", 9090);
    updated_staging.namespace = "staging".to_string();
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![updated_staging],
        removed_upstream_ids: vec![],
        sequence_cursor: 1,
        poll_timestamp: UtcTimestamp::now(),
    };

    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied
    );
    let config = state.config.load();
    assert_eq!(config.upstreams.len(), 2);
    assert!(config.upstreams.iter().any(|u| {
        u.namespace == "prod"
            && u.id == "shared-u"
            && u.targets[0].host == "prod.example.test"
            && u.targets[0].port == 8080
    }));
    assert!(config.upstreams.iter().any(|u| {
        u.namespace == "staging"
            && u.id == "shared-u"
            && u.targets[0].host == "staging-updated.example.test"
            && u.targets[0].port == 9090
    }));
}

/// Two proxies sharing a non-regex `listen_path` violate
/// `validate_unique_listen_paths` and the patch is rejected. The returned
/// outcome must be `Rejected` so the polling loop can leave `last_poll_at`
/// untouched.
#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_rejected_returns_rejected_variant() {
    let state = empty_proxy_state();

    // Build a delta that violates uniqueness: two proxies with the same
    // `listen_path` and overlapping (empty/catch-all) `hosts`.
    let mut p1 = test_proxy("p1", "/dup");
    let mut p2 = test_proxy("p2", "/dup");
    p1.hosts = vec![];
    p2.hosts = vec![];

    let delta = IncrementalResult {
        added_or_modified_proxies: vec![p1, p2],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };

    let result = state.apply_incremental(delta).await;
    assert!(matches!(result, ConfigApplyOutcome::Rejected { .. }));

    // Critical: the in-memory config must remain unchanged on rejection.
    assert!(
        state.config.load().proxies.is_empty(),
        "rejected delta must not be partially applied"
    );
}

/// Reproduces the polling-loop cursor logic from `src/modes/database.rs` and
/// asserts that:
///   - `Applied` advances `last_poll_at`.
///   - `Unchanged` advances `last_poll_at`.
///   - `Rejected` leaves `last_poll_at` unchanged (so the next poll's
///     `since` parameter equals the prior `last_poll_at`, meaning the
///     rejected rows will be re-fetched).
///
/// Without the fix, `last_poll_at` advanced unconditionally and the
/// `since_safe = since - 1s` margin was insufficient to re-fetch a rejected
/// resource whose `updated_at` was older than that one-second window, so the
/// rejected row silently disappeared from the gateway's view of the DB.
#[tokio::test(flavor = "multi_thread")]
async fn polling_cursor_only_advances_on_applied_or_unchanged() {
    let state = empty_proxy_state();

    // ------ Cycle 1: rejected delta. ------
    let cursor_before = UtcTimestamp::now()
        .checked_sub(::time::SignedDuration::seconds(60))
        .unwrap();
    let mut last_poll_at = Some(cursor_before);

    let mut p1 = test_proxy("p1", "/dup");
    let mut p2 = test_proxy("p2", "/dup");
    p1.hosts = vec![];
    p2.hosts = vec![];
    let rejected_ts = UtcTimestamp::now();
    let rejected_delta = IncrementalResult {
        added_or_modified_proxies: vec![p1, p2],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: rejected_ts,
    };

    let outcome = state.apply_incremental(rejected_delta).await;
    assert!(matches!(outcome, ConfigApplyOutcome::Rejected { .. }));
    // Mirror the polling loop: advance only on Applied or Unchanged.
    match outcome {
        ConfigApplyOutcome::Applied | ConfigApplyOutcome::Unchanged => {
            last_poll_at = Some(rejected_ts);
        }
        ConfigApplyOutcome::Rejected { .. } => { /* intentionally do not advance */ }
    }
    assert_eq!(
        last_poll_at,
        Some(cursor_before),
        "Rejected outcome must NOT advance last_poll_at — the rejected rows \
         would otherwise fall outside the 1-second since_safe margin and \
         silently disappear from the gateway's view of the DB"
    );

    // ------ Cycle 2: empty delta. ------
    let empty_ts = UtcTimestamp::now();
    let outcome = state.apply_incremental(empty_delta_at(empty_ts)).await;
    assert_eq!(outcome, ConfigApplyOutcome::Unchanged);
    match outcome {
        ConfigApplyOutcome::Applied | ConfigApplyOutcome::Unchanged => {
            last_poll_at = Some(empty_ts);
        }
        ConfigApplyOutcome::Rejected { .. } => {}
    }
    assert_eq!(
        last_poll_at,
        Some(empty_ts),
        "Unchanged must advance last_poll_at — there is no work to retry"
    );

    // ------ Cycle 3: applied delta. ------
    let applied_ts = UtcTimestamp::now();
    let applied_delta = delta_with_proxy(test_proxy("p3", "/api/v3"), applied_ts);
    let outcome = state.apply_incremental(applied_delta).await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    match outcome {
        ConfigApplyOutcome::Applied | ConfigApplyOutcome::Unchanged => {
            last_poll_at = Some(applied_ts);
        }
        ConfigApplyOutcome::Rejected { .. } => {}
    }
    assert_eq!(
        last_poll_at,
        Some(applied_ts),
        "Applied must advance last_poll_at"
    );
    assert_eq!(state.config.load().proxies.len(), 1);
    assert_eq!(state.config.load().proxies[0].id, "p3");
}

// ============================================================================
// Stream listener reconcile trigger for upstream-only TLS changes
// ============================================================================

/// Generate a self-signed CA and a leaf cert/key signed by it with the given
/// SANs. Returns (ca_pem, leaf_cert_pem, leaf_key_pem).
fn generate_ca_and_leaf(ca_name: &str, sans: &[&str]) -> (String, String, String) {
    let ca_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate CA key pair");
    let mut ca_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA certificate params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ca_name);
    ca_params
        .key_usages
        .push(rcgen::KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params
        .clone()
        .self_signed(&ca_key)
        .expect("self-signed CA");
    let ca_pem = ca_cert.pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("generate leaf key pair");
    let san_strings: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
    let leaf_params = rcgen::CertificateParams::new(san_strings).expect("leaf params");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");
    (ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
}

/// Spawn a one-message TLS echo server presenting `cert_pem`/`key_pem`.
fn spawn_tls_echo_server(
    listener: tokio::net::TcpListener,
    cert_pem: &str,
    key_pem: &str,
) -> tokio::task::JoinHandle<()> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse echo server cert");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse echo server key");
    let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        crate::ring_provider::provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("echo server protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("echo server TLS config");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        let _ = tls.write_all(&buf[..n]).await;
                        let _ = tls.flush().await;
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    })
}

/// Round-trip one message through the TCP+TLS stream proxy. Returns the echo
/// bytes (empty when the proxy closed the relay, e.g. backend TLS handshake
/// failure).
async fn relay_round_trip(proxy_port: u16) -> Vec<u8> {
    try_relay_round_trip(proxy_port)
        .await
        .expect("connect to stream proxy frontend")
}

/// [`relay_round_trip`] that reports a refused connection, for a listener that
/// may be restarting.
async fn try_relay_round_trip(proxy_port: u16) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", proxy_port)).await?;
    // Tolerate write errors: when the backend TLS handshake fails the proxy
    // may have already closed the relay (broken pipe), which is exactly the
    // failure mode the empty-echo assertion captures.
    let _ = client.write_all(b"ping").await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_to_end(&mut buf),
    )
    .await;
    Ok(buf)
}

/// Start the stream proxy of `config_for_port`, re-reserving a **fresh**
/// frontend port and rebuilding `GatewayConfig` / `ProxyState` on every attempt.
///
/// `drop_and_take_port` cannot stay held: `initial_reconcile_stream_listeners`
/// binds its own socket. Reusing a stolen number loses the same race. Returns
/// the port that actually bound so later `relay_round_trip` dials it.
async fn start_stream_proxy_with_retry(
    config_for_port: impl Fn(u16) -> GatewayConfig,
) -> (ProxyState, u16) {
    let mut last_port = 0u16;
    let mut last_error = String::from("no stream listener error recorded");
    for attempt in 1..=BIND_DROP_SPAWN_ATTEMPTS {
        let frontend = reserve_port().await.expect("reserve frontend port");
        let proxy_port = frontend.drop_and_take_port();
        last_port = proxy_port;

        let mut config = config_for_port(proxy_port);
        config.normalize_fields();
        let state = proxy_state_with_config(config);

        match state.initial_reconcile_stream_listeners().await {
            Ok(()) => {
                if let Err(error) = state
                    .stream_listener_manager
                    .wait_until_started(std::time::Duration::from_secs(5))
                    .await
                {
                    last_error = format!(
                        "attempt {attempt}/{BIND_DROP_SPAWN_ATTEMPTS} on {proxy_port}: \
                         stream listener did not start: {error}"
                    );
                    eprintln!("{last_error}");
                    state.stream_listener_manager.shutdown_all().await;
                    continue;
                }
                return (state, proxy_port);
            }
            Err(error) => {
                last_error = format!(
                    "attempt {attempt}/{BIND_DROP_SPAWN_ATTEMPTS} on {proxy_port}: {error}"
                );
                eprintln!("{last_error}");
                state.stream_listener_manager.shutdown_all().await;
            }
        }
    }
    panic!(
        "initial stream listener reconcile failed after {BIND_DROP_SPAWN_ATTEMPTS} \
         fresh-port attempts; last port {last_port}: {last_error}"
    );
}

/// [`start_stream_proxy_with_retry`] for a TCP+TLS proxy whose upstream trusts
/// `ca_a_path`.
async fn start_tls_stream_proxy_with_retry(
    backend_port: u16,
    ca_a_path: &std::path::Path,
) -> (ProxyState, Upstream, u16) {
    let mut upstream = test_upstream("u-tls", "127.0.0.1", backend_port);
    upstream.backend_tls_verify_server_cert = true;
    upstream.backend_tls_server_ca_cert_path =
        Some(ca_a_path.to_str().expect("utf-8 temp path").to_string());

    let (state, proxy_port) = start_stream_proxy_with_retry(|proxy_port| {
        let mut proxy = test_proxy("p-tcp-tls", "/unused");
        proxy.listen_path = None;
        proxy.listen_port = Some(proxy_port);
        proxy.backend_scheme = Some(BackendScheme::Tcps);
        proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcps);
        proxy.upstream_id = Some("u-tls".to_string());
        GatewayConfig {
            proxies: vec![proxy],
            upstreams: vec![upstream.clone()],
            loaded_at: UtcTimestamp::now(),
            ..GatewayConfig::default()
        }
    })
    .await;
    (state, upstream, proxy_port)
}

/// An edit that turns a TCP proxy into an HTTP proxy must close its listener.
/// Otherwise the port, which no configuration declares anymore, keeps relaying
/// raw TCP to the backend of the new HTTP proxy.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_proxy_that_becomes_http_closes_its_listener() {
    for incremental in [false, true] {
        let (state, _) = start_stream_proxy_with_retry(|proxy_port| {
            let mut proxy = test_proxy("p-family", "/unused");
            proxy.listen_path = None;
            proxy.listen_port = Some(proxy_port);
            proxy.backend_scheme = Some(BackendScheme::Tcp);
            proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
            GatewayConfig {
                proxies: vec![proxy],
                loaded_at: UtcTimestamp::now(),
                ..GatewayConfig::default()
            }
        })
        .await;
        assert_eq!(state.stream_listener_manager.active_binds().await.len(), 1);

        let mut http = test_proxy("p-family", "/family");
        http.updated_at = UtcTimestamp::now()
            .checked_add(::time::SignedDuration::seconds(1))
            .unwrap();
        let outcome = if incremental {
            state
                .apply_incremental(IncrementalResult {
                    added_or_modified_proxies: vec![http],
                    removed_proxy_ids: vec![],
                    added_or_modified_consumers: vec![],
                    removed_consumer_ids: vec![],
                    added_or_modified_plugin_configs: vec![],
                    removed_plugin_config_ids: vec![],
                    added_or_modified_upstreams: vec![],
                    removed_upstream_ids: vec![],
                    sequence_cursor: 0,
                    poll_timestamp: UtcTimestamp::now(),
                })
                .await
        } else {
            let mut config = GatewayConfig {
                proxies: vec![http],
                loaded_at: UtcTimestamp::now(),
                ..GatewayConfig::default()
            };
            config.normalize_fields();
            state.update_config(config)
        };
        assert_eq!(outcome, ConfigApplyOutcome::Applied);

        // A full reload reconciles the listeners in a spawned task.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        while !state
            .stream_listener_manager
            .active_binds()
            .await
            .is_empty()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the TCP listener outlived its proxy (incremental: {incremental})"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        state.stream_listener_manager.shutdown_all().await;
    }
}

/// A TCP backend that answers one message with `name` and closes.
async fn start_named_tcp_backend(name: &'static str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind named backend");
    let port = listener.local_addr().expect("backend addr").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if stream.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let _ = stream.write_all(name.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

/// Proxies that share a TCP port are tried in the order of the configuration, so
/// a full reload that moves one ahead of the other must reach the listener. It
/// has to do so whatever else the reload changes, and also when an earlier reload
/// changed nothing but the order.
#[tokio::test(flavor = "multi_thread")]
async fn a_reorder_of_shared_tcp_ports_reaches_the_listener_on_every_reload() {
    let any_backend = start_named_tcp_backend("any").await;
    let subnet_backend = start_named_tcp_backend("subnet").await;
    let stream = |id: &str, proxy_port: u16, backend_port: u16| {
        let mut proxy = test_proxy(id, "/unused");
        proxy.listen_path = None;
        proxy.listen_port = Some(proxy_port);
        proxy.backend_scheme = Some(BackendScheme::Tcp);
        proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
        proxy.backend_host = "127.0.0.1".to_string();
        proxy.backend_port = backend_port;
        proxy
    };
    let http = test_proxy("p-http", "/http");
    let any = stream("p-any", 0, any_backend);
    let mut subnet = stream("p-subnet", 0, subnet_backend);
    subnet.stream_match = Some(
        serde_json::from_value(serde_json::json!({
            "arms": [{ "source_subnets": ["127.0.0.0/8"] }]
        }))
        .expect("stream match"),
    );
    // Every configuration has the same timestamps; only what is named changes.
    let config = |proxy_port: u16, order: [&Proxy; 2], http: &Proxy| {
        let mut proxies: Vec<Proxy> = order.into_iter().cloned().collect();
        for proxy in &mut proxies {
            proxy.listen_port = Some(proxy_port);
        }
        proxies.push(http.clone());
        let mut config = GatewayConfig {
            proxies,
            loaded_at: UtcTimestamp::now(),
            ..GatewayConfig::default()
        };
        config.normalize_fields();
        config
    };

    let (state, port) =
        start_stream_proxy_with_retry(|port| config(port, [&any, &subnet], &http)).await;
    let reaches = async |name: &str, step: &str| {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            // The listener restarts in a spawned task.
            let answer = try_relay_round_trip(port).await.unwrap_or_default();
            if answer == name.as_bytes() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{step}: expected {name}, got {:?}",
                String::from_utf8_lossy(&answer)
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    reaches("any", "start").await;

    // With an HTTP proxy edited under the timestamp it already had, which
    // publishes a new request epoch without a delta.
    let mut edited_http = http.clone();
    edited_http.backend_port += 1;
    let outcome = state.update_config(config(port, [&subnet, &any], &edited_http));
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    reaches("subnet", "reorder with an HTTP edit").await;

    // Alone. The request epoch keeps the order it had.
    let outcome = state.update_config(config(port, [&any, &subnet], &edited_http));
    assert_eq!(outcome, ConfigApplyOutcome::Unchanged);
    reaches("any", "reorder alone").await;

    // Back to the order of that epoch, with a new consumer.
    let mut with_consumer = config(port, [&subnet, &any], &edited_http);
    with_consumer.consumers.push(test_consumer("c-new", "new"));
    let outcome = state.update_config(with_consumer);
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    reaches("subnet", "reorder with a new consumer").await;

    state.stream_listener_manager.shutdown_all().await;
}

/// Regression test: an UPSTREAM-only TLS change must trigger stream listener
/// reconcile through `apply_incremental`.
///
/// A TCP+TLS stream proxy takes its backend trust (CA / client cert / verify)
/// from its referenced upstream via `resolved_tls`, and an upstream-only
/// update never marks the proxy itself modified (delta diffing is
/// `updated_at`-based). Without the upstream-change trigger, the listener's
/// cached backend `ClientConfig` keeps trusting the OLD CA forever.
///
/// Proof is end-to-end observable: the backend echo server presents a cert
/// signed by CA-B; the upstream initially trusts CA-A (relay dies at the
/// backend handshake), then an upstream-only delta switches trust to CA-B and
/// the relay must start echoing — which only happens if `apply_incremental`
/// reconciled and the restarted listener rebuilt its cached config.
#[tokio::test(flavor = "multi_thread")]
async fn apply_incremental_upstream_only_tls_change_reconciles_stream_listeners() {
    upstream_only_tls_change_reaches_the_stream_listener(true).await;
}

/// The same change under the `updated_at` the upstream already had, which
/// `ConfigDelta` cannot see (#8224).
#[tokio::test(flavor = "multi_thread")]
async fn incremental_upstream_tls_change_with_a_repeated_timestamp_reconciles_stream_listeners() {
    upstream_only_tls_change_reaches_the_stream_listener(false).await;
}

async fn upstream_only_tls_change_reaches_the_stream_listener(new_timestamp: bool) {
    let _ = crate::ring_provider::provider().install_default();

    let dir = tempfile::tempdir().expect("tempdir");
    let (ca_a_pem, _, _) = generate_ca_and_leaf("Upstream CA A", &["127.0.0.1"]);
    let (ca_b_pem, leaf_cert_pem, leaf_key_pem) =
        generate_ca_and_leaf("Upstream CA B", &["127.0.0.1", "localhost"]);
    let ca_a_path = dir.path().join("ca-a.pem");
    let ca_b_path = dir.path().join("ca-b.pem");
    std::fs::write(&ca_a_path, &ca_a_pem).expect("write ca a");
    std::fs::write(&ca_b_path, &ca_b_pem).expect("write ca b");

    // Backend: TLS echo server with a CA-B-signed cert.
    let backend_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind backend echo listener");
    let backend_port = backend_listener
        .local_addr()
        .expect("backend local addr")
        .port();
    let _echo = spawn_tls_echo_server(backend_listener, &leaf_cert_pem, &leaf_key_pem);

    // Frontend: `drop_and_take_port` cannot stay held —
    // `initial_reconcile_stream_listeners` binds its own socket. Retry with a
    // fresh port so a parallel steal does not panic on the first collision.
    // The helper returns the port that actually bound; `relay_round_trip`
    // must dial that number, not the stolen reservation.
    let (state, upstream, proxy_port) =
        start_tls_stream_proxy_with_retry(backend_port, &ca_a_path).await;

    // With trust pinned to CA-A, the backend handshake (CA-B cert) fails and
    // the relay closes without echoing.
    let echoed = relay_round_trip(proxy_port).await;
    assert!(
        echoed.is_empty(),
        "relay should fail while the upstream trusts the wrong CA, got {:?}",
        echoed
    );

    // UPSTREAM-only delta: rotate trust to CA-B. The proxy row is untouched.
    let mut rotated_upstream = upstream;
    rotated_upstream.backend_tls_server_ca_cert_path =
        Some(ca_b_path.to_str().expect("utf-8 temp path").to_string());
    if new_timestamp {
        rotated_upstream.updated_at = UtcTimestamp::now();
    }
    let delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![rotated_upstream],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };
    let outcome = state.apply_incremental(delta).await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    state
        .stream_listener_manager
        .wait_until_started(std::time::Duration::from_secs(5))
        .await
        .expect("restarted stream listener should bind");

    // Without a delta the listener restarts in a spawned task; with one, the
    // apply has already waited for it.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let echoed = loop {
        let echoed = try_relay_round_trip(proxy_port).await.unwrap_or_default();
        if new_timestamp || !echoed.is_empty() || tokio::time::Instant::now() >= deadline {
            break echoed;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(
        echoed, b"ping",
        "upstream-only TLS change must reconcile the stream listener so the \
         restarted listener's cached backend TLS config trusts the new CA"
    );

    state.stream_listener_manager.shutdown_all().await;
}

// ── Same-id proxies across namespaces ──────────────────────────────────────
//
// Proxy identity in the runtime caches is the `(namespace, id)` pair. Two
// tenants may legitimately reuse the same proxy id, so the incremental apply
// path must neither cross-match them when deciding whether the route table can
// be reused nor let one tenant's point update overwrite the other's row.

fn shared_id_tenant_proxy(namespace: &str, listen_path: &str, backend_host: &str) -> Proxy {
    let mut proxy = test_proxy("shared-proxy", listen_path);
    proxy.namespace = namespace.to_string();
    proxy.name = Some(format!("{namespace} shared proxy"));
    proxy.hosts = vec![format!("{namespace}.example.com")];
    proxy.backend_host = backend_host.to_string();
    proxy
}

fn resolved_route(state: &ProxyState, host: &str, path: &str) -> Arc<Proxy> {
    state
        .router_cache
        .find_proxy(Some(host), path)
        .unwrap_or_else(|| panic!("route {host}{path} must resolve"))
        .proxy
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_only_delta_reuses_route_table_for_same_id_proxies_in_two_namespaces() {
    let tenant_a = shared_id_tenant_proxy("team-a", "/a", "tenant-a.local");
    let tenant_b = shared_id_tenant_proxy("team-b", "/b", "tenant-b.local");
    let mut plugin = test_plugin_config("shared-policy", true);

    let state = proxy_state_with_config(GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![tenant_a, tenant_b],
        plugin_configs: vec![plugin.clone()],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    });

    let before_a = resolved_route(&state, "team-a.example.com", "/a");
    let before_b = resolved_route(&state, "team-b.example.com", "/b");
    assert_eq!(before_a.namespace, "team-a");
    assert_eq!(before_b.namespace, "team-b");

    // No proxy changed, so route-table reuse is decided purely by the projected
    // route-content comparison. Keyed by bare id, tenant A's proxy would be
    // compared against tenant B's same-id entry and every plugin-only poll
    // would rebuild and republish the whole route table.
    plugin.enabled = false;
    plugin.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state
        .apply_incremental(delta_with_plugin(plugin, UtcTimestamp::now()))
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    assert!(
        Arc::ptr_eq(
            &before_a,
            &resolved_route(&state, "team-a.example.com", "/a")
        ),
        "plugin-only delta must reuse the route table for tenant A"
    );
    assert!(
        Arc::ptr_eq(
            &before_b,
            &resolved_route(&state, "team-b.example.com", "/b")
        ),
        "plugin-only delta must reuse the route table for tenant B"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_delta_updates_only_the_owning_namespace_for_a_shared_proxy_id() {
    let tenant_a = shared_id_tenant_proxy("team-a", "/a", "tenant-a.local");
    let tenant_b = shared_id_tenant_proxy("team-b", "/b", "tenant-b.local");

    // Tenant B is stored FIRST so a bare-id upsert index would resolve the
    // shared id to tenant A's slot and overwrite the wrong tenant's row.
    let state = proxy_state_with_config(GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![tenant_b.clone(), tenant_a],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    });

    let mut updated_b = tenant_b;
    updated_b.backend_host = "tenant-b-v2.local".to_string();
    updated_b.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::milliseconds(1))
        .unwrap();
    let outcome = state
        .apply_incremental(delta_with_proxy(updated_b, UtcTimestamp::now()))
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    let after_a = resolved_route(&state, "team-a.example.com", "/a");
    let after_b = resolved_route(&state, "team-b.example.com", "/b");
    assert_eq!(after_a.namespace, "team-a");
    assert_eq!(
        after_a.backend_host, "tenant-a.local",
        "tenant B's update must not overwrite tenant A's same-id proxy"
    );
    assert_eq!(after_b.namespace, "team-b");
    assert_eq!(after_b.backend_host, "tenant-b-v2.local");

    let shared: Vec<_> = state
        .config
        .load()
        .proxies
        .iter()
        .map(|proxy| proxy.namespace.clone())
        .collect();
    assert_eq!(
        shared.len(),
        2,
        "both namespaces must keep their own proxy row: {shared:?}"
    );
}

// ── GHSA-8f27-23x9-f825: ai_rate_limiter is HTTP-only ────────────────────

fn ai_rate_limiter_plugin_config(id: &str) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "ai_rate_limiter".to_string(),
        config: serde_json::json!({"token_limit": 1000, "window_seconds": 60}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

/// Assert the live plugin cache installs `ai_rate_limiter` on the HTTP view and
/// never on the native-gRPC view.
fn assert_ai_rate_limiter_http_only(state: &ProxyState, proxy_id: &str, context: &str) {
    let http = state
        .plugin_cache
        .request_view("ferrum", proxy_id, ProxyProtocol::Http)
        .plugins()
        .iter()
        .any(|plugin| plugin.name() == "ai_rate_limiter");
    assert!(
        http,
        "{context}: ordinary HTTP AI traffic must remain eligible for token budgeting"
    );

    let grpc = state
        .plugin_cache
        .request_view("ferrum", proxy_id, ProxyProtocol::Grpc)
        .plugins()
        .iter()
        .any(|plugin| plugin.name() == "ai_rate_limiter");
    assert!(
        !grpc,
        "{context}: native gRPC must not receive an ai_rate_limiter instance that \
         can never charge the configured token budget"
    );
}

/// Every configuration path shares one plugin/protocol compatibility build, so
/// none of them can attach the HTTP-only limiter to native gRPC traffic: file
/// mode, database/admin-authored config, control-plane validation, and the data
/// plane's full-snapshot and incremental apply are all covered here.
#[tokio::test(flavor = "multi_thread")]
async fn ai_rate_limiter_is_never_installed_on_native_grpc_across_config_paths() {
    let config = GatewayConfig {
        version: ferrum_edge::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: vec![test_proxy("ai-proxy", "/ai")],
        plugin_configs: vec![ai_rate_limiter_plugin_config("ai-limit")],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };

    // File mode: config parsed and validated by the file loader.
    let directory = TempDir::new().unwrap();
    let config_path = directory.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let file_config = load_config_from_file(
        config_path.to_str().unwrap(),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect("file-mode config loads");
    let file_state = proxy_state_with_config_and_mode(
        file_config,
        ferrum_edge::config::env_config::OperatingMode::File,
    );
    assert_ai_rate_limiter_http_only(&file_state, "ai-proxy", "file mode");

    // Database/admin-authored config.
    let db_state = proxy_state_with_config_and_mode(
        config.clone(),
        ferrum_edge::config::env_config::OperatingMode::Database,
    );
    assert_ai_rate_limiter_http_only(&db_state, "ai-proxy", "database/admin mode");

    // Control-plane validation of the same resource set.
    let cp_state = proxy_state_with_config_and_mode(
        config.clone(),
        ferrum_edge::config::env_config::OperatingMode::ControlPlane,
    );
    assert_ai_rate_limiter_http_only(&cp_state, "ai-proxy", "control plane");

    // Data plane: distributed full snapshot, then an incremental delta that
    // re-publishes the same plugin config.
    let mut dp_bootstrap = config.clone();
    dp_bootstrap.plugin_configs.clear();
    let dp_state = proxy_state_with_config_and_mode(
        dp_bootstrap,
        ferrum_edge::config::env_config::OperatingMode::DataPlane,
    );
    assert_eq!(
        dp_state.update_config(config.clone()),
        ConfigApplyOutcome::Applied
    );
    assert_ai_rate_limiter_http_only(&dp_state, "ai-proxy", "data plane full snapshot");

    let mut updated = ai_rate_limiter_plugin_config("ai-limit");
    updated.config = serde_json::json!({"token_limit": 2000, "window_seconds": 60});
    updated.updated_at = UtcTimestamp::now();
    assert_eq!(
        dp_state
            .apply_incremental(delta_with_plugin(updated, UtcTimestamp::now()))
            .await,
        ConfigApplyOutcome::Applied
    );
    assert_ai_rate_limiter_http_only(&dp_state, "ai-proxy", "data plane incremental apply");
}

/// A live snapshot that still holds a duplicate API key (built directly here;
/// production loads now refuse one, issue #6572) cannot be patched while the
/// collision remains: a metadata-only delta is rejected and changes nothing.
/// A deletion that resolves the collision applies and leaves the key on the
/// remaining consumer.
#[tokio::test]
async fn consumer_delta_keeps_full_build_precedence_for_shared_api_keys() {
    let keyed = |id: &str| {
        let mut consumer = test_consumer(id, &format!("user-{id}"));
        consumer.credentials.insert(
            "keyauth".to_string(),
            serde_json::json!([{ "key": "shared-key-0123456789" }]),
        );
        consumer
    };
    let mut config = GatewayConfig {
        consumers: vec![keyed("a"), keyed("b")],
        ..Default::default()
    };
    config.normalize_fields();
    let state = proxy_state_with_config(config);
    let full_build_winner = |state: &ProxyState| {
        ferrum_edge::ConsumerIndex::new(&state.config.load().consumers)
            .find_by_api_key("shared-key-0123456789")
            .map(|consumer| consumer.id.clone())
    };
    let live_winner = |state: &ProxyState| {
        state
            .consumer_index
            .find_by_api_key("shared-key-0123456789")
            .map(|consumer| consumer.id.clone())
    };
    assert_eq!(live_winner(&state), full_build_winner(&state));

    // Unrelated metadata change on the shadowed consumer.
    let shadowed = if live_winner(&state).as_deref() == Some("a") {
        "b"
    } else {
        "a"
    };
    let mut relabeled = keyed(shadowed);
    relabeled
        .labels
        .insert("tier".to_string(), "gold".to_string());
    relabeled.updated_at = UtcTimestamp::now()
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let mut delta = empty_delta_at(UtcTimestamp::now());
    delta.added_or_modified_consumers = vec![relabeled];
    let outcome = state.apply_incremental(delta).await;
    assert!(
        matches!(outcome, ConfigApplyOutcome::Rejected { .. }),
        "a delta that keeps a shared API key must be rejected, got {outcome:?}"
    );
    assert!(
        state
            .config
            .load()
            .consumers
            .iter()
            .all(|consumer| !consumer.labels.contains_key("tier")),
        "the rejected metadata update must not publish"
    );
    assert_eq!(live_winner(&state), full_build_winner(&state));

    // Deleting the current winner hands the key to the remaining consumer.
    let winner = live_winner(&state).expect("winner");
    let mut delta = empty_delta_at(
        UtcTimestamp::now()
            .checked_add(::time::SignedDuration::seconds(2))
            .unwrap(),
    );
    delta.removed_consumer_ids = vec![NamespacedResourceId::new(
        ferrum_edge::config::types::default_namespace(),
        winner.clone(),
    )];
    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied,
        "deleting one side resolves the collision"
    );
    assert_eq!(live_winner(&state), full_build_winner(&state));
    assert!(live_winner(&state).is_some_and(|id| id != winner));
}

/// A delta that would make two consumers share an API key is rejected (issue
/// #6572): `ConsumerIndex` would otherwise resolve the key last-wins. The
/// last-known-good config stays live.
#[tokio::test]
async fn consumer_delta_introducing_shared_api_key_is_rejected() {
    let keyed = |id: &str, key: &str| {
        let mut consumer = test_consumer(id, &format!("user-{id}"));
        consumer
            .credentials
            .insert("keyauth".to_string(), serde_json::json!([{ "key": key }]));
        consumer
    };
    let mut config = GatewayConfig {
        consumers: vec![keyed("c-z", "zulu-api-key-0123456789")],
        ..Default::default()
    };
    config.normalize_fields();
    let state = proxy_state_with_config(config);
    let owner = |state: &ProxyState, key: &str| {
        state
            .consumer_index
            .find_by_api_key(key)
            .map(|consumer| consumer.id.clone())
    };

    // The delta must not publish at all, whichever id sorts first.
    let mut delta = empty_delta_at(UtcTimestamp::now());
    delta.added_or_modified_consumers = vec![keyed("c-a", "zulu-api-key-0123456789")];
    let outcome = state.apply_incremental(delta).await;
    assert!(
        matches!(outcome, ConfigApplyOutcome::Rejected { .. }),
        "a colliding delta must be rejected, got {outcome:?}"
    );
    assert_eq!(
        owner(&state, "zulu-api-key-0123456789").as_deref(),
        Some("c-z")
    );
    assert!(
        state
            .config
            .load()
            .consumers
            .iter()
            .all(|consumer| consumer.id != "c-a"),
        "the rejected delta must leave the previous config live"
    );

    // A non-colliding delta still applies.
    let mut delta = empty_delta_at(
        UtcTimestamp::now()
            .checked_add(::time::SignedDuration::seconds(1))
            .unwrap(),
    );
    delta.added_or_modified_consumers = vec![keyed("c-a", "alpha-api-key-0123456789")];
    assert_eq!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Applied
    );
    assert_eq!(
        owner(&state, "alpha-api-key-0123456789").as_deref(),
        Some("c-a")
    );
}

fn jwt_test_consumer(id: &str, secret: &str) -> Consumer {
    let mut consumer = test_consumer(id, id);
    consumer
        .credentials
        .insert("jwt".to_string(), serde_json::json!([{ "secret": secret }]));
    consumer
}

fn delta_with_consumers(consumers: Vec<Consumer>) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: consumers,
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    }
}

fn live_has_jwt(state: &ProxyState, id: &str) -> bool {
    state
        .config
        .load()
        .consumers
        .iter()
        .find(|consumer| consumer.id == id)
        .expect("consumer present")
        .credentials
        .contains_key("jwt")
}

/// PR #6865 review (SOL-2): successive consumer deltas must not reactivate a
/// JWT secret two Consumers shared. The first delta strips it from both
/// holders; a later point delta re-delivering one holder unchanged lands on a
/// snapshot that no longer shows the other holder, and must stay quarantined.
#[tokio::test(flavor = "multi_thread")]
async fn successive_consumer_deltas_cannot_reactivate_a_shared_jwt_secret() {
    const SHARED: &str = "shared-jwt-secret-0123456789abcdefghij";
    const EVE_OWN: &str = "eve-own-jwt-secret-0123456789abcdefghi";
    const ALICE_NEW: &str = "alice-new-jwt-secret-0123456789abcdefg";
    let state = proxy_state_with_config(GatewayConfig {
        consumers: vec![
            jwt_test_consumer("alice", SHARED),
            jwt_test_consumer("eve", EVE_OWN),
        ],
        ..GatewayConfig::default()
    });
    assert!(live_has_jwt(&state, "alice") && live_has_jwt(&state, "eve"));

    // Delta 1: Eve is re-provisioned out of band with Alice's secret.
    assert_eq!(
        state
            .apply_incremental(delta_with_consumers(vec![jwt_test_consumer("eve", SHARED)]))
            .await,
        ConfigApplyOutcome::Applied
    );
    assert!(!live_has_jwt(&state, "alice"));
    assert!(!live_has_jwt(&state, "eve"));

    // Delta 2: a metadata-only update re-delivers Alice with the same secret.
    let mut alice = jwt_test_consumer("alice", SHARED);
    alice.acl_groups = vec!["paid".to_string()];
    let _ = state
        .apply_incremental(delta_with_consumers(vec![alice]))
        .await;
    assert!(
        !live_has_jwt(&state, "alice"),
        "a once-shared secret must stay quarantined across deltas"
    );
    let reactivated = state
        .consumer_index
        .find_by_identity("alice")
        .is_some_and(|consumer| consumer.credentials.contains_key("jwt"));
    assert!(!reactivated, "the published index must not carry the key");

    // A new, distinct secret restores Alice.
    assert_eq!(
        state
            .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
                "alice", ALICE_NEW
            )]))
            .await,
        ConfigApplyOutcome::Applied
    );
    assert!(live_has_jwt(&state, "alice"));
}

/// The full-snapshot path records the shared secret too, so a delta after a
/// quarantining full reload cannot reactivate it either.
#[tokio::test(flavor = "multi_thread")]
async fn delta_after_quarantining_full_snapshot_keeps_shared_jwt_secret_out() {
    const SHARED: &str = "shared-jwt-secret-0123456789abcdefghij";
    let state = empty_proxy_state();
    let full = GatewayConfig {
        consumers: vec![
            jwt_test_consumer("alice", SHARED),
            jwt_test_consumer("eve", SHARED),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    let _ = state.update_config(full);
    assert!(!live_has_jwt(&state, "alice"));
    assert!(!live_has_jwt(&state, "eve"));

    let _ = state
        .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
            "alice", SHARED,
        )]))
        .await;
    assert!(!live_has_jwt(&state, "alice"));
}

/// PR #6865 review (SOL-4 / MUSE-2): a snapshot a full loader already
/// stripped carries the stripped shared secrets to `ProxyState`, so a later
/// raw delta re-delivering one holder stays quarantined.
#[tokio::test(flavor = "multi_thread")]
async fn loader_stripped_full_snapshot_seeds_the_shared_secret_history() {
    const SHARED: &str = "loader-shared-jwt-secret-0123456789abcdef";
    let mut loaded = GatewayConfig {
        consumers: vec![
            jwt_test_consumer("alice", SHARED),
            jwt_test_consumer("eve", SHARED),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    // What the SQL/Mongo full loaders do before returning the snapshot.
    let outcome = loaded.quarantine_invalid_jwt_credentials_against(
        &ferrum_edge::config::types::JwtSharedSecretHistory::default(),
    );
    loaded.quarantined_jwt_shared_secrets = outcome.shared;
    assert!(
        loaded
            .consumers
            .iter()
            .all(|c| !c.credentials.contains_key("jwt"))
    );

    let state = empty_proxy_state();
    assert!(state.update_config(loaded).accepted());
    assert_eq!(
        state
            .jwt_shared_secret_history
            .lock()
            .expect("history lock")
            .len(),
        1
    );

    let _ = state
        .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
            "alice", SHARED,
        )]))
        .await;
    assert!(!live_has_jwt(&state, "alice"));
}

/// PR #6865 review (SOL-5 / MUSE-4): a candidate that is rejected for any
/// reason records nothing into the shared-secret history.
#[tokio::test(flavor = "multi_thread")]
async fn rejected_candidate_does_not_record_shared_jwt_secrets() {
    const SHARED: &str = "rejected-shared-jwt-secret-0123456789abcd";
    let state = empty_proxy_state();
    let mut p1 = test_proxy("p1", "/dup");
    let mut p2 = test_proxy("p2", "/dup");
    p1.hosts = vec![];
    p2.hosts = vec![];
    let rejected = GatewayConfig {
        proxies: vec![p1, p2],
        consumers: vec![
            jwt_test_consumer("alice", SHARED),
            jwt_test_consumer("eve", SHARED),
        ],
        loaded_at: UtcTimestamp::now(),
        ..GatewayConfig::default()
    };
    assert!(matches!(
        state.update_config(rejected),
        ConfigApplyOutcome::Rejected { .. }
    ));
    assert!(
        state
            .jwt_shared_secret_history
            .lock()
            .expect("history lock")
            .is_empty()
    );

    // With nothing recorded, Alice alone with the secret is published.
    let _ = state
        .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
            "alice", SHARED,
        )]))
        .await;
    assert!(live_has_jwt(&state, "alice"));
}

/// Issue #6902: both raw and loader-quarantined startup snapshots seed the
/// history before constructing the request-facing ConsumerIndex.
#[tokio::test(flavor = "multi_thread")]
async fn initial_snapshot_seeds_all_quarantined_jwt_rotation_keys() {
    const SHARED: &str = "startup-shared-jwt-secret-0123456789abcdef";
    const OTHER: &str = "startup-other-jwt-secret-0123456789abcdefg";
    const NEW: &str = "startup-fresh-jwt-secret-0123456789abcdefg";
    for loader_stripped in [false, true] {
        let mut alice = jwt_test_consumer("alice", SHARED);
        alice.credentials.insert(
            "jwt".to_string(),
            serde_json::json!([{ "secret": SHARED }, { "secret": OTHER }]),
        );
        let mut initial = GatewayConfig {
            consumers: vec![alice, jwt_test_consumer("eve", SHARED)],
            ..GatewayConfig::default()
        };
        if loader_stripped {
            let outcome = initial.quarantine_invalid_jwt_credentials_against(&Default::default());
            initial.quarantined_jwt_shared_secrets = outcome.shared;
        }
        let state = proxy_state_with_config(initial);
        assert!(!live_has_jwt(&state, "alice"));
        assert!(!live_has_jwt(&state, "eve"));
        assert!(
            !state
                .consumer_index
                .find_by_identity("alice")
                .expect("Alice remains indexed")
                .credentials
                .contains_key("jwt")
        );
        assert_eq!(state.jwt_shared_secret_history.lock().unwrap().len(), 2);

        // The other key was unique before its array disappeared. A point
        // update assigning it to Eve must still fail closed.
        assert!(
            state
                .apply_incremental(delta_with_consumers(vec![jwt_test_consumer("eve", OTHER)]))
                .await
                .accepted()
        );
        assert!(!live_has_jwt(&state, "eve"));
        assert!(
            state
                .apply_incremental(delta_with_consumers(vec![jwt_test_consumer("eve", NEW)]))
                .await
                .accepted()
        );
        assert!(live_has_jwt(&state, "eve"));
    }
}

/// Exercise the real comparison/freshness seam without a network or timers.
/// Neither a stale fence nor a later apply rejection accepts these records.
#[tokio::test(flavor = "multi_thread")]
async fn comparing_stale_or_rejected_snapshots_does_not_record_jwt_history() {
    use ferrum_edge::grpc::configsync_lifecycle::{
        AppliedSnapshotAuthority, FullSnapshotStreamDisposition, GatewayTrustEquivalenceState,
        full_snapshot_stream_disposition, gateway_config_content_matches,
        snapshot_requires_older_payload_exception,
    };

    const SHARED: &str = "compared-shared-jwt-secret-0123456789abcde";
    for loader_stripped in [false, true] {
        let state = empty_proxy_state();
        let authority = AppliedSnapshotAuthority {
            version: Some(state.current_config().loaded_at),
            source_cp_url: "http://cp-primary:50051".to_string(),
            gateway_trust: GatewayTrustEquivalenceState::Absent,
        };
        let mut candidate = GatewayConfig {
            proxies: vec![test_proxy("p1", "/dup"), test_proxy("p2", "/dup")],
            consumers: vec![
                jwt_test_consumer("alice", SHARED),
                jwt_test_consumer("eve", SHARED),
            ],
            loaded_at: state
                .current_config()
                .loaded_at
                .checked_sub(::time::SignedDuration::hours(1))
                .unwrap(),
            ..GatewayConfig::default()
        };
        if loader_stripped {
            let outcome = candidate.quarantine_invalid_jwt_credentials_against(&Default::default());
            candidate.quarantined_jwt_shared_secrets = outcome.shared;
        }
        let fallback = "http://cp-fallback:50051";
        assert!(snapshot_requires_older_payload_exception(
            Some(&authority),
            candidate.loaded_at,
            fallback,
        ));
        let comparable = state.canonicalize_snapshot_for_comparison(&candidate);
        assert!(
            comparable
                .consumers
                .iter()
                .all(|c| !c.has_credential("jwt"))
        );
        let equivalent = gateway_config_content_matches(&state.current_config(), &comparable);
        assert!(!equivalent);
        assert!(matches!(
            full_snapshot_stream_disposition(
                Some(&authority),
                candidate.loaded_at,
                fallback,
                equivalent,
            ),
            FullSnapshotStreamDisposition::RefuseAndTerminate(_)
        ));
        assert!(state.jwt_shared_secret_history.lock().unwrap().is_empty());

        // The same comparison may precede an apply that fails validation.
        assert!(matches!(
            state.update_config(candidate),
            ConfigApplyOutcome::Rejected { .. }
        ));
        assert!(state.jwt_shared_secret_history.lock().unwrap().is_empty());
        assert!(state.current_config().consumers.is_empty());
        assert!(
            state
                .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
                    "alice", SHARED
                )]))
                .await
                .accepted()
        );
        assert!(live_has_jwt(&state, "alice"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_delta_does_not_record_jwt_history() {
    const SHARED: &str = "delta-rejected-jwt-secret-0123456789abcdef";
    let state = empty_proxy_state();
    let mut delta = delta_with_consumers(vec![
        jwt_test_consumer("alice", SHARED),
        jwt_test_consumer("eve", SHARED),
    ]);
    delta.added_or_modified_proxies = vec![test_proxy("p1", "/dup"), test_proxy("p2", "/dup")];
    assert!(matches!(
        state.apply_incremental(delta).await,
        ConfigApplyOutcome::Rejected { .. }
    ));
    assert!(state.jwt_shared_secret_history.lock().unwrap().is_empty());
    assert!(state.current_config().consumers.is_empty());
    assert!(
        state
            .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
                "alice", SHARED
            )]))
            .await
            .accepted()
    );
    assert!(live_has_jwt(&state, "alice"));
}

/// An accepted records-only snapshot must seed history even when no resources
/// need publishing. These local records never travel on the wire.
#[tokio::test(flavor = "multi_thread")]
async fn accepted_empty_full_snapshot_records_loader_stripped_jwt_secrets() {
    const SHARED: &str = "empty-loader-jwt-secret-0123456789abcdefgh";
    let mut loaded = GatewayConfig {
        consumers: vec![
            jwt_test_consumer("alice", SHARED),
            jwt_test_consumer("eve", SHARED),
        ],
        ..GatewayConfig::default()
    };
    let outcome = loaded.quarantine_invalid_jwt_credentials_against(&Default::default());
    loaded.quarantined_jwt_shared_secrets = outcome.shared;
    loaded.consumers.clear();
    let state = empty_proxy_state();
    assert_eq!(state.update_config(loaded), ConfigApplyOutcome::Unchanged);
    assert_eq!(state.jwt_shared_secret_history.lock().unwrap().len(), 1);
    assert!(
        state
            .apply_incremental(delta_with_consumers(vec![jwt_test_consumer(
                "alice", SHARED
            )]))
            .await
            .accepted()
    );
    assert!(!live_has_jwt(&state, "alice"));
}

/// Apply one upstream upsert as an incremental delta.
async fn apply_upstream_upsert(state: &ProxyState, upstream: Upstream) -> ConfigApplyOutcome {
    apply_upstream_upsert_at(state, upstream, UtcTimestamp::now()).await
}

/// Apply one upstream upsert as an incremental delta polled at `poll_timestamp`.
async fn apply_upstream_upsert_at(
    state: &ProxyState,
    upstream: Upstream,
    poll_timestamp: UtcTimestamp,
) -> ConfigApplyOutcome {
    state
        .apply_incremental(IncrementalResult {
            added_or_modified_proxies: vec![],
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![upstream],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp,
        })
        .await
}

fn state_with_upstream_route(upstream: Upstream) -> ProxyState {
    let mut proxy = test_proxy("p1", "/p1");
    proxy.upstream_id = Some(upstream.id.clone());
    proxy_state_with_config(GatewayConfig {
        proxies: vec![proxy],
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_runtime_only_target_change_reaches_the_balancer_and_the_document() {
    // `service_port_policy_key` is serde-skipped, so a same-`updated_at`
    // in-process upsert that changes only it is invisible to a JSON
    // comparison. It selects the per-port traffic policy, so the stored base
    // and the live balancer must both take it.
    let upstream = test_upstream("u1", "127.0.0.1", 61421);
    let state = state_with_upstream_route(upstream.clone());
    let mut rekeyed = upstream;
    rekeyed.targets[0].service_port_policy_key = Some(61422);
    let outcome = apply_upstream_upsert(&state, rekeyed).await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    let stored_key = state.config.load().upstreams[0].targets[0].service_port_policy_key;
    let served_key = ferrum_edge::load_balancer::LoadBalancerCache::select_target_from(
        &state.load_balancer_cache.load(),
        &ferrum_edge::config::types::default_namespace(),
        "u1",
        "key",
        None,
    )
    .expect("balancer for u1")
    .target
    .service_port_policy_key;
    assert_eq!((stored_key, served_key), (Some(61422), Some(61422)));
}

/// The target port of `upstream_id` in the stored document, in the request
/// epoch's document, and as selected by the live load balancer.
fn stored_epoch_and_served_port(state: &ProxyState, upstream_id: &str) -> (u16, u16, u16) {
    fn port_in(config: &GatewayConfig, upstream_id: &str) -> u16 {
        config
            .upstreams
            .iter()
            .find(|upstream| upstream.id == upstream_id)
            .expect("configured upstream")
            .targets[0]
            .port
    }
    let served = ferrum_edge::load_balancer::LoadBalancerCache::select_target_from(
        &state.load_balancer_cache.load(),
        &ferrum_edge::config::types::default_namespace(),
        upstream_id,
        "key",
        None,
    )
    .expect("live balancer")
    .target
    .port;
    (
        port_in(&state.config.load(), upstream_id),
        port_in(state.request_epoch.load().config(), upstream_id),
        served,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_upstream_change_with_a_repeated_timestamp_reaches_the_balancer() {
    // The poll finds an upstream row by its change record, so the row can
    // carry a new target under the `updated_at` it already had. ConfigDelta
    // compares upstream timestamps only. The change must still reach the
    // request path: the poll cursor moves past the row, so nothing would
    // deliver it again.
    let upstream = test_upstream("u1", "127.0.0.1", 61420);
    let state = state_with_upstream_route(upstream.clone());

    let mut moved = upstream;
    moved.targets[0].port = 61421;
    let outcome = apply_upstream_upsert(&state, moved.clone()).await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    assert_eq!(
        stored_epoch_and_served_port(&state, "u1"),
        (61421, 61421, 61421)
    );

    // Delivering the same row again changes nothing.
    let outcome = apply_upstream_upsert(&state, moved).await;
    assert_eq!(outcome, ConfigApplyOutcome::Unchanged);
    assert_eq!(
        stored_epoch_and_served_port(&state, "u1"),
        (61421, 61421, 61421)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_repeated_timestamp_route_and_upstream_change_publish_together() {
    // A proxy and its upstream both change under their old `updated_at`. The
    // proxy change alone already publishes a new epoch, which carries the new
    // upstream in its document, so the balancer must move with it.
    let upstream = test_upstream("u1", "127.0.0.1", 61430);
    let state = state_with_upstream_route(upstream.clone());

    let mut proxy = state.config.load().proxies[0].clone();
    proxy.backend_read_timeout_ms = 7_500;
    let mut moved = upstream;
    moved.targets[0].port = 61431;
    let outcome = state
        .apply_incremental(IncrementalResult {
            added_or_modified_proxies: vec![proxy],
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![moved],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp: UtcTimestamp::now(),
        })
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);
    assert_eq!(
        resolved_route(&state, "example.com", "/p1").backend_read_timeout_ms,
        7_500
    );
    assert_eq!(
        stored_epoch_and_served_port(&state, "u1"),
        (61431, 61431, 61431)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_noop_never_stores_an_admission_identity_the_epoch_lacks() {
    // `Upstream::k8s_service_uid` is serde-skipped and derives the upstream's
    // pending-admission scope, and neither ConfigDelta nor the projected
    // route/dispatch comparisons look at it. A same-`updated_at` upsert that
    // changes only it is a no-op for the request path, so the stored base
    // (the next delta's starting point) must keep the identity the request
    // epoch serves rather than the candidate's.
    let mut upstream = test_upstream("u1", "127.0.0.1", 61423);
    upstream.k8s_service_uid = Some("uid-before".to_string());
    let state = state_with_upstream_route(upstream.clone());
    let loaded_before = state.config.load().loaded_at;

    let mut reassigned = upstream;
    reassigned.k8s_service_uid = Some("uid-after".to_string());
    let outcome = apply_upstream_upsert(&state, reassigned).await;
    assert!(outcome.accepted(), "{outcome:?}");

    let stored = state.config.load();
    let epoch_uid = state.request_epoch.load().config().upstreams[0]
        .k8s_service_uid
        .clone();
    assert_eq!(
        stored.upstreams[0].k8s_service_uid, epoch_uid,
        "the stored document must keep the admission identity the request epoch serves ({outcome:?})"
    );
    assert_eq!(epoch_uid.as_deref(), Some("uid-before"));
    assert!(
        stored.loaded_at > loaded_before,
        "the accepted delta's metadata is still recorded on the base"
    );
}

#[test]
fn incremental_noop_never_overwrites_a_base_accepted_while_it_staged() {
    // A delta stages its candidate from the stored base before it takes the
    // publication lock. If another writer accepts a newer base in between,
    // the delta's no-op record must not carry the older document metadata
    // over it.
    //
    // Nothing but the delta may read the stored base while this test watches
    // its reference count. Build the state on a runtime that is shut down
    // right after (cancelling every background task `ProxyState::new`
    // started), with backend TLS live reload off as well.
    let upstream = test_upstream("u1", "127.0.0.1", 61424);
    let mut proxy = test_proxy("p1", "/p1");
    proxy.upstream_id = Some(upstream.id.clone());
    let mut env_config = test_env_config();
    env_config.backend_tls_live_reload_enabled = false;
    let setup_runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("setup runtime");
    let state = {
        let _entered = setup_runtime.enter();
        proxy_state_with_config_and_env(
            GatewayConfig {
                proxies: vec![proxy],
                upstreams: vec![upstream.clone()],
                ..GatewayConfig::default()
            },
            env_config,
        )
    };
    setup_runtime.shutdown_timeout(std::time::Duration::from_secs(5));

    // Distinct fixed stamps, so the final assertions tell the delta's record
    // apart from the concurrent writer's.
    let delta_polled_at = UtcTimestamp::from_unix_timestamp(1_700_000_000).unwrap();
    let concurrent_loaded_at = UtcTimestamp::from_unix_timestamp(1_700_000_100).unwrap();

    let publication_lock = Arc::clone(&state.gateway_trust_publication_lock);
    let guard = publication_lock.lock().unwrap();
    // The delta clones the stored base by taking a strong reference to it
    // (`load_full`) and holds that reference until it publishes. Store a base
    // only this test and the swap hold (same content, under the lock, as any
    // writer would) and wait for the delta's reference instead of a fixed
    // delay, so the concurrent store below always lands after the delta
    // captured the original base.
    let original_base = Arc::new((*state.config.load_full()).clone());
    state.config.store(Arc::clone(&original_base));
    assert_eq!(
        Arc::strong_count(&original_base),
        2,
        "only the swap and this test hold the original base"
    );
    // Run the delta on its own thread and runtime: it blocks that thread on
    // the publication lock this test holds.
    let applying = {
        let state = state.clone();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("delta runtime")
                // Re-delivering the same row is a request-visible no-op.
                .block_on(apply_upstream_upsert_at(&state, upstream, delta_polled_at))
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while Arc::strong_count(&original_base) < 3 {
        assert!(
            std::time::Instant::now() < deadline,
            "the delta never captured the stored base"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut concurrent = (*original_base).clone();
    concurrent.version = "concurrent-base".to_string();
    concurrent.known_namespaces = vec!["concurrent-ns".to_string()];
    concurrent.loaded_at = concurrent_loaded_at;
    state.config.store(Arc::new(concurrent));
    drop(original_base);
    drop(guard);

    let outcome = applying.join().expect("delta thread");
    assert!(outcome.accepted(), "{outcome:?}");
    let stored = state.config.load();
    assert_eq!(
        stored.version, "concurrent-base",
        "the delta must not overwrite a base accepted after it staged ({outcome:?})"
    );
    assert_eq!(stored.known_namespaces, vec!["concurrent-ns".to_string()]);
    assert_eq!(stored.loaded_at, concurrent_loaded_at);
}

/// Holds the capability-refresh runner role, so a refresh a config change
/// schedules stays visible as the coalescer's pending flag and never probes.
struct HeldCapabilityRefresh {
    coalescer: ferrum_edge::proxy::backend_capabilities::SharedRefreshCoalescer,
    _guard: ferrum_edge::proxy::backend_capabilities::RefreshRunnerGuard,
}

impl HeldCapabilityRefresh {
    fn new(state: &ProxyState) -> Self {
        use ferrum_edge::proxy::backend_capabilities::RefreshRole;

        let coalescer = Arc::clone(&state.backend_capabilities_refresh);
        let RefreshRole::Runner(guard) = coalescer.request() else {
            panic!("no refresh may be running yet");
        };
        assert!(coalescer.take_pending());
        Self {
            coalescer,
            _guard: guard,
        }
    }

    /// Whether a refresh was requested since the last call.
    fn take_scheduled(&self) -> bool {
        self.coalescer.take_pending()
    }
}

fn capability_refresh_base() -> GatewayConfig {
    let mut routed = test_proxy("routed", "/routed");
    routed.upstream_id = Some("u1".to_string());
    GatewayConfig {
        proxies: vec![test_proxy("direct", "/direct"), routed],
        consumers: vec![test_consumer("c1", "alice")],
        plugin_configs: vec![test_plugin_config("log", true)],
        upstreams: vec![test_upstream("u1", "backend.test", 8443)],
        ..Default::default()
    }
}

/// Issue #8267: a consumer edit cannot change what the gateway probes, so it
/// must not dial every backend again. Every other change still must.
#[tokio::test(flavor = "multi_thread")]
async fn full_reload_schedules_a_capability_refresh_unless_only_consumers_changed() {
    let state = proxy_state_with_config(capability_refresh_base());
    let refresh = HeldCapabilityRefresh::new(&state);
    let reload = |edit: &dyn Fn(&mut GatewayConfig)| {
        let mut candidate = (*state.current_config()).clone();
        // Every reload carries a consumer change; `edit` adds the rest.
        candidate.consumers[0].username.push('x');
        candidate.consumers[0].updated_at = UtcTimestamp::now();
        edit(&mut candidate);
        assert_eq!(state.update_config(candidate), ConfigApplyOutcome::Applied);
        refresh.take_scheduled()
    };

    assert!(!reload(&|_| {}), "consumer modified");
    assert!(
        !reload(&|config| config.consumers.push(test_consumer("c2", "bob"))),
        "consumer added"
    );
    assert!(
        !reload(&|config| config.consumers.truncate(1)),
        "consumer removed"
    );

    assert!(
        reload(&|config| config.proxies.push(test_proxy("new", "/new"))),
        "proxy added"
    );
    assert!(
        reload(&|config| config.proxies.retain(|proxy| proxy.id != "new")),
        "proxy removed"
    );
    // Invisible to ConfigDelta: the upstream row keeps its `updated_at`.
    assert!(
        reload(&|config| config.upstreams[0].targets[0].host = "moved.test".to_string()),
        "upstream retargeted under a reused timestamp"
    );
    assert!(
        reload(&|config| config.upstreams[0].backend_tls_sni = Some("sni.test".to_string())),
        "upstream TLS changed under a reused timestamp"
    );
    assert!(
        reload(&|config| {
            config.plugin_configs[0].enabled = false;
            config.plugin_configs[0].updated_at = UtcTimestamp::now();
        }),
        "plugin config changed"
    );
    assert!(
        reload(&|config| config.mesh = Some(Default::default())),
        "a mesh block always refreshes"
    );
    assert!(reload(&|_| {}), "a mesh block always refreshes");
    assert!(reload(&|config| config.mesh = None), "mesh block withdrawn");
    assert!(!reload(&|_| {}), "consumer modified again");
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_apply_schedules_a_capability_refresh_unless_only_consumers_changed() {
    let state = proxy_state_with_config(capability_refresh_base());
    let refresh = HeldCapabilityRefresh::new(&state);

    let mut consumer_only = empty_delta_at(UtcTimestamp::now());
    consumer_only.added_or_modified_consumers = vec![test_consumer("c2", "bob")];
    consumer_only.removed_consumer_ids = vec![NamespacedResourceId::new(
        ferrum_edge::config::types::default_namespace(),
        "c1",
    )];
    assert_eq!(
        state.apply_incremental(consumer_only).await,
        ConfigApplyOutcome::Applied
    );
    assert!(!refresh.take_scheduled(), "consumer-only delta");
    assert_eq!(state.current_config().consumers.len(), 1);

    // The upstream keeps its `updated_at`, so ConfigDelta reports only the
    // consumer.
    let mut hidden_upstream = empty_delta_at(UtcTimestamp::now());
    let mut upstream = state.current_config().upstreams[0].clone();
    upstream.targets[0].host = "moved.test".to_string();
    hidden_upstream.added_or_modified_consumers = vec![test_consumer("c3", "carol")];
    hidden_upstream.added_or_modified_upstreams = vec![upstream];
    assert_eq!(
        state.apply_incremental(hidden_upstream).await,
        ConfigApplyOutcome::Applied
    );
    assert!(
        refresh.take_scheduled(),
        "upstream under a reused timestamp"
    );

    assert_eq!(
        state
            .apply_incremental(delta_with_proxy(
                test_proxy("new", "/new"),
                UtcTimestamp::now()
            ))
            .await,
        ConfigApplyOutcome::Applied
    );
    assert!(refresh.take_scheduled(), "proxy added");
}

fn replace_gateway_trust(authority: u8) -> GatewayTrustCommit {
    GatewayTrustCommit::Replace(RuntimeTrustBundleSet {
        local: RuntimeTrustBundle {
            trust_domain: TrustDomain::new("cp.local").unwrap(),
            x509_authorities: vec![vec![authority]],
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        },
        federated: Default::default(),
    })
}

/// Trust commits published beside a consumer change, with whether each must
/// schedule a refresh: an HBONE probe verifies its peer against the live roots.
fn trust_commits_and_expected_refresh() -> [(&'static str, GatewayTrustCommit, bool); 7] {
    [
        ("no trust decision", GatewayTrustCommit::Unchanged, false),
        ("nothing to clear", GatewayTrustCommit::Clear, false),
        ("roots installed", replace_gateway_trust(7), true),
        ("same roots redelivered", replace_gateway_trust(7), false),
        ("roots replaced", replace_gateway_trust(8), true),
        ("roots withdrawn", GatewayTrustCommit::Clear, true),
        ("trust unchanged", GatewayTrustCommit::Unchanged, false),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn full_reload_of_consumers_refreshes_capabilities_when_trust_changes() {
    let state = proxy_state_with_config(capability_refresh_base());
    let refresh = HeldCapabilityRefresh::new(&state);
    let consumer_edit = || {
        let mut candidate = (*state.current_config()).clone();
        candidate.consumers[0].username.push('x');
        candidate.consumers[0].updated_at = UtcTimestamp::now();
        candidate
    };
    for (case, commit, expected) in trust_commits_and_expected_refresh() {
        assert_eq!(
            state.update_config_with_gateway_trust(consumer_edit(), commit),
            ConfigApplyOutcome::Applied,
            "{case}"
        );
        assert_eq!(refresh.take_scheduled(), expected, "{case}");
    }

    // HBONE probes are refused until the database settles trust, and the
    // reload that settles it may change only consumers.
    state.mark_gateway_trust_authority_unresolved();
    assert_eq!(
        state.update_config(consumer_edit()),
        ConfigApplyOutcome::Applied
    );
    assert!(refresh.take_scheduled(), "trust authority unresolved");
    assert!(state.resolve_gateway_trust_authority());
    assert_eq!(
        state.update_config(consumer_edit()),
        ConfigApplyOutcome::Applied
    );
    assert!(!refresh.take_scheduled(), "trust authority settled");
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_consumer_change_refreshes_capabilities_when_trust_changes() {
    let state = proxy_state_with_config(capability_refresh_base());
    let refresh = HeldCapabilityRefresh::new(&state);
    for (index, (case, commit, expected)) in
        trust_commits_and_expected_refresh().into_iter().enumerate()
    {
        let mut delta = empty_delta_at(UtcTimestamp::now());
        delta.added_or_modified_consumers = vec![test_consumer(
            &format!("added-{index}"),
            &format!("user-{index}"),
        )];
        assert_eq!(
            state
                .apply_incremental_with_gateway_trust(delta, Some(commit))
                .await,
            ConfigApplyOutcome::Applied,
            "{case}"
        );
        assert_eq!(refresh.take_scheduled(), expected, "{case}");
    }
}

/// Issue #8277: normalization already projects upstream TLS, so one apply
/// projects once, and the published proxies carry the replaced upstream's TLS.
#[tokio::test(flavor = "multi_thread")]
async fn a_config_apply_projects_upstream_tls_once() {
    use ferrum_edge::config::types::upstream_tls_projections_for_test;

    let published_sni = |state: &ProxyState| {
        state
            .current_config()
            .proxies
            .iter()
            .find(|proxy| proxy.id == "routed")
            .and_then(|proxy| proxy.resolved_tls.sni.clone())
    };
    let state = proxy_state_with_config(capability_refresh_base());

    let mut candidate = (*state.current_config()).clone();
    candidate.upstreams[0].backend_tls_sni = Some("full.test".to_string());
    candidate.upstreams[0].updated_at = UtcTimestamp::now();
    let before = upstream_tls_projections_for_test();
    assert_eq!(state.update_config(candidate), ConfigApplyOutcome::Applied);
    assert_eq!(upstream_tls_projections_for_test() - before, 1);
    assert_eq!(published_sni(&state).as_deref(), Some("full.test"));

    let mut upstream = state.current_config().upstreams[0].clone();
    upstream.backend_tls_sni = Some("delta.test".to_string());
    upstream.updated_at = UtcTimestamp::now();
    let before = upstream_tls_projections_for_test();
    assert_eq!(
        apply_upstream_upsert_at(&state, upstream, UtcTimestamp::now()).await,
        ConfigApplyOutcome::Applied
    );
    assert_eq!(upstream_tls_projections_for_test() - before, 1);
    assert_eq!(published_sni(&state).as_deref(), Some("delta.test"));
}
