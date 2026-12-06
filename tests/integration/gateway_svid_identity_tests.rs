use std::collections::HashMap;

use ferrum_edge::config::EnvConfig;
use ferrum_edge::config::types::{GatewayConfig, PluginScope, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::identity::spiffe::{SpiffeId, spiffe_id_to_san};
use ferrum_edge::plugins::ProxyProtocol;
use ferrum_edge::proxy::ProxyState;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use serde_json::json;

struct GeneratedSvid {
    _dir: tempfile::TempDir,
    cert_path: String,
    key_path: String,
    trust_bundle_path: String,
}

fn generate_gateway_svid() -> GeneratedSvid {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    ca_params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_pem = ca_cert.pem();
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut leaf_params = CertificateParams::default();
    leaf_params.distinguished_name = DistinguishedName::new();
    let id = SpiffeId::new("spiffe://corp.example/ns/gateway/sa/edge").expect("spiffe id");
    leaf_params
        .subject_alt_names
        .push(spiffe_id_to_san(&id).expect("spiffe san"));
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    leaf_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    leaf_params.not_after = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf cert");

    let dir = tempfile::tempdir().expect("temp dir");
    let cert_path = dir.path().join("gateway-svid.pem");
    let key_path = dir.path().join("gateway-svid.key");
    let trust_bundle_path = dir.path().join("gateway-trust.pem");
    std::fs::write(&cert_path, leaf_cert.pem()).expect("write cert");
    std::fs::write(&key_path, leaf_key.serialize_pem()).expect("write key");
    std::fs::write(&trust_bundle_path, ca_pem).expect("write trust");

    GeneratedSvid {
        _dir: dir,
        cert_path: cert_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        trust_bundle_path: trust_bundle_path.to_string_lossy().to_string(),
    }
}

fn test_dns_cache() -> DnsCache {
    DnsCache::new(DnsConfig {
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
    })
}

#[tokio::test]
async fn reqwest_rotation_timer_retires_old_generation_and_keeps_current_and_static_entries() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let files = generate_gateway_svid();
    let static_files = generate_gateway_svid();
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some(files.cert_path.clone()),
        gateway_svid_key_path: Some(files.key_path.clone()),
        gateway_svid_trust_bundle_path: Some(files.trust_bundle_path.clone()),
        mesh_svid_rotation_drain_seconds: 1,
        ..Default::default()
    };
    let (state, handles) = ProxyState::new(
        GatewayConfig::default(),
        test_dns_cache(),
        env_config,
        None,
        None,
    )
    .expect("proxy state");

    // Establish a consumed baseline before inserting entries. Otherwise the
    // watch task's first poll could adopt the outgoing revision as its baseline.
    state.backend_svid_rotation_tx.send_replace(7);
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.backend_svid_generation.load(Ordering::Acquire) != 7 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("rotation consumer must observe the baseline");

    let mut proxy: Proxy = serde_json::from_value(json!({
        "id": "svid-pool-drain",
        "listen_path": "/",
        "backend_scheme": "https",
        "backend_host": "localhost",
        "backend_port": 8443,
        "pool_idle_timeout_seconds": 3600
    }))
    .expect("proxy fixture");
    proxy.normalize_fields();
    proxy.resolved_tls.client_cert_path = Some(files.cert_path.clone());
    proxy.resolved_tls.client_key_path = Some(files.key_path.clone());
    let old_key = state.connection_pool.pool_key_for_warmup(&proxy);
    assert!(old_key.contains("|svidg=7|rcfg=i3600;"), "{old_key}");
    drop(state.connection_pool.get_client(&proxy).await.unwrap());

    let mut static_proxy = proxy.clone();
    static_proxy.resolved_tls.client_cert_path = Some(static_files.cert_path.clone());
    static_proxy.resolved_tls.client_key_path = Some(static_files.key_path.clone());
    let static_key = state.connection_pool.pool_key_for_warmup(&static_proxy);
    assert!(static_key.contains("|svidg=static|rcfg="));
    drop(
        state
            .connection_pool
            .get_client(&static_proxy)
            .await
            .unwrap(),
    );
    let before = state.connection_pool.get_stats().entries_per_host;
    assert_eq!(before.len(), 2);
    assert!(before.contains_key(&old_key) && before.contains_key(&static_key));

    // Exercise the production rotation consumer and its configured one-second
    // delayed drain; do not call force_drain_svid_generation from the test.
    state.backend_svid_rotation_tx.send_replace(8);
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.backend_svid_generation.load(Ordering::Acquire) != 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("rotation consumer must advance the generation");
    let current_key = state.connection_pool.pool_key_for_warmup(&proxy);
    assert!(current_key.contains("|svidg=8|rcfg="));
    drop(state.connection_pool.get_client(&proxy).await.unwrap());

    // Ten seconds permits hosted-runner scheduling delay but is far below the
    // 3,600-second idle timeout, so idle pruning cannot satisfy this assertion.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let entries = state.connection_pool.get_stats().entries_per_host;
            assert!(entries.contains_key(&current_key));
            assert!(entries.contains_key(&static_key));
            if !entries.contains_key(&old_key) {
                assert_eq!(entries.len(), 2);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("retired reqwest entry must leave within the rotation drain window");
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn proxy_state_loads_gateway_svid_bundle_from_env_config() {
    let files = generate_gateway_svid();
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some(files.cert_path),
        gateway_svid_key_path: Some(files.key_path),
        gateway_svid_trust_bundle_path: Some(files.trust_bundle_path),
        ..Default::default()
    };

    let (state, handles) = ProxyState::new(
        GatewayConfig::default(),
        test_dns_cache(),
        env_config,
        None,
        None,
    )
    .expect("proxy state");

    let loaded = state.gateway_svid_bundle.load_full();
    let bundle = loaded.as_ref().as_ref().expect("gateway svid loaded");
    assert_eq!(
        bundle.spiffe_id.as_str(),
        "spiffe://corp.example/ns/gateway/sa/edge"
    );
    assert_eq!(bundle.trust_bundles.local.x509_authorities.len(), 1);
    for handle in handles {
        handle.abort();
    }
}

/// A validated source change must reach the live SVID slot **and** advance the
/// backend SVID generation, in that order, so pool keys (`|svidg=<n>`), pool
/// drains, and health-probe restarts all observe one coherent update (#3625).
#[tokio::test]
async fn gateway_svid_source_change_publishes_a_backend_rotation_generation() {
    let files = generate_gateway_svid();
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some(files.cert_path.clone()),
        gateway_svid_key_path: Some(files.key_path.clone()),
        gateway_svid_trust_bundle_path: Some(files.trust_bundle_path.clone()),
        ..Default::default()
    };

    let (state, handles) = ProxyState::new(
        GatewayConfig::default(),
        test_dns_cache(),
        env_config,
        None,
        None,
    )
    .expect("proxy state");

    assert_eq!(*state.backend_svid_rotation_tx.borrow(), 0);
    let original_leaf = state
        .gateway_svid_bundle
        .load_full()
        .as_ref()
        .as_ref()
        .expect("gateway svid loaded")
        .cert_chain_der
        .clone();

    // A complete replacement generation written over the configured sources.
    let rotated = generate_gateway_svid();
    for (from, to) in [
        (&rotated.key_path, &files.key_path),
        (&rotated.cert_path, &files.cert_path),
        (&rotated.trust_bundle_path, &files.trust_bundle_path),
    ] {
        let bytes = std::fs::read(from).expect("read rotated material");
        std::fs::write(to, bytes).expect("write rotated material");
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while *state.backend_svid_rotation_tx.borrow() == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    assert_eq!(
        *state.backend_svid_rotation_tx.borrow(),
        1,
        "a validated SVID source change must publish exactly one rotation generation"
    );
    let rotated_leaf = state
        .gateway_svid_bundle
        .load_full()
        .as_ref()
        .as_ref()
        .expect("gateway svid still loaded")
        .cert_chain_der
        .clone();
    assert_ne!(
        rotated_leaf, original_leaf,
        "the live SVID slot must hold the rotated material once the generation advanced"
    );
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn proxy_state_auto_injects_gateway_workload_metrics_from_svid() {
    let files = generate_gateway_svid();
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some(files.cert_path),
        gateway_svid_key_path: Some(files.key_path),
        gateway_svid_trust_bundle_path: Some(files.trust_bundle_path),
        ..Default::default()
    };
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "edge-proxy",
        "listen_path": "/",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 8080
    }))
    .expect("proxy fixture");
    let config = GatewayConfig {
        proxies: vec![proxy],
        ..GatewayConfig::default()
    };

    let (state, handles) =
        ProxyState::new(config, test_dns_cache(), env_config, None, None).expect("proxy state");

    let loaded_config = state.config.load_full();
    let plugin = loaded_config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.id == "ferrum-internal-gateway-workload-metrics")
        .expect("gateway workload metrics plugin should be auto-injected");
    assert_eq!(plugin.plugin_name, "workload_metrics");
    assert_eq!(plugin.scope, PluginScope::Global);
    assert_eq!(
        plugin
            .config
            .get("workload_spiffe_id")
            .and_then(serde_json::Value::as_str),
        Some("spiffe://corp.example/ns/gateway/sa/edge")
    );

    let plugins =
        state
            .plugin_cache
            .get_plugins_for_protocol("ferrum", "edge-proxy", ProxyProtocol::Http);
    assert!(
        plugins
            .iter()
            .any(|plugin| plugin.name() == "workload_metrics"),
        "auto-injected workload_metrics should be active for HTTP proxies"
    );
    for handle in handles {
        handle.abort();
    }
}

fn global_stdout_logging(id: &str, enabled: bool) -> ferrum_edge::config::types::PluginConfig {
    let at = "2026-07-01T11:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .expect("timestamp");
    ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: "stdout_logging".to_string(),
        config: json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: at,
        updated_at: at,
    }
}

/// Issue #7571 with a gateway SVID: the DP injects its managed
/// `workload_metrics` plugin into every document it holds. After an empty first
/// snapshot that managed entry is the only plugin, so a later CP delta appends
/// operator plugins AFTER it, while a full snapshot of the same CP state gets
/// the managed entry appended after them. Both documents must compare equal, or
/// the ConfigSync freshness check fences a current fallback CP. A fallback
/// whose content really differs must still be refused.
#[tokio::test]
async fn gateway_svid_delta_and_full_snapshot_of_same_state_compare_equal() {
    use ferrum_edge::config::db_loader::IncrementalResult;
    use ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches;
    use ferrum_edge::time_compat::UtcTimestamp;

    let files = generate_gateway_svid();
    let env_config = EnvConfig {
        gateway_svid_cert_path: Some(files.cert_path),
        gateway_svid_key_path: Some(files.key_path),
        gateway_svid_trust_bundle_path: Some(files.trust_bundle_path),
        ..Default::default()
    };
    let (state, handles) = ProxyState::new(
        GatewayConfig::default(),
        test_dns_cache(),
        env_config,
        None,
        None,
    )
    .expect("proxy state");

    let base_at = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let empty_snapshot = GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        loaded_at: base_at,
        ..GatewayConfig::default()
    };
    assert!(state.update_config(empty_snapshot).accepted());

    let delta_at = "2026-07-01T12:01:00Z".parse::<UtcTimestamp>().unwrap();
    let outcome = state
        .apply_incremental(IncrementalResult {
            added_or_modified_proxies: vec![],
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![global_stdout_logging("operator-log", true)],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp: delta_at,
        })
        .await;
    assert!(outcome.accepted(), "delta must apply: {outcome:?}");
    let applied = state.config.load_full();

    let fallback_at = "2026-07-01T12:00:30Z".parse::<UtcTimestamp>().unwrap();
    let fallback_snapshot = |plugin| GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        loaded_at: fallback_at,
        plugin_configs: vec![plugin],
        ..GatewayConfig::default()
    };

    let current = state.canonicalize_snapshot_for_comparison(&fallback_snapshot(
        global_stdout_logging("operator-log", true),
    ));
    assert!(
        gateway_config_content_matches(&applied, &current),
        "a full snapshot of the same CP state must match the delta-built document"
    );
    assert_eq!(
        applied
            .plugin_configs
            .last()
            .map(|plugin| plugin.id.as_str()),
        Some("ferrum-internal-gateway-workload-metrics"),
        "the gateway-managed entry stays last after a delta"
    );

    let different = state.canonicalize_snapshot_for_comparison(&fallback_snapshot(
        global_stdout_logging("operator-log", false),
    ));
    assert!(
        !gateway_config_content_matches(&applied, &different),
        "a fallback snapshot whose content differs must still be told apart"
    );

    for handle in handles {
        handle.abort();
    }
}
