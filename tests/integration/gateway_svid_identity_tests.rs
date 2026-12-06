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

const MANAGED_WORKLOAD_METRICS_ID: &str = "ferrum-internal-gateway-workload-metrics";

fn global_plugin(
    id: &str,
    plugin_name: &str,
    enabled: bool,
) -> ferrum_edge::config::types::PluginConfig {
    let at = "2026-07-01T11:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .expect("timestamp");
    ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: "ferrum".to_string(),
        plugin_name: plugin_name.to_string(),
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

/// One CP delta: plugin rows upserted and plugin ids removed.
type PluginDeltaRows = (
    Vec<ferrum_edge::config::types::PluginConfig>,
    Vec<&'static str>,
);

fn plugin_delta(
    (plugins, removed): PluginDeltaRows,
    at: ferrum_edge::time_compat::UtcTimestamp,
) -> ferrum_edge::config::db_loader::IncrementalResult {
    ferrum_edge::config::db_loader::IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: plugins,
        removed_plugin_config_ids: removed
            .into_iter()
            .map(|id| ferrum_edge::config::db_loader::NamespacedResourceId::new("ferrum", id))
            .collect(),
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![],
        sequence_cursor: 0,
        poll_timestamp: at,
    }
}

/// Issue #7571 with a gateway SVID. The DP decorates every document it holds
/// with its SVID's `workload_metrics` identity (a managed plugin, a rewritten
/// managed-id row, or an injected `workload_spiffe_id` on an operator row).
/// A document built from `first_snapshot` plus `deltas` must compare equal to
/// a FULL_SNAPSHOT of the resulting source state (`final_plugins`), or the
/// ConfigSync freshness check fences a current fallback CP. Returns the
/// state (and its background task handles) for further checks.
async fn assert_delta_and_snapshot_paths_agree(
    first_snapshot: Vec<ferrum_edge::config::types::PluginConfig>,
    deltas: Vec<PluginDeltaRows>,
    final_plugins: Vec<ferrum_edge::config::types::PluginConfig>,
) -> (ProxyState, Vec<tokio::task::JoinHandle<()>>) {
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

    let snapshot = |plugin_configs, loaded_at| GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        loaded_at,
        plugin_configs,
        ..GatewayConfig::default()
    };
    let base_at = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let outcome = state.update_config(snapshot(first_snapshot, base_at));
    assert!(outcome.accepted(), "first snapshot: {outcome:?}");

    for (minute, plugins) in deltas.into_iter().enumerate() {
        let at = base_at
            .checked_add(::time::SignedDuration::minutes(minute as i64 + 1))
            .unwrap();
        let outcome = state.apply_incremental(plugin_delta(plugins, at)).await;
        assert!(outcome.accepted(), "delta {minute}: {outcome:?}");
    }
    let applied = state.config.load_full();

    // The fallback CP polled the final state before the primary's last delta.
    let fallback_at = "2026-07-01T12:00:30Z".parse::<UtcTimestamp>().unwrap();
    let fallback =
        state.canonicalize_snapshot_for_comparison(&snapshot(final_plugins, fallback_at));
    assert!(
        gateway_config_content_matches(&applied, &fallback),
        "a full snapshot of the same source state must match the delta-built document\n  \
         applied:  {:?}\n  snapshot: {:?}",
        applied.plugin_configs,
        fallback.plugin_configs,
    );
    // With one SVID, equal source rows must also give equal decorated rows:
    // that is what the request path serves.
    assert_eq!(
        serde_json::to_value(&applied.plugin_configs).unwrap(),
        serde_json::to_value(&fallback.plugin_configs).unwrap(),
        "the decorated plugin lists must match too"
    );
    (state, handles.into_iter().collect())
}

#[tokio::test]
async fn gateway_svid_managed_plugin_does_not_reorder_later_delta_rows() {
    // Empty first snapshot: the managed plugin is the only entry. A delta then
    // adds an operator plugin; a full snapshot of that state gets the managed
    // entry appended after it.
    let (state, handles) = assert_delta_and_snapshot_paths_agree(
        vec![],
        vec![(
            vec![global_plugin("operator-log", "stdout_logging", true)],
            vec![],
        )],
        vec![global_plugin("operator-log", "stdout_logging", true)],
    )
    .await;

    // A fallback whose content really differs is still told apart.
    let applied = state.config.load_full();
    let different = state.canonicalize_snapshot_for_comparison(&GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        plugin_configs: vec![global_plugin("operator-log", "stdout_logging", false)],
        ..GatewayConfig::default()
    });
    assert!(
        !ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches(
            &applied, &different
        ),
        "a fallback snapshot whose content differs must still be told apart"
    );
    assert!(
        applied
            .plugin_configs
            .iter()
            .any(|plugin| plugin.id == MANAGED_WORKLOAD_METRICS_ID),
        "the managed plugin is still injected after a delta"
    );
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_source_row_with_managed_id_keeps_its_position_across_a_type_change() {
    // The source itself supplies a `workload_metrics` row under the managed
    // id, first in its list, and later changes that row's type.
    let (_state, handles) = assert_delta_and_snapshot_paths_agree(
        vec![
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "workload_metrics", true),
            global_plugin("operator-log", "stdout_logging", true),
        ],
        vec![(
            vec![global_plugin(
                MANAGED_WORKLOAD_METRICS_ID,
                "stdout_logging",
                true,
            )],
            vec![],
        )],
        vec![
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
            global_plugin("operator-log", "stdout_logging", true),
        ],
    )
    .await;
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_delta_rows_land_in_source_order_over_the_managed_plugin() {
    // Empty first snapshot, then one delta that appends an ordinary plugin and
    // a non-metrics plugin that happens to use the managed id.
    let rows = vec![
        global_plugin("operator-log", "stdout_logging", true),
        global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
    ];
    let (_state, handles) =
        assert_delta_and_snapshot_paths_agree(vec![], vec![(rows.clone(), vec![])], rows).await;
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_identity_moves_off_a_no_longer_selected_operator_row() {
    // A disabled global `workload_metrics` row is decorated while it is the
    // only one. Once an enabled one arrives, only that row carries the
    // gateway identity, exactly as on a full snapshot of the same rows.
    let disabled = global_plugin("operator-metrics-a", "workload_metrics", false);
    let enabled = global_plugin("operator-metrics-b", "workload_metrics", true);
    let (state, handles) = assert_delta_and_snapshot_paths_agree(
        vec![],
        vec![
            (vec![disabled.clone()], vec![]),
            (vec![enabled.clone()], vec![]),
        ],
        vec![disabled, enabled],
    )
    .await;
    let applied = state.config.load_full();
    let identity_of = |id: &str| {
        applied
            .plugin_configs
            .iter()
            .find(|plugin| plugin.id == id)
            .and_then(|plugin| plugin.config.get("workload_spiffe_id").cloned())
    };
    assert_eq!(identity_of("operator-metrics-a"), None);
    assert!(identity_of("operator-metrics-b").is_some());
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_hidden_source_row_removal_is_kept_in_the_delta_base() {
    // While an operator `workload_metrics` row is selected, the decoration
    // hides any row under the managed id. Removing that hidden row leaves the
    // decorated list unchanged, but it is still the source state later deltas
    // build on: once the operator row goes too, the DP must hold exactly what
    // a full snapshot of the (now empty) source list gives.
    let (_state, handles) = assert_delta_and_snapshot_paths_agree(
        vec![
            global_plugin("operator-metrics", "workload_metrics", true),
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
        ],
        vec![
            (vec![], vec![MANAGED_WORKLOAD_METRICS_ID]),
            (vec![], vec!["operator-metrics"]),
        ],
        vec![],
    )
    .await;
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_decoration_does_not_mask_a_source_difference() {
    // Two sources that differ only in a row the decoration hides produce the
    // same decorated plugin list, but not the same delta base. An older
    // fallback carrying the other source rows must not count as equivalent;
    // the same source rows still do.
    use ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches;

    let (state, handles) = assert_delta_and_snapshot_paths_agree(
        vec![
            global_plugin("operator-metrics", "workload_metrics", true),
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
        ],
        vec![],
        vec![
            global_plugin("operator-metrics", "workload_metrics", true),
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
        ],
    )
    .await;
    let applied = state.config.load_full();
    let masked = state.canonicalize_snapshot_for_comparison(&GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        plugin_configs: vec![global_plugin("operator-metrics", "workload_metrics", true)],
        ..GatewayConfig::default()
    });
    assert_eq!(
        serde_json::to_value(&applied.plugin_configs).unwrap(),
        serde_json::to_value(&masked.plugin_configs).unwrap(),
        "precondition: the decoration hides the source difference"
    );
    assert!(
        !gateway_config_content_matches(&applied, &masked),
        "a snapshot whose source rows differ must not count as equivalent"
    );
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test]
async fn gateway_svid_hidden_row_removal_survives_a_certificate_only_snapshot() {
    // A full snapshot that changes only the frontend certificate source is
    // stored without a new request epoch (the DP commits the certificate to
    // its listeners separately). A later delta that only removes a source row
    // hidden by the SVID decoration must still become the delta base, or a
    // current fallback with the same rows is fenced.
    use ferrum_edge::grpc::configsync_lifecycle::gateway_config_content_matches;
    use ferrum_edge::time_compat::UtcTimestamp;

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

    let snapshot = |plugin_configs, with_certificate: bool, at: &str| GatewayConfig {
        version: "1".to_string(),
        known_namespaces: vec!["ferrum".to_string()],
        loaded_at: at.parse::<UtcTimestamp>().unwrap(),
        plugin_configs,
        frontend_tls_cert_path: with_certificate.then(|| files.cert_path.clone()),
        frontend_tls_key_path: with_certificate.then(|| files.key_path.clone()),
        ..GatewayConfig::default()
    };
    let source_rows = || {
        vec![
            global_plugin("operator-metrics", "workload_metrics", true),
            global_plugin(MANAGED_WORKLOAD_METRICS_ID, "stdout_logging", true),
        ]
    };

    let outcome = state.update_config(snapshot(source_rows(), false, "2026-07-01T12:00:00Z"));
    assert!(outcome.accepted(), "first snapshot: {outcome:?}");
    let outcome = state.update_config(snapshot(source_rows(), true, "2026-07-01T12:01:00Z"));
    assert!(outcome.accepted(), "certificate snapshot: {outcome:?}");
    assert_ne!(
        state.config.load().frontend_tls_cert_path,
        state.request_epoch.load().config().frontend_tls_cert_path,
        "precondition: the stored base runs ahead of the request epoch"
    );

    let outcome = state
        .apply_incremental(plugin_delta(
            (vec![], vec![MANAGED_WORKLOAD_METRICS_ID]),
            "2026-07-01T12:02:00Z".parse::<UtcTimestamp>().unwrap(),
        ))
        .await;
    assert!(outcome.accepted(), "hidden-row deletion: {outcome:?}");

    let fallback = state.canonicalize_snapshot_for_comparison(&snapshot(
        vec![global_plugin("operator-metrics", "workload_metrics", true)],
        true,
        "2026-07-01T12:01:30Z",
    ));
    assert!(
        gateway_config_content_matches(&state.config.load_full(), &fallback),
        "the hidden-row deletion must reach the delta base"
    );
    for handle in handles {
        handle.abort();
    }
}
