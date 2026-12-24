//! Store-level scenarios for the admission recheck inside guarded config
//! writes, shared by the SQLite, PostgreSQL, MySQL, and MongoDB suites.
//!
//! They call the store directly: the Admin API precheck would refuse most of
//! these writes first and hide a recheck that stopped working.

use ferrum_edge::admin::api_specs::ExtractedBundle;
use ferrum_edge::config::batch_atomicity::AtomicBatchGraph;
use ferrum_edge::config::db_backend::{
    BatchConfigWriteMode, DatabaseBackend, is_mtls_dns_identity_conflict,
    tcp_connection_throttle_attachment_conflict,
};
use ferrum_edge::config::types::{ApiSpec, Consumer, PluginConfig, Proxy, SpecFormat};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};

const ADMISSION: BatchConfigWriteMode = BatchConfigWriteMode::Admission;

fn namespace(label: &str) -> String {
    format!("guarded-{label}-{}", uuid::Uuid::new_v4().simple())
}

fn proxy(namespace: &str, id: &str, scheme: &str, plugins: &[&str]) -> Proxy {
    let mut value = json!({
        "id": id,
        "namespace": namespace,
        "backend_scheme": scheme,
        "backend_host": "127.0.0.1",
        "backend_port": 9,
        "plugins": plugins
            .iter()
            .map(|plugin| json!({"plugin_config_id": plugin}))
            .collect::<Vec<_>>(),
    });
    if scheme == "http" {
        value["listen_path"] = json!(format!("/{id}"));
    } else {
        value["listen_port"] = json!(19001);
    }
    serde_json::from_value(value).expect("proxy fixture")
}

fn plugin(
    namespace: &str,
    id: &str,
    name: &str,
    proxy_id: Option<&str>,
    config: Value,
) -> PluginConfig {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "plugin_name": name,
        "scope": if proxy_id.is_some() { "proxy" } else { "global" },
        "proxy_id": proxy_id,
        "enabled": true,
        "config": config,
    }))
    .expect("plugin fixture")
}

fn mtls(namespace: &str, id: &str, cert_field: &str) -> PluginConfig {
    plugin(
        namespace,
        id,
        "mtls_auth",
        None,
        json!({"cert_field": cert_field}),
    )
}

fn throttle(namespace: &str, id: &str, proxy_id: Option<&str>) -> PluginConfig {
    let config = json!({"max_connections_per_key": 10});
    plugin(namespace, id, "tcp_connection_throttle", proxy_id, config)
}

fn cors(namespace: &str, id: &str) -> PluginConfig {
    let config = json!({"allowed_origins": ["https://example.test"]});
    plugin(namespace, id, "cors", None, config)
}

fn disabled(mut plugin: PluginConfig) -> PluginConfig {
    plugin.enabled = false;
    plugin
}

fn consumer(namespace: &str, id: &str, identity: Option<&str>) -> Consumer {
    let credentials = match identity {
        Some(identity) => json!({"mtls_auth": [{"identity": identity}]}),
        None => json!({}),
    };
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "username": format!("user-{id}"),
        "credentials": credentials,
    }))
    .expect("consumer fixture")
}

fn spec(namespace: &str, id: &str, proxy_id: &str) -> ApiSpec {
    let content = b"{}";
    ApiSpec {
        id: id.to_string(),
        namespace: namespace.to_string(),
        proxy_id: proxy_id.to_string(),
        spec_version: "3.1.0".to_string(),
        spec_format: SpecFormat::Json,
        spec_content: ferrum_edge::admin::spec_codec::compress_gzip(content).expect("compress"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: content.len() as u64,
        content_hash: ferrum_edge::admin::spec_codec::sha256_hex(content),
        title: None,
        info_version: None,
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec![],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: String::new(),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

fn assert_dns_conflict<T>(result: Result<T, anyhow::Error>, write: &str) {
    let error = result.err().unwrap_or_else(|| panic!("admitted: {write}"));
    assert!(is_mtls_dns_identity_conflict(&error), "{write}: {error:#}");
}

fn assert_attachment_conflict<T>(result: Result<T, anyhow::Error>, write: &str) {
    let error = result.err().unwrap_or_else(|| panic!("admitted: {write}"));
    assert!(
        tcp_connection_throttle_attachment_conflict(&error).is_some(),
        "{write}: {error:#}"
    );
}

/// Every write that must be refused because of a `san_dns` policy or a
/// stream-only protection, starting from a namespace where the policy is
/// absent, disabled, or stored under another plugin name. In those states the
/// stored rows alone do not say that the write needs the full policy graph.
pub async fn assert_guarded_admission_refusals(store: &dyn DatabaseBackend) {
    refuses_san_dns_over_colliding_identities(store).await;
    refuses_colliding_identities_under_san_dns(store).await;
    refuses_unsupported_stream_protection(store).await;
    refuses_losing_the_last_protected_proxy(store).await;
}

async fn refuses_san_dns_over_colliding_identities(store: &dyn DatabaseBackend) {
    let ns = &namespace("dns-policy");
    for (id, identity) in [("upper", "API.Example.COM"), ("lower", "api.example.com")] {
        store
            .create_consumer(&consumer(ns, id, Some(identity)))
            .await
            .expect("case variants are allowed without a san_dns policy");
    }
    store
        .create_proxy(&proxy(ns, "p1", "http", &[]))
        .await
        .unwrap();

    let dns = mtls(ns, "dns", "san_dns");
    assert_dns_conflict(
        store.create_plugin_config(&dns).await,
        "create the first san_dns policy",
    );
    assert_dns_conflict(
        store
            .batch_create_plugin_configs(std::slice::from_ref(&dns), &ADMISSION)
            .await,
        "batch-create the first san_dns policy",
    );
    if store.ensure_atomic_batch_supported().is_ok() {
        let graph = AtomicBatchGraph {
            namespace: ns,
            consumers: &[],
            upstreams: &[],
            proxies: &[],
            plugin_configs: std::slice::from_ref(&dns),
            admission_lease: None,
        };
        assert_dns_conflict(
            store
                .batch_create_config_graph_atomically(&graph, &ADMISSION)
                .await,
            "batch-create a graph with the first san_dns policy",
        );
    }

    store
        .create_plugin_config(&disabled(dns.clone()))
        .await
        .expect("a disabled san_dns policy constrains nothing");
    assert_dns_conflict(
        store.update_plugin_config(&dns).await,
        "enable a disabled san_dns policy",
    );
    store.delete_plugin_config(ns, "dns").await.unwrap();

    store
        .create_plugin_config(&mtls(ns, "exact", "subject_cn"))
        .await
        .expect("a subject_cn policy is exact-match");
    assert_dns_conflict(
        store
            .update_plugin_config(&mtls(ns, "exact", "san_dns"))
            .await,
        "switch a subject_cn policy to san_dns",
    );

    store
        .create_plugin_config(&cors(ns, "other"))
        .await
        .unwrap();
    assert_dns_conflict(
        store
            .update_plugin_config(&mtls(ns, "other", "san_dns"))
            .await,
        "turn an unrelated plugin config into a san_dns policy",
    );

    let spec_dns = plugin(
        ns,
        "spec-dns",
        "mtls_auth",
        Some("spec-proxy"),
        json!({"cert_field": "san_dns"}),
    );
    let api_spec = spec(ns, "spec", "spec-proxy");
    let plain = ExtractedBundle {
        proxy: proxy(ns, "spec-proxy", "http", &[]),
        upstream: None,
        plugins: vec![],
    };
    let guarded = ExtractedBundle {
        proxy: proxy(ns, "spec-proxy", "http", &["spec-dns"]),
        upstream: None,
        plugins: vec![spec_dns],
    };
    assert_dns_conflict(
        store.submit_api_spec_bundle(&guarded, &api_spec).await,
        "submit an API spec with a san_dns policy",
    );
    store
        .submit_api_spec_bundle(&plain, &api_spec)
        .await
        .expect("the same API spec without the policy is valid");
    assert_dns_conflict(
        store.replace_api_spec_bundle(&guarded, &api_spec).await,
        "replace an API spec with one that adds a san_dns policy",
    );
}

async fn refuses_colliding_identities_under_san_dns(store: &dyn DatabaseBackend) {
    let ns = &namespace("dns-consumers");
    store
        .create_consumer(&consumer(ns, "upper", Some("API.Example.COM")))
        .await
        .unwrap();
    store
        .create_consumer(&consumer(ns, "plain", None))
        .await
        .unwrap();
    store
        .create_plugin_config(&mtls(ns, "dns", "san_dns"))
        .await
        .expect("one owner per identity is unambiguous");

    let lower = consumer(ns, "lower", Some("api.example.com"));
    assert_dns_conflict(
        store.create_consumer(&lower).await,
        "create a consumer with a case variant of a stored identity",
    );
    assert_dns_conflict(
        store
            .update_consumer(&consumer(ns, "plain", Some("api.example.com")), &ADMISSION)
            .await,
        "give a consumer a case variant of a stored identity",
    );

    // Disabling the only policy lifts the constraint again.
    store
        .update_plugin_config(&disabled(mtls(ns, "dns", "san_dns")))
        .await
        .unwrap();
    store
        .create_consumer(&lower)
        .await
        .expect("case variants are allowed once the policy is disabled");
}

async fn refuses_unsupported_stream_protection(store: &dyn DatabaseBackend) {
    let ns = &namespace("throttle");
    store
        .create_proxy(&proxy(ns, "web", "http", &[]))
        .await
        .unwrap();
    store
        .create_proxy(&proxy(ns, "tcp", "tcp", &[]))
        .await
        .unwrap();

    let on_web = throttle(ns, "on-web", Some("web"));
    assert_attachment_conflict(
        store.create_plugin_config(&on_web).await,
        "attach a TCP throttle to an HTTP proxy",
    );
    assert_attachment_conflict(
        store
            .create_plugin_config(&plugin(
                ns,
                "udp-on-tcp",
                "udp_rate_limiting",
                Some("tcp"),
                json!({"datagrams_per_second": 1000}),
            ))
            .await,
        "attach a UDP limit to a TCP proxy",
    );
    store
        .create_plugin_config(&disabled(on_web.clone()))
        .await
        .expect("a disabled throttle protects nothing");
    assert_attachment_conflict(
        store.update_plugin_config(&on_web).await,
        "enable a TCP throttle on an HTTP proxy",
    );

    store
        .create_plugin_config(&throttle(ns, "on-tcp", Some("tcp")))
        .await
        .expect("a TCP throttle on a TCP proxy is valid");
    assert_attachment_conflict(
        store
            .update_proxy(&proxy(ns, "tcp", "http", &["on-tcp"]))
            .await,
        "change a throttled TCP proxy to HTTP",
    );
}

/// The stored configs that may need the policy graph are read in pages. The one
/// that does need it here comes after more than two pages of disabled ones; the
/// caller has set the page size of `store` to 2.
pub async fn assert_a_policy_after_the_first_pages_is_found(store: &dyn DatabaseBackend) {
    let ns = &namespace("paged");
    store
        .create_proxy(&proxy(ns, "tcp", "tcp", &[]))
        .await
        .unwrap();
    for index in 0..5 {
        store
            .create_plugin_config(&disabled(throttle(ns, &format!("a-{index}"), None)))
            .await
            .expect("a disabled throttle protects nothing");
    }
    // Reads every page and finds nothing that matters.
    store
        .update_proxy(&proxy(ns, "tcp", "http", &[]))
        .await
        .expect("nothing protects the proxy yet");
    store
        .update_proxy(&proxy(ns, "tcp", "tcp", &[]))
        .await
        .expect("nothing protects the proxy yet");

    store
        .create_plugin_config(&throttle(ns, "z-enabled", Some("tcp")))
        .await
        .expect("a TCP throttle on a TCP proxy is valid");
    assert_attachment_conflict(
        store
            .update_proxy(&proxy(ns, "tcp", "http", &["z-enabled"]))
            .await,
        "change a proxy to HTTP that a throttle on a later page protects",
    );
}

async fn refuses_losing_the_last_protected_proxy(store: &dyn DatabaseBackend) {
    let ns = &namespace("global-throttle");
    store
        .create_proxy(&proxy(ns, "web", "http", &[]))
        .await
        .unwrap();
    assert_attachment_conflict(
        store
            .create_plugin_config(&throttle(ns, "global", None))
            .await,
        "add a global TCP throttle to an HTTP-only namespace",
    );
    store
        .create_proxy(&proxy(ns, "tcp", "tcp", &[]))
        .await
        .unwrap();
    store
        .create_plugin_config(&throttle(ns, "global", None))
        .await
        .expect("a global TCP throttle needs one TCP proxy");
    assert_attachment_conflict(
        store.update_proxy(&proxy(ns, "tcp", "http", &[])).await,
        "change the only throttled TCP proxy to HTTP",
    );
    assert_attachment_conflict(
        store.delete_proxy(ns, "tcp").await,
        "delete the only TCP proxy under a global TCP throttle",
    );
}

/// Seeds one proxy and one plugin config that no write below touches, lets
/// `corrupt(namespace, proxy_id, plugin_config_id)` make both undecodable, and
/// asserts that every write still succeeds, which it cannot if it loads the
/// policy graph. A write that needs that graph must still be refused.
pub async fn assert_unrelated_policy_graph_is_not_loaded<F, Fut>(
    store: &dyn DatabaseBackend,
    corrupt: F,
) where
    F: FnOnce(String, &'static str, &'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let ns = &namespace("unrelated");
    store
        .create_proxy(&proxy(ns, "broken", "http", &[]))
        .await
        .unwrap();
    store
        .create_plugin_config(&cors(ns, "broken-cors"))
        .await
        .unwrap();
    // Exact-match mTLS is read by the gate and must not count as a DNS policy.
    store
        .create_plugin_config(&mtls(ns, "exact", "subject_cn"))
        .await
        .unwrap();
    corrupt(ns.clone(), "broken", "broken-cors").await;
    assert!(
        store.load_full_config(ns).await.is_err(),
        "the fixture must break a full load"
    );

    store
        .create_proxy(&proxy(ns, "p1", "http", &[]))
        .await
        .expect("create proxy");
    assert!(
        store
            .update_proxy(&proxy(ns, "p1", "http", &[]))
            .await
            .expect("update proxy")
    );
    store
        .create_consumer(&consumer(ns, "c1", Some("one.example.com")))
        .await
        .expect("create consumer");
    assert!(
        store
            .update_consumer(&consumer(ns, "c1", Some("two.example.com")), &ADMISSION)
            .await
            .expect("update consumer")
    );
    let limit = plugin(
        ns,
        "limit",
        "request_size_limiting",
        Some("p1"),
        json!({"max_bytes": 1024}),
    );
    store
        .create_plugin_config(&limit)
        .await
        .expect("create plugin config");
    assert!(
        store
            .update_plugin_config(&limit)
            .await
            .expect("update plugin config")
    );
    store
        .create_plugin_config(&disabled(throttle(ns, "off", Some("p1"))))
        .await
        .expect("create a disabled throttle");

    store
        .create_plugin_config(&mtls(ns, "dns", "san_dns"))
        .await
        .expect_err("a san_dns policy needs the whole graph, which cannot be decoded");

    assert!(
        store
            .delete_plugin_config(ns, "limit")
            .await
            .expect("delete plugin config")
    );
    assert!(
        store
            .delete_consumer(ns, "c1")
            .await
            .expect("delete consumer")
    );
    assert!(store.delete_proxy(ns, "p1").await.expect("delete proxy"));
}

/// Makes one stored proxy and one stored plugin config undecodable on any SQL
/// backend.
pub async fn corrupt_sql_rows(
    pool: sqlx::AnyPool,
    namespace: String,
    proxy_id: &'static str,
    plugin_id: &'static str,
) {
    // The values are fixed test identifiers, so inlining them avoids the
    // per-dialect placeholder syntax.
    for (table, column, id) in [
        ("proxies", "auth_mode", proxy_id),
        ("plugin_configs", "config", plugin_id),
    ] {
        let sql = format!(
            "UPDATE {table} SET {column} = 'damaged' WHERE namespace = '{namespace}' AND id = '{id}'"
        );
        let updated = sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .expect("damage a stored row");
        assert_eq!(updated.rows_affected(), 1, "{table} fixture row");
    }
}
