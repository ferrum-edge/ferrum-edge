//! Store-level scenarios for the cleanup of `proxy_group` plugin configs that
//! lose their last proxy association, shared by the SQLite, PostgreSQL, MySQL,
//! and MongoDB suites.

use ferrum_edge::admin::api_specs::{ExtractedBundle, extract, hash_resource_bundle};
use ferrum_edge::admin::spec_codec;
use ferrum_edge::config::db_backend::DatabaseBackend;
use ferrum_edge::config::types::{ApiSpec, PluginConfig, Proxy, SpecFormat};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Configs that no write in these scenarios detaches from their last proxy:
/// one that another proxy lists, and two that no proxy lists yet.
const KEPT: [&str; 3] = ["shared", "staged", "staged-disabled"];

fn proxy_json(namespace: &str, id: &str, plugins: &[&str]) -> Value {
    json!({
        "id": id,
        "namespace": namespace,
        "listen_path": format!("/{id}"),
        "backend_host": "127.0.0.1",
        "backend_port": 9,
        "plugins": plugins
            .iter()
            .map(|plugin| json!({"plugin_config_id": plugin}))
            .collect::<Vec<_>>(),
    })
}

fn proxy(namespace: &str, id: &str, plugins: &[&str]) -> Proxy {
    serde_json::from_value(proxy_json(namespace, id, plugins)).expect("proxy fixture")
}

fn group_plugin(namespace: &str, id: &str, enabled: bool) -> PluginConfig {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "plugin_name": "rate_limiting",
        "scope": "proxy_group",
        "enabled": enabled,
        "config": {"limits": [{"scope": "default", "requests_per_minute": 100}]},
    }))
    .expect("plugin fixture")
}

fn spec_bundle(namespace: &str, version: &str, plugins: &[&str]) -> (ExtractedBundle, ApiSpec) {
    let mut proxy = proxy_json(namespace, "edge", plugins);
    proxy
        .as_object_mut()
        .expect("proxy object")
        .remove("namespace");
    let body = json!({
        "openapi": "3.1.0",
        "info": {"title": "Group cleanup", "version": version},
        "x-ferrum-proxy": proxy,
    })
    .to_string();
    let (bundle, metadata) = extract(body.as_bytes(), None, namespace).expect("extract spec");
    let spec = ApiSpec {
        id: "edge-spec".to_string(),
        namespace: namespace.to_string(),
        proxy_id: "edge".to_string(),
        spec_version: metadata.version,
        spec_format: SpecFormat::Json,
        spec_content: spec_codec::compress_gzip(body.as_bytes()).expect("compress spec"),
        content_encoding: "gzip".to_string(),
        uncompressed_size: body.len() as u64,
        content_hash: spec_codec::sha256_hex(body.as_bytes()),
        title: None,
        info_version: Some(version.to_string()),
        description: None,
        contact_name: None,
        contact_email: None,
        license_name: None,
        license_identifier: None,
        tags: vec![],
        server_urls: vec![],
        operation_count: 0,
        resource_hash: hash_resource_bundle(&bundle).expect("hash bundle"),
        external_ref_snapshot: None,
        external_ref_digest: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    (bundle, spec)
}

/// Store the group configs and one proxy that keeps listing `shared`.
async fn seed(store: &dyn DatabaseBackend, label: &str) -> String {
    let namespace = format!("group-{label}-{}", uuid::Uuid::new_v4().simple());
    for (id, enabled) in [
        ("first", true),
        ("second", true),
        ("shared", true),
        ("staged", true),
        ("staged-disabled", false),
    ] {
        store
            .create_plugin_config(&group_plugin(&namespace, id, enabled))
            .await
            .expect("create group plugin config");
    }
    store
        .create_proxy(&proxy(&namespace, "other", &["shared"]))
        .await
        .expect("create the other proxy");
    namespace
}

async fn assert_stored(
    store: &dyn DatabaseBackend,
    namespace: &str,
    attached_only_to_edge: &[&str],
    write: &str,
) {
    let ids = ["first", "second", "shared", "staged", "staged-disabled"].map(str::to_string);
    let stored: BTreeSet<String> = store
        .get_plugin_configs_by_ids(namespace, &ids)
        .await
        .expect("read group plugin configs")
        .into_iter()
        .map(|plugin| plugin.id)
        .collect();
    let expected: BTreeSet<String> = KEPT
        .iter()
        .chain(attached_only_to_edge)
        .map(|id| id.to_string())
        .collect();
    assert_eq!(stored, expected, "group plugin configs after {write}");
}

/// A write deletes a `proxy_group` config only when it removes that config's
/// last association. Configs that no proxy lists yet must survive writes to
/// unrelated proxies, or a config could not be stored before it is attached.
pub async fn assert_only_detached_group_plugins_are_deleted(store: &dyn DatabaseBackend) {
    let ns = seed(store, "proxy").await;
    store
        .create_proxy(&proxy(&ns, "edge", &["first", "second", "shared"]))
        .await
        .expect("create proxy");
    assert_stored(store, &ns, &["first", "second"], "proxy create").await;
    assert!(
        store
            .update_proxy(&proxy(&ns, "edge", &["second", "shared"]))
            .await
            .expect("update proxy")
    );
    assert_stored(store, &ns, &["second"], "proxy update").await;
    assert!(store.delete_proxy(&ns, "edge").await.expect("delete proxy"));
    assert_stored(store, &ns, &[], "proxy delete").await;

    let ns = seed(store, "spec").await;
    let (bundle, spec) = spec_bundle(&ns, "1", &["first", "second", "shared"]);
    store
        .submit_api_spec_bundle(&bundle, &spec)
        .await
        .expect("submit spec");
    assert_stored(store, &ns, &["first", "second"], "spec submit").await;
    let (bundle, spec) = spec_bundle(&ns, "2", &["second", "shared"]);
    store
        .replace_api_spec_bundle(&bundle, &spec)
        .await
        .expect("replace spec");
    assert_stored(store, &ns, &["second"], "spec replace").await;
    assert!(
        store
            .delete_api_spec(&ns, "edge-spec")
            .await
            .expect("delete spec")
    );
    assert_stored(store, &ns, &[], "spec delete").await;
}
