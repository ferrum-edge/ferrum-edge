//! Store-level scenario for the quarantine of refused optional plugin configs,
//! shared by the SQLite and MongoDB suites.

use ferrum_edge::config::db_backend::DatabaseBackend;
use ferrum_edge::config::types::{PluginConfig, PluginScope, Proxy};
use serde_json::{Value, json};

fn plugin(namespace: &str, id: &str, name: &str, scope: &str, config: Value) -> PluginConfig {
    serde_json::from_value(json!({
        "id": id,
        "namespace": namespace,
        "plugin_name": name,
        "scope": scope,
        "enabled": true,
        "config": config,
    }))
    .expect("plugin fixture")
}

/// A refused `OptionalFailOpen` row that has a `schema_ref` is constructed in
/// the staged schema graph. A serving-mode load must report it as quarantined
/// like any other refused row, and still reject a reference that does not
/// resolve.
pub async fn assert_refused_schema_referrers_are_quarantined(store: &dyn DatabaseBackend) {
    let namespace = format!("quarantine-{}", uuid::Uuid::new_v4().simple());
    let refused = json!({"schema_ref": "audit", "filtr": {}});
    let mut scoped = plugin(
        &namespace,
        "scoped-typo",
        "transaction_debugger",
        "global",
        refused.clone(),
    );
    scoped.scope = PluginScope::Proxy;
    scoped.proxy_id = Some("edge".to_string());
    // The store itself does not construct plugins, so these writes stand in for
    // rows of an older release whose constructor was tightened later.
    for row in [
        plugin(
            &namespace,
            "schemas",
            "transaction_log_schema",
            "global",
            json!({"schemas": {"audit": {}}}),
        ),
        plugin(
            &namespace,
            "global-typo",
            "transaction_debugger",
            "global",
            refused.clone(),
        ),
        plugin(
            &namespace,
            "group-typo",
            "transaction_debugger",
            "proxy_group",
            refused,
        ),
    ] {
        store
            .create_plugin_config(&row)
            .await
            .expect("store plugin config");
    }
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "edge",
        "namespace": namespace,
        "listen_path": "/edge",
        "backend_host": "127.0.0.1",
        "backend_port": 9,
        "plugins": [{"plugin_config_id": "group-typo"}],
    }))
    .expect("proxy fixture");
    store.create_proxy(&proxy).await.expect("store proxy");
    // This write also attaches the row to its proxy.
    store
        .create_plugin_config(&scoped)
        .await
        .expect("store proxy-scoped plugin config");

    let config = store
        .load_full_config(&namespace)
        .await
        .expect("refused optional rows must not fail a serving-mode load");
    let quarantined = &config.quarantined_plugin_configs;
    assert_eq!(quarantined.len(), 3, "{quarantined:?}");
    for id in ["global-typo", "group-typo", "scoped-typo"] {
        assert!(
            quarantined.iter().any(|message| message.contains(id)),
            "{id} must be reported: {quarantined:?}"
        );
    }
    let mut served: Vec<&str> = config
        .plugin_configs
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect();
    served.sort_unstable();
    assert_eq!(
        served,
        ["group-typo", "schemas", "scoped-typo"],
        "only the rows that a proxy lists stay"
    );
    let mut attached: Vec<&str> = config.proxies[0]
        .plugins
        .iter()
        .map(|association| association.plugin_config_id.as_str())
        .collect();
    attached.sort_unstable();
    assert_eq!(
        attached,
        ["group-typo", "scoped-typo"],
        "the stored associations are served unchanged"
    );

    store
        .create_plugin_config(&plugin(
            &namespace,
            "dangling",
            "transaction_debugger",
            "global",
            json!({"schema_ref": "missing"}),
        ))
        .await
        .expect("store plugin config");
    store
        .load_full_config(&namespace)
        .await
        .expect_err("a dangling schema reference must reject the load");
}
