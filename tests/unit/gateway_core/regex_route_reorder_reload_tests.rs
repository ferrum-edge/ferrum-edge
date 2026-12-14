//! Issue #7606: a reload that only reorders regex routes must rebuild the
//! route table.
//!
//! Regex routes resolve first-match-wins in configuration order, but
//! `ConfigDelta` keys proxy changes on `updated_at`. A file whose proxy list is
//! permuted with fixed timestamps therefore yields an empty delta, and the
//! empty-delta publish path must still notice the new regex order. Otherwise a
//! reloaded gateway keeps routing by the old order while a restarted gateway
//! on the same file routes by the new one.

use ferrum_edge::config::types::{GatewayConfig, Proxy};
use ferrum_edge::proxy::{ConfigApplyOutcome, ProxyState};
use serde_json::json;

const STAMP: &str = "2026-01-01T00:00:00Z";

fn route_proxy(id: &str, listen_path: &str, backend_port: u16) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "listen_path": listen_path,
        "strip_listen_path": false,
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "created_at": STAMP,
        "updated_at": STAMP,
    }))
    .expect("proxy fixture")
}

fn config_of(proxies: Vec<Proxy>) -> GatewayConfig {
    let mut config = GatewayConfig {
        version: "1".to_string(),
        proxies,
        ..GatewayConfig::default()
    };
    config.normalize_fields();
    config
}

fn orders(priority_first: bool) -> GatewayConfig {
    let priority = route_proxy("priority", "~/orders/[0-9]+", 18101);
    let standard = route_proxy("standard", "~/orders/[^/]+", 18102);
    let catalog = route_proxy("catalog", "/catalog", 18103);
    config_of(if priority_first {
        vec![priority, standard, catalog]
    } else {
        vec![catalog, standard, priority]
    })
}

async fn state_from(config: GatewayConfig) -> ProxyState {
    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let env_config = ferrum_edge::config::env_config::EnvConfig::default();
    let (state, _) = ProxyState::new(config, dns_cache, env_config, None, None)
        .expect("test proxy state should build");
    state
}

fn routed_id(state: &ProxyState, path: &str) -> String {
    state
        .router_cache
        .find_proxy(None, path)
        .unwrap_or_else(|| panic!("{path} must route"))
        .proxy
        .id
        .clone()
}

#[tokio::test]
async fn reload_that_only_reorders_regex_routes_rebuilds_the_route_table() {
    let state = state_from(orders(true)).await;
    assert_eq!(routed_id(&state, "/orders/42"), "priority");
    assert_eq!(routed_id(&state, "/orders/pending"), "standard");

    // No-op control: the same file reloads as unchanged.
    assert_eq!(
        state.update_config(orders(true)),
        ConfigApplyOutcome::Unchanged
    );
    assert_eq!(routed_id(&state, "/orders/42"), "priority");

    // Reverse the proxy list; every timestamp and every proxy body is
    // unchanged, only the regex order moved.
    assert_eq!(
        state.update_config(orders(false)),
        ConfigApplyOutcome::Applied,
        "a regex-route reorder changes first-match routing and must not be Unchanged"
    );
    // `/orders/42` was looked up (and cached) under the old order.
    assert_eq!(routed_id(&state, "/orders/42"), "standard");
    // `/orders/85` is a fresh path never looked up before.
    assert_eq!(routed_id(&state, "/orders/85"), "standard");
    assert_eq!(routed_id(&state, "/orders/pending"), "standard");
    assert_eq!(routed_id(&state, "/catalog/items"), "catalog");

    // A restart on the reordered file agrees with the reload.
    let restarted = state_from(orders(false)).await;
    assert_eq!(routed_id(&restarted, "/orders/42"), "standard");
    assert_eq!(routed_id(&restarted, "/orders/85"), "standard");

    // Restoring the original order switches back.
    assert_eq!(
        state.update_config(orders(true)),
        ConfigApplyOutcome::Applied
    );
    assert_eq!(routed_id(&state, "/orders/42"), "priority");
    assert_eq!(routed_id(&state, "/orders/85"), "priority");
}

#[tokio::test]
async fn reload_that_only_reorders_non_regex_routes_stays_unchanged() {
    let state = state_from(config_of(vec![
        route_proxy("alpha", "/alpha", 18101),
        route_proxy("beta", "/beta", 18102),
        route_proxy("priority", "~/orders/[0-9]+", 18103),
    ]))
    .await;
    assert_eq!(routed_id(&state, "/alpha/x"), "alpha");

    // Prefix routes match by longest prefix, not config order, so permuting
    // them around an unchanged regex order is a no-op.
    assert_eq!(
        state.update_config(config_of(vec![
            route_proxy("beta", "/beta", 18102),
            route_proxy("priority", "~/orders/[0-9]+", 18103),
            route_proxy("alpha", "/alpha", 18101),
        ])),
        ConfigApplyOutcome::Unchanged
    );
    assert_eq!(routed_id(&state, "/alpha/x"), "alpha");
    assert_eq!(routed_id(&state, "/beta/x"), "beta");
    assert_eq!(routed_id(&state, "/orders/1"), "priority");
}
