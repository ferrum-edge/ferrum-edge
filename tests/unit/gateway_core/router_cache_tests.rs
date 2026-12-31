use ferrum_edge::RouterCache;
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, DispatchKind, GatewayConfig, Proxy, validate_host_entry,
    wildcard_matches,
};
use ferrum_edge::modes::mesh::MeshTrafficDirection;
use ferrum_edge::modes::mesh::config::{AppProtocol, MeshConfig, MeshService, ServicePort};
use ferrum_edge::policy_path::strip_path_parameters;
use ferrum_edge::proxy::build_backend_url;
use ferrum_edge::router_cache::{
    HostRouteRank, MeshRouteScope, MeshScopedResolution, host_route_rank,
    path_parameter_direct_workload_route_admitted, path_parameter_route_admitted,
    path_parameter_scoped_route_admitted,
};
use ferrum_edge::time_compat::UtcTimestamp;

// This suite intentionally exercises the public RouterCache facade.
// Request hot paths use epoch-loaded route snapshots and are covered by
// request_epoch tests; these checks keep the standalone library/test API stable.

/// Helper to create a test proxy with sensible defaults.
fn test_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("Test {}", id)),
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "backend.example.com".into(),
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

fn test_config(proxies: Vec<Proxy>) -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

// ============================================================
// Route matching correctness
// ============================================================

#[test]
fn test_longest_prefix_match_two_routes() {
    let config = test_config(vec![
        test_proxy("short", "/api"),
        test_proxy("long", "/api/v1"),
    ]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/api/v1/users");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "long");
}

#[test]
fn test_longest_prefix_match_three_routes() {
    let config = test_config(vec![
        test_proxy("short", "/api"),
        test_proxy("medium", "/api/v1"),
        test_proxy("long", "/api/v1/users"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // Should match /api/v1/users (longest)
    let matched = cache.find_proxy(None, "/api/v1/users/123");
    assert_eq!(matched.unwrap().proxy.id, "long");

    // Should match /api/v1 (not /api or /api/v1/users)
    let matched = cache.find_proxy(None, "/api/v1/products");
    assert_eq!(matched.unwrap().proxy.id, "medium");

    // Should match /api
    let matched = cache.find_proxy(None, "/api/v2/other");
    assert_eq!(matched.unwrap().proxy.id, "short");
}

#[test]
fn test_root_path_catch_all() {
    let config = test_config(vec![test_proxy("root", "/"), test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    // /api path should match the specific /api proxy
    let matched = cache.find_proxy(None, "/api/anything");
    assert_eq!(matched.unwrap().proxy.id, "api");

    // /other should fall through to root catch-all
    let matched = cache.find_proxy(None, "/other/path");
    assert_eq!(matched.unwrap().proxy.id, "root");

    // Bare / should match root
    let matched = cache.find_proxy(None, "/");
    assert_eq!(matched.unwrap().proxy.id, "root");
}

#[test]
fn test_exact_match_path_equals_listen_path() {
    let config = test_config(vec![test_proxy("exact", "/api/v1")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/api/v1");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "exact");
}

#[test]
fn test_no_match_returns_none() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/other/path");
    assert!(matched.is_none());
}

#[test]
fn test_empty_proxy_list() {
    let config = test_config(vec![]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/anything");
    assert!(matched.is_none());
    assert_eq!(cache.route_count(), 0);
}

#[test]
fn test_single_proxy() {
    let config = test_config(vec![test_proxy("only", "/service")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/service/endpoint");
    assert_eq!(matched.unwrap().proxy.id, "only");
}

#[test]
fn test_proxy_order_independence() {
    // Routes should match by longest prefix regardless of insertion order
    let config1 = test_config(vec![
        test_proxy("short", "/api"),
        test_proxy("long", "/api/v1"),
    ]);
    let config2 = test_config(vec![
        test_proxy("long", "/api/v1"),
        test_proxy("short", "/api"),
    ]);

    let cache1 = RouterCache::new(&config1, 100);
    let cache2 = RouterCache::new(&config2, 100);

    let m1 = cache1.find_proxy(None, "/api/v1/users");
    let m2 = cache2.find_proxy(None, "/api/v1/users");
    assert_eq!(m1.unwrap().proxy.id, "long");
    assert_eq!(m2.unwrap().proxy.id, "long");
}

// ============================================================
// End-to-end URL mapping: client → gateway → backend
// ============================================================

#[test]
fn test_e2e_strip_listen_path_basic() {
    // Client: GET /api/v1/users/123
    // Proxy: listen_path=/api/v1, strip=true, backend=backend:3000
    // Expected backend URL: http://backend.example.com:3000/users/123
    let config = test_config(vec![test_proxy("api", "/api/v1")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1/users/123").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1/users/123", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/users/123");
}

#[test]
fn test_e2e_no_strip_listen_path() {
    let mut proxy = test_proxy("api", "/api/v1");
    proxy.strip_listen_path = false;
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1/users/123").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1/users/123", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/api/v1/users/123");
}

#[test]
fn test_e2e_with_backend_path() {
    // Client: GET /api/v1/users/123
    // Proxy: listen_path=/api/v1, strip=true, backend_path=/internal
    // Expected: http://backend.example.com:3000/internal/users/123
    let mut proxy = test_proxy("api", "/api/v1");
    proxy.backend_path = Some("/internal".into());
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1/users/123").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1/users/123", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/internal/users/123");
}

#[test]
fn test_e2e_backend_path_with_nested_listen_path() {
    // Client: GET /api/v1/users/123
    // Proxy: listen_path=/api, strip=true, backend_path=/v2
    // Expected: http://backend.example.com:3000/v2/v1/users/123
    let mut proxy = test_proxy("api", "/api");
    proxy.backend_path = Some("/v2".into());
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1/users/123").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1/users/123", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/v2/v1/users/123");
}

#[test]
fn test_e2e_query_string_preserved() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/search").unwrap();
    let url = build_backend_url(
        &rm.proxy,
        "/api/search",
        "q=hello&page=1",
        rm.matched_prefix_len,
    )
    .unwrap();
    assert_eq!(url, "http://backend.example.com:3000/search?q=hello&page=1");
}

#[test]
fn test_e2e_trailing_slash_on_listen_path() {
    // listen_path "/api/v1" should match "/api/v1/" (with trailing slash)
    let config = test_config(vec![test_proxy("api", "/api/v1")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1/").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1/", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/");
}

#[test]
fn test_e2e_multiple_proxies_different_backends() {
    let mut users_proxy = test_proxy("users", "/api/users");
    users_proxy.backend_host = "users-service.internal".into();
    users_proxy.backend_port = 8001;

    let mut products_proxy = test_proxy("products", "/api/products");
    products_proxy.backend_host = "products-service.internal".into();
    products_proxy.backend_port = 8002;
    products_proxy.backend_path = Some("/v2".into());

    let config = test_config(vec![users_proxy, products_proxy]);
    let cache = RouterCache::new(&config, 100);

    // Users API
    let rm = cache.find_proxy(None, "/api/users/123").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/users/123", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://users-service.internal:8001/123");

    // Products API with backend_path
    let rm = cache.find_proxy(None, "/api/products/456").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/products/456", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://products-service.internal:8002/v2/456");
}

#[test]
fn test_e2e_https_backend_scheme() {
    let mut proxy = test_proxy("secure", "/api");
    proxy.backend_scheme = Some(BackendScheme::Https);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Https);
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/data").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/data", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "https://backend.example.com:3000/data");
}

#[test]
fn test_e2e_websocket_protocol() {
    let mut proxy = test_proxy("ws", "/ws");
    proxy.backend_scheme = Some(BackendScheme::Http);
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/ws/chat").unwrap();
    let url = build_backend_url(&rm.proxy, "/ws/chat", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/chat");
}

#[test]
fn test_e2e_grpc_protocol() {
    let mut proxy = test_proxy("grpc", "/grpc");
    proxy.backend_scheme = Some(BackendScheme::Http);
    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/grpc/service.Method").unwrap();
    let url =
        build_backend_url(&rm.proxy, "/grpc/service.Method", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/service.Method");
}

// ============================================================
// Cache behavior
// ============================================================

#[test]
fn test_cache_hit_returns_same_result_as_scan() {
    let config = test_config(vec![
        test_proxy("short", "/api"),
        test_proxy("long", "/api/v1"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // First call: cache miss → scan
    let first = cache.find_proxy(None, "/api/v1/users");
    assert_eq!(cache.cache_len(), 1);

    // Second call: cache hit
    let second = cache.find_proxy(None, "/api/v1/users");
    assert_eq!(cache.cache_len(), 1);

    assert_eq!(first.unwrap().proxy.id, second.unwrap().proxy.id);
}

#[test]
fn test_cache_stores_different_paths() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    cache.find_proxy(None, "/api/users");
    cache.find_proxy(None, "/api/products");
    cache.find_proxy(None, "/api/orders");

    assert_eq!(cache.cache_len(), 3);
}

#[test]
fn test_cache_stats_track_prefix_evictions() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 4);

    for i in 0..12 {
        cache.find_proxy(None, &format!("/api/path/{i}"));
    }

    let (prefix, regex, prefix_evictions, regex_evictions, max) = cache.cache_stats();
    assert!(prefix <= max, "prefix cache should stay bounded");
    assert_eq!(regex, 0);
    assert!(
        prefix_evictions > 0,
        "prefix eviction counter should increment after overflowing capacity"
    );
    assert_eq!(regex_evictions, 0);
}

#[test]
fn test_cache_miss_not_cached() {
    // Misses (None) ARE cached as negative entries to prevent O(n) rescans
    // from scanner/bot traffic. The cache is bounded by max_cache_entries.
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let result = cache.find_proxy(None, "/other/path");
    assert!(result.is_none());
    // Negative entry is cached
    assert_eq!(cache.cache_len(), 1);

    // Second lookup hits the negative cache (O(1) instead of O(n) rescan)
    let result2 = cache.find_proxy(None, "/other/path");
    assert!(result2.is_none());
    assert_eq!(cache.cache_len(), 1);
}

#[test]
fn test_new_cache_uses_new_routes() {
    let config1 = test_config(vec![test_proxy("v1", "/api/v1")]);
    let cache = RouterCache::new(&config1, 100);

    // Populate cache
    let matched = cache.find_proxy(None, "/api/v1/users");
    assert_eq!(matched.unwrap().proxy.id, "v1");
    assert_eq!(cache.cache_len(), 1);

    let config2 = test_config(vec![test_proxy("v2", "/api/v2")]);
    let cache = RouterCache::new(&config2, 100);

    // New cache starts empty.
    assert_eq!(cache.cache_len(), 0);

    // Old route should no longer match
    let matched = cache.find_proxy(None, "/api/v1/users");
    assert!(matched.is_none());

    // New route should match
    let matched = cache.find_proxy(None, "/api/v2/users");
    assert_eq!(matched.unwrap().proxy.id, "v2");
}

#[test]
fn test_new_cache_updates_route_count() {
    let config1 = test_config(vec![test_proxy("a", "/a"), test_proxy("b", "/b")]);
    let cache = RouterCache::new(&config1, 100);
    assert_eq!(cache.route_count(), 2);

    let config2 = test_config(vec![
        test_proxy("x", "/x"),
        test_proxy("y", "/y"),
        test_proxy("z", "/z"),
    ]);
    let cache = RouterCache::new(&config2, 100);
    assert_eq!(cache.route_count(), 3);
}

#[test]
fn test_bounded_capacity_clears_on_overflow() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 5); // Very low capacity

    // Fill beyond capacity
    for i in 0..10 {
        cache.find_proxy(None, &format!("/api/path/{}", i));
    }

    // Cache should have been cleared and refilled, not grown unbounded
    assert!(cache.cache_len() <= 5);
}

#[tokio::test]
async fn test_concurrent_find_proxy() {
    let config = test_config(vec![test_proxy("api", "/api"), test_proxy("web", "/web")]);
    let cache = std::sync::Arc::new(RouterCache::new(&config, 1000));

    let mut handles = vec![];
    for i in 0..50 {
        let cache = cache.clone();
        handles.push(tokio::spawn(async move {
            let path = if i % 2 == 0 {
                "/api/resource"
            } else {
                "/web/page"
            };
            let result = cache.find_proxy(None, path);
            assert!(result.is_some());
            if i % 2 == 0 {
                assert_eq!(result.unwrap().proxy.id, "api");
            } else {
                assert_eq!(result.unwrap().proxy.id, "web");
            }
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

// ============================================================
// Edge cases
// ============================================================

#[test]
fn test_double_slashes_in_path() {
    // Double slashes are passed through as-is (no normalization)
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/api//v1//users");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "api");
}

#[test]
fn test_very_long_path() {
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let long_suffix = "a".repeat(10_000);
    let path = format!("/api/{}", long_suffix);
    let matched = cache.find_proxy(None, &path);
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "api");
}

#[test]
fn test_listen_path_must_be_prefix_not_substring() {
    // /api should NOT match /my-api (it's not a prefix)
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/my-api/endpoint");
    assert!(matched.is_none());
}

#[test]
fn test_e2e_exact_listen_path_no_remaining() {
    // When request path exactly equals listen_path and strip=true,
    // remaining path is empty → backend should get "/"
    let config = test_config(vec![test_proxy("api", "/api/v1")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/v1").unwrap();
    let url = build_backend_url(&rm.proxy, "/api/v1", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://backend.example.com:3000/");
}

// ============================================================
// Host-based routing
// ============================================================

/// Helper to create a test proxy with hosts.
fn test_proxy_with_hosts(id: &str, listen_path: &str, hosts: Vec<&str>) -> Proxy {
    let mut p = test_proxy(id, listen_path);
    p.hosts = hosts.into_iter().map(String::from).collect();
    p
}

#[test]
fn test_host_exact_match_with_path() {
    let config = test_config(vec![
        test_proxy_with_hosts("api", "/", vec!["api.example.com"]),
        test_proxy_with_hosts("admin", "/", vec!["admin.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/users");
    assert_eq!(matched.unwrap().proxy.id, "api");

    let matched = cache.find_proxy(Some("admin.example.com"), "/users");
    assert_eq!(matched.unwrap().proxy.id, "admin");
}

#[test]
fn test_host_wildcard_match() {
    let config = test_config(vec![test_proxy_with_hosts(
        "wildcard",
        "/",
        vec!["*.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "wildcard");

    let matched = cache.find_proxy(Some("admin.example.com"), "/path");
    assert_eq!(matched.unwrap().proxy.id, "wildcard");
}

#[test]
fn test_wildcard_does_not_match_base_domain() {
    let config = test_config(vec![test_proxy_with_hosts(
        "wildcard",
        "/",
        vec!["*.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    // *.example.com should NOT match example.com itself
    let matched = cache.find_proxy(Some("example.com"), "/");
    assert!(matched.is_none());
}

#[test]
fn test_wildcard_matches_multi_level() {
    let config = test_config(vec![test_proxy_with_hosts(
        "wildcard",
        "/",
        vec!["*.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    // *.example.com matches any subdomain below example.com.
    let matched = cache.find_proxy(Some("a.b.example.com"), "/");
    assert!(matched.is_some());
}

#[test]
fn test_host_priority_exact_over_wildcard() {
    let mut exact = test_proxy_with_hosts("exact", "/", vec!["api.example.com"]);
    exact.backend_host = "exact-backend".into();

    let mut wildcard = test_proxy_with_hosts("wildcard", "/", vec!["*.example.com"]);
    wildcard.backend_host = "wildcard-backend".into();

    let config = test_config(vec![exact, wildcard]);
    let cache = RouterCache::new(&config, 100);

    // Exact host should take priority over wildcard
    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "exact");

    // Non-exact should fall through to wildcard
    let matched = cache.find_proxy(Some("other.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "wildcard");
}

#[test]
fn test_host_priority_wildcard_over_catchall() {
    let mut wildcard = test_proxy_with_hosts("wildcard", "/", vec!["*.example.com"]);
    wildcard.backend_host = "wildcard-backend".into();

    let mut catchall = test_proxy("catchall", "/");
    catchall.backend_host = "catchall-backend".into();

    let config = test_config(vec![wildcard, catchall]);
    let cache = RouterCache::new(&config, 100);

    // Wildcard should take priority over catch-all
    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "wildcard");

    // Unmatched host should fall through to catch-all
    let matched = cache.find_proxy(Some("other.org"), "/");
    assert_eq!(matched.unwrap().proxy.id, "catchall");
}

#[test]
fn test_no_host_proxy_matches_all_hosts() {
    // Backward compatibility: proxies with empty hosts match all hosts
    let config = test_config(vec![test_proxy("catchall", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");

    let matched = cache.find_proxy(Some("anything.org"), "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");

    let matched = cache.find_proxy(None, "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");
}

#[test]
fn test_host_with_port_stripped() {
    // Port stripping happens in the proxy handler before calling find_proxy,
    // so we simulate by passing the host without port
    let config = test_config(vec![test_proxy_with_hosts(
        "api",
        "/",
        vec!["api.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "api");
}

#[test]
fn test_host_case_insensitive() {
    // Host normalization happens before calling find_proxy (to_lowercase),
    // so we test with lowercase host against lowercase config
    let config = test_config(vec![test_proxy_with_hosts(
        "api",
        "/",
        vec!["api.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "api");
}

#[test]
fn test_same_path_different_hosts() {
    // Two proxies can share the same listen_path if they have different hosts
    let mut api = test_proxy_with_hosts("api", "/", vec!["api.example.com"]);
    api.backend_host = "api-backend".into();

    let mut admin = test_proxy_with_hosts("admin", "/", vec!["admin.example.com"]);
    admin.backend_host = "admin-backend".into();

    let config = test_config(vec![api, admin]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/users");
    assert_eq!(matched.unwrap().proxy.id, "api");

    let matched = cache.find_proxy(Some("admin.example.com"), "/users");
    assert_eq!(matched.unwrap().proxy.id, "admin");
}

#[test]
fn test_cache_key_includes_host() {
    // Same path, different hosts should produce different cache entries
    let config = test_config(vec![
        test_proxy_with_hosts("api", "/", vec!["api.example.com"]),
        test_proxy_with_hosts("admin", "/", vec!["admin.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 100);

    cache.find_proxy(Some("api.example.com"), "/users");
    cache.find_proxy(Some("admin.example.com"), "/users");

    // Two different cache entries (one per host+path)
    assert_eq!(cache.cache_len(), 2);
}

#[test]
fn test_new_cache_uses_new_host_routes() {
    let config1 = test_config(vec![test_proxy_with_hosts(
        "api",
        "/",
        vec!["api.example.com"],
    )]);
    let cache = RouterCache::new(&config1, 100);

    cache.find_proxy(Some("api.example.com"), "/users");
    assert_eq!(cache.cache_len(), 1);

    let config2 = test_config(vec![test_proxy_with_hosts(
        "new-api",
        "/",
        vec!["new.example.com"],
    )]);
    let cache = RouterCache::new(&config2, 100);
    assert_eq!(cache.cache_len(), 0);

    // Old host should no longer match
    let matched = cache.find_proxy(Some("api.example.com"), "/users");
    assert!(matched.is_none());

    // New host should match
    let matched = cache.find_proxy(Some("new.example.com"), "/users");
    assert_eq!(matched.unwrap().proxy.id, "new-api");
}

#[test]
fn test_host_with_path_matching_combined() {
    // Host-based routing combined with path-based routing
    let config = test_config(vec![
        test_proxy_with_hosts("api-v1", "/api/v1", vec!["api.example.com"]),
        test_proxy_with_hosts("api-v2", "/api/v2", vec!["api.example.com"]),
        test_proxy_with_hosts("admin-root", "/", vec!["admin.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 100);

    // api.example.com + /api/v1 → api-v1
    let matched = cache.find_proxy(Some("api.example.com"), "/api/v1/users");
    assert_eq!(matched.unwrap().proxy.id, "api-v1");

    // api.example.com + /api/v2 → api-v2
    let matched = cache.find_proxy(Some("api.example.com"), "/api/v2/users");
    assert_eq!(matched.unwrap().proxy.id, "api-v2");

    // admin.example.com + any path → admin-root
    let matched = cache.find_proxy(Some("admin.example.com"), "/dashboard");
    assert_eq!(matched.unwrap().proxy.id, "admin-root");

    // api.example.com + unmatched path → no match (no catch-all for this host)
    let matched = cache.find_proxy(Some("api.example.com"), "/other");
    assert!(matched.is_none());
}

#[test]
fn test_multiple_hosts_on_single_proxy() {
    // A single proxy can match multiple exact hosts
    let config = test_config(vec![test_proxy_with_hosts(
        "multi",
        "/",
        vec!["api.example.com", "api.example.org"],
    )]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/");
    assert_eq!(matched.unwrap().proxy.id, "multi");

    let matched = cache.find_proxy(Some("api.example.org"), "/");
    assert_eq!(matched.unwrap().proxy.id, "multi");

    let matched = cache.find_proxy(Some("other.com"), "/");
    assert!(matched.is_none());
}

#[test]
fn test_no_host_header_falls_to_catchall() {
    let config = test_config(vec![
        test_proxy_with_hosts("specific", "/", vec!["api.example.com"]),
        test_proxy("catchall", "/"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // No Host header → skip exact/wildcard tiers, match catch-all
    let matched = cache.find_proxy(None, "/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");
}

#[test]
fn test_full_priority_chain() {
    // exact host > wildcard host > catch-all, all with same path
    let config = test_config(vec![
        test_proxy_with_hosts("exact", "/api", vec!["api.example.com"]),
        test_proxy_with_hosts("wildcard", "/api", vec!["*.example.com"]),
        test_proxy("catchall", "/api"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // Exact match wins
    let matched = cache.find_proxy(Some("api.example.com"), "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "exact");

    // Wildcard match (not exact)
    let matched = cache.find_proxy(Some("other.example.com"), "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "wildcard");

    // No match in exact or wildcard → catch-all
    let matched = cache.find_proxy(Some("other.org"), "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");

    // No host → catch-all
    let matched = cache.find_proxy(None, "/api/users");
    assert_eq!(matched.unwrap().proxy.id, "catchall");
}

#[test]
fn test_stream_dispatch_proxies_are_excluded_from_http_router() {
    let mut stream = test_proxy("tcp-stream", "/tcp");
    stream.backend_scheme = None;
    stream.dispatch_kind = DispatchKind::TcpRaw;

    let config = test_config(vec![stream, test_proxy("http-api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    assert_eq!(
        cache.route_count(),
        1,
        "HTTP router should index only HTTP-family proxies"
    );
    assert!(cache.find_proxy(None, "/tcp").is_none());
    assert_eq!(cache.find_proxy(None, "/api").unwrap().proxy.id, "http-api");
}

#[test]
fn test_exact_host_exact_path_precedes_prefix_and_regex() {
    let mut exact = test_proxy_with_hosts("exact", "=/api", vec!["api.example.com"]);
    exact.backend_host = "exact-backend".into();

    let mut prefix = test_proxy_with_hosts("prefix", "/api", vec!["api.example.com"]);
    prefix.backend_host = "prefix-backend".into();

    let mut regex = test_regex_proxy("regex", r"/api");
    regex.hosts = vec!["api.example.com".to_string()];
    regex.backend_host = "regex-backend".into();

    let config = test_config(vec![prefix, regex, exact]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/api").unwrap();
    assert_eq!(matched.proxy.id, "exact");
    assert_eq!(matched.matched_prefix_len, "/api".len());

    let child = cache
        .find_proxy(Some("api.example.com"), "/api/users")
        .unwrap();
    assert_eq!(
        child.proxy.id, "prefix",
        "children of an exact path should fall through to the prefix route"
    );
}

#[test]
fn test_more_specific_wildcard_host_wins_over_broader_wildcard() {
    let narrow = test_proxy_with_hosts("narrow", "/", vec!["*.api.example.com"]);
    let broad = test_proxy_with_hosts("broad", "/", vec!["*.example.com"]);
    let cache = RouterCache::new(&test_config(vec![broad, narrow]), 100);

    let matched = cache
        .find_proxy(Some("users.api.example.com"), "/v1")
        .unwrap();
    assert_eq!(matched.proxy.id, "narrow");

    let matched = cache.find_proxy(Some("users.example.com"), "/v1").unwrap();
    assert_eq!(matched.proxy.id, "broad");
}

// ============================================================
// Regex path routing
// ============================================================

/// Helper to create a test proxy with a regex listen_path.
fn test_regex_proxy(id: &str, regex_path: &str) -> Proxy {
    let mut p = test_proxy(id, &format!("~{}", regex_path));
    p.backend_host = "regex-backend".into();
    p
}

#[test]
fn test_regex_basic_match() {
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/[^/]+/orders",
    )]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/users/42/orders");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "user-orders");
}

#[test]
fn test_regex_no_match() {
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/[^/]+/orders",
    )]);
    let cache = RouterCache::new(&config, 100);

    // Path doesn't match the regex
    let matched = cache.find_proxy(None, "/products/42/orders");
    assert!(matched.is_none());
}

#[test]
fn test_regex_named_captures() {
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/(?P<user_id>[^/]+)/orders/(?P<order_id>[^/]+)",
    )]);
    let cache = RouterCache::new(&config, 100);

    // Full-path anchoring: path must match the entire pattern
    let matched = cache.find_proxy(None, "/users/42/orders/99");
    assert!(matched.is_some());
    let rm = matched.unwrap();
    assert_eq!(rm.proxy.id, "user-orders");
    assert_eq!(rm.path_params.len(), 2);
    assert!(
        rm.path_params
            .contains(&("user_id".to_string(), "42".to_string()))
    );
    assert!(
        rm.path_params
            .contains(&("order_id".to_string(), "99".to_string()))
    );

    // Extra trailing segments do NOT match (full-path anchoring with $)
    let no_match = cache.find_proxy(None, "/users/42/orders/99/details");
    assert!(no_match.is_none());
}

#[test]
fn test_regex_matched_prefix_len() {
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/[^/]+/orders",
    )]);
    let cache = RouterCache::new(&config, 100);

    // Full-path anchoring: exact path matches, matched_prefix_len = full path
    let matched = cache.find_proxy(None, "/users/42/orders");
    let rm = matched.unwrap();
    assert_eq!(rm.matched_prefix_len, "/users/42/orders".len());

    // Extra segments do NOT match with full-path anchoring
    let no_match = cache.find_proxy(None, "/users/42/orders/pending");
    assert!(no_match.is_none());
}

#[test]
fn test_prefix_beats_regex() {
    // Prefix routes always take priority over regex routes
    let config = test_config(vec![
        test_proxy("prefix", "/users"),
        test_regex_proxy("regex", r"/users/[^/]+/orders"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // This matches both the prefix /users and the regex pattern
    let matched = cache.find_proxy(None, "/users/42/orders");
    assert_eq!(matched.unwrap().proxy.id, "prefix");
}

#[test]
fn test_regex_fallback_when_no_prefix() {
    // Regex routes are checked when no prefix route matches
    let config = test_config(vec![
        test_proxy("api", "/api"),
        test_regex_proxy("user-orders", r"/users/[^/]+/orders"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // /api matches the prefix route
    let matched = cache.find_proxy(None, "/api/test");
    assert_eq!(matched.unwrap().proxy.id, "api");

    // /users/42/orders doesn't match /api, falls through to regex
    let matched = cache.find_proxy(None, "/users/42/orders");
    assert_eq!(matched.unwrap().proxy.id, "user-orders");
}

#[test]
fn test_regex_full_path_anchoring_rejects_extra_segments() {
    // Full-path anchoring (auto-appended $) means extra segments cause no match
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/[^/]+/orders",
    )]);
    let cache = RouterCache::new(&config, 100);

    // Exact match works
    let matched = cache.find_proxy(None, "/users/42/orders");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "user-orders");

    // Extra trailing segments do NOT match
    let no_match = cache.find_proxy(None, "/users/42/orders/99/items");
    assert!(no_match.is_none());
}

#[test]
fn test_regex_wildcard_suffix_opt_out() {
    // Operators can append .* to opt out of end-anchoring for prefix-style matching
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/[^/]+/orders.*",
    )]);
    let cache = RouterCache::new(&config, 100);

    // Exact match works
    let matched = cache.find_proxy(None, "/users/42/orders");
    assert!(matched.is_some());

    // Sub-paths also match thanks to .*
    let matched = cache.find_proxy(None, "/users/42/orders/99/items");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "user-orders");
}

#[test]
fn test_regex_cache_separation() {
    // Regex matches use the regex cache, prefix matches use the prefix cache
    let config = test_config(vec![
        test_proxy("api", "/api"),
        test_regex_proxy("user-orders", r"/users/[^/]+/orders"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // Prefix match → prefix cache
    cache.find_proxy(None, "/api/test");
    assert_eq!(cache.cache_len(), 1);
    assert_eq!(cache.regex_cache_len(), 0);

    // Regex match → regex cache
    cache.find_proxy(None, "/users/42/orders");
    assert_eq!(cache.cache_len(), 1); // prefix cache unchanged
    assert_eq!(cache.regex_cache_len(), 1);

    // Different regex path → another regex cache entry
    cache.find_proxy(None, "/users/99/orders");
    assert_eq!(cache.cache_len(), 1);
    assert_eq!(cache.regex_cache_len(), 2);
}

#[test]
fn test_cache_stats_track_regex_evictions_without_touching_prefix_cache() {
    let config = test_config(vec![test_regex_proxy("users", r"/users/[^/]+")]);
    let cache = RouterCache::new(&config, 4);

    for i in 0..12 {
        cache.find_proxy(None, &format!("/users/{i}"));
    }

    let (prefix, regex, prefix_evictions, regex_evictions, max) = cache.cache_stats();
    assert_eq!(prefix, 0);
    assert!(regex <= max, "regex cache should stay bounded");
    assert_eq!(prefix_evictions, 0);
    assert!(
        regex_evictions > 0,
        "regex eviction counter should increment after overflowing capacity"
    );
}

#[test]
fn test_regex_cache_hit() {
    let config = test_config(vec![test_regex_proxy(
        "user-orders",
        r"/users/(?P<user_id>[^/]+)/orders",
    )]);
    let cache = RouterCache::new(&config, 100);

    // First call: cache miss → regex scan
    let first = cache.find_proxy(None, "/users/42/orders");
    assert_eq!(cache.regex_cache_len(), 1);

    // Second call: cache hit (same path)
    let second = cache.find_proxy(None, "/users/42/orders");
    assert_eq!(cache.regex_cache_len(), 1); // no new entry

    assert_eq!(first.unwrap().proxy.id, second.unwrap().proxy.id);
}

#[test]
fn test_regex_negative_cache() {
    // When neither prefix nor regex matches, a negative entry goes in the prefix cache
    let config = test_config(vec![
        test_proxy("api", "/api"),
        test_regex_proxy("user-orders", r"/users/[^/]+/orders"),
    ]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/unknown/path");
    assert!(matched.is_none());
    // Negative entry is in the prefix cache
    assert_eq!(cache.cache_len(), 1);
    assert_eq!(cache.regex_cache_len(), 0);
}

#[test]
fn test_regex_auto_anchor() {
    // Regex is auto-anchored with ^ and $ for full-path matching
    let config = test_config(vec![test_regex_proxy("users", r"/users/[^/]+")]);
    let cache = RouterCache::new(&config, 100);

    // Should match — exact path
    let matched = cache.find_proxy(None, "/users/42");
    assert!(matched.is_some());

    // Should NOT match — /users is not at the start
    let matched = cache.find_proxy(None, "/api/users/42");
    assert!(matched.is_none());

    // Should NOT match — extra trailing segments ($ anchor)
    let matched = cache.find_proxy(None, "/users/42/profile");
    assert!(matched.is_none());
}

#[test]
fn test_regex_auto_anchor_groups_top_level_alternation() {
    let config = test_config(vec![test_regex_proxy("alts", r"/api|/admin")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/api");
    assert_eq!(matched.unwrap().proxy.id, "alts");

    let matched = cache.find_proxy(None, "/admin");
    assert_eq!(matched.unwrap().proxy.id, "alts");

    assert!(cache.find_proxy(None, "/api/v1").is_none());
    assert!(cache.find_proxy(None, "/foo/admin").is_none());
}

#[test]
fn test_regex_with_host_routing() {
    // Regex routes work with host-based routing tiers
    let mut regex_proxy = test_regex_proxy("user-api", r"/users/[^/]+");
    regex_proxy.hosts = vec!["api.example.com".to_string()];

    let config = test_config(vec![regex_proxy]);
    let cache = RouterCache::new(&config, 100);

    // Matches exact host + regex path
    let matched = cache.find_proxy(Some("api.example.com"), "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "user-api");

    // Wrong host → no match
    let matched = cache.find_proxy(Some("other.com"), "/users/42");
    assert!(matched.is_none());
}

#[test]
fn test_regex_with_wildcard_host() {
    let mut regex_proxy = test_regex_proxy("user-api", r"/users/[^/]+");
    regex_proxy.hosts = vec!["*.example.com".to_string()];

    let config = test_config(vec![regex_proxy]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(Some("api.example.com"), "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "user-api");

    let matched = cache.find_proxy(Some("admin.example.com"), "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "user-api");
}

#[test]
fn test_regex_host_priority_prefix_over_regex() {
    // Within exact host tier: prefix route beats regex route
    let mut prefix_proxy = test_proxy_with_hosts("prefix", "/users", vec!["api.example.com"]);
    prefix_proxy.backend_host = "prefix-backend".into();

    let mut regex_proxy = test_regex_proxy("regex", r"/users/[^/]+/orders");
    regex_proxy.hosts = vec!["api.example.com".to_string()];

    let config = test_config(vec![prefix_proxy, regex_proxy]);
    let cache = RouterCache::new(&config, 100);

    // Prefix wins for the same host
    let matched = cache.find_proxy(Some("api.example.com"), "/users/42/orders");
    assert_eq!(matched.unwrap().proxy.id, "prefix");
}

#[test]
fn test_regex_multiple_patterns() {
    let config = test_config(vec![
        test_regex_proxy("user-orders", r"/users/[^/]+/orders"),
        test_regex_proxy("product-reviews", r"/products/[^/]+/reviews"),
    ]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/users/42/orders");
    assert_eq!(matched.unwrap().proxy.id, "user-orders");

    let matched = cache.find_proxy(None, "/products/widget/reviews");
    assert_eq!(matched.unwrap().proxy.id, "product-reviews");

    // Extra segments don't match either pattern
    let no_match = cache.find_proxy(None, "/users/42/orders/1");
    assert!(no_match.is_none());
}

#[test]
fn test_regex_route_count() {
    let config = test_config(vec![
        test_proxy("api", "/api"),
        test_regex_proxy("user-orders", r"/users/[^/]+/orders"),
        test_regex_proxy("product-reviews", r"/products/[^/]+/reviews"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // 1 prefix + 2 regex = 3 total routes
    assert_eq!(cache.route_count(), 3);
}

#[test]
fn test_new_cache_uses_new_regex_routes() {
    let config1 = test_config(vec![test_regex_proxy("v1", r"/users/[^/]+")]);
    let cache = RouterCache::new(&config1, 100);

    cache.find_proxy(None, "/users/42");
    assert_eq!(cache.regex_cache_len(), 1);

    let config2 = test_config(vec![test_regex_proxy("v2", r"/products/[^/]+")]);
    let cache = RouterCache::new(&config2, 100);

    assert_eq!(cache.regex_cache_len(), 0);
    assert_eq!(cache.cache_len(), 0);

    // Old regex should no longer match
    let matched = cache.find_proxy(None, "/users/42");
    assert!(matched.is_none());

    // New regex should match
    let matched = cache.find_proxy(None, "/products/widget");
    assert_eq!(matched.unwrap().proxy.id, "v2");
}

#[test]
fn test_regex_e2e_strip_listen_path() {
    // With full-path anchoring, strip_listen_path strips the entire matched path
    let mut proxy = test_regex_proxy("user-orders", r"/users/[^/]+/orders");
    proxy.strip_listen_path = true;
    proxy.backend_host = "orders-service".into();
    proxy.backend_port = 8080;

    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/users/42/orders").unwrap();
    let url = build_backend_url(&rm.proxy, "/users/42/orders", "", rm.matched_prefix_len).unwrap();
    // Full-path match: entire path stripped, backend gets "/"
    assert_eq!(url, "http://orders-service:8080/");
}

#[test]
fn test_regex_e2e_strip_with_wildcard_suffix() {
    // Operators can use .* to allow sub-paths and strip the matched prefix
    let mut proxy = test_regex_proxy("user-orders", r"/users/[^/]+/orders(/.*)?");
    proxy.strip_listen_path = true;
    proxy.backend_host = "orders-service".into();
    proxy.backend_port = 8080;

    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    // Sub-path: full match includes trailing segments
    let rm = cache.find_proxy(None, "/users/42/orders/pending").unwrap();
    let url = build_backend_url(
        &rm.proxy,
        "/users/42/orders/pending",
        "",
        rm.matched_prefix_len,
    )
    .unwrap();
    assert_eq!(url, "http://orders-service:8080/");

    // Exact path also matches
    let rm = cache.find_proxy(None, "/users/42/orders").unwrap();
    let url = build_backend_url(&rm.proxy, "/users/42/orders", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://orders-service:8080/");
}

#[test]
fn test_regex_e2e_no_strip() {
    let mut proxy = test_regex_proxy("user-orders", r"/users/[^/]+/orders");
    proxy.strip_listen_path = false;
    proxy.backend_host = "orders-service".into();
    proxy.backend_port = 8080;

    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/users/42/orders").unwrap();
    let url = build_backend_url(&rm.proxy, "/users/42/orders", "", rm.matched_prefix_len).unwrap();
    // No stripping — full path is forwarded
    assert_eq!(url, "http://orders-service:8080/users/42/orders");
}

#[test]
fn test_regex_e2e_with_query_string() {
    let mut proxy = test_regex_proxy("search", r"/search/[^/]+");
    proxy.backend_host = "search-service".into();
    proxy.backend_port = 8080;

    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/search/products").unwrap();
    let url = build_backend_url(
        &rm.proxy,
        "/search/products",
        "q=hello&page=1",
        rm.matched_prefix_len,
    )
    .unwrap();
    assert_eq!(url, "http://search-service:8080/?q=hello&page=1");
}

#[test]
fn test_regex_e2e_with_backend_path() {
    let mut proxy = test_regex_proxy("user-orders", r"/users/[^/]+/orders");
    proxy.strip_listen_path = true;
    proxy.backend_path = Some("/internal".into());
    proxy.backend_host = "orders-service".into();
    proxy.backend_port = 8080;

    let config = test_config(vec![proxy]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/users/42/orders").unwrap();
    let url = build_backend_url(&rm.proxy, "/users/42/orders", "", rm.matched_prefix_len).unwrap();
    // Full-path match stripped, backend_path prepended
    assert_eq!(url, "http://orders-service:8080/internal");
}

#[test]
fn test_regex_path_params_cached_correctly() {
    let config = test_config(vec![test_regex_proxy(
        "users",
        r"/users/(?P<id>[^/]+)/profile",
    )]);
    let cache = RouterCache::new(&config, 100);

    // First request: cache miss
    let rm1 = cache.find_proxy(None, "/users/42/profile").unwrap();
    assert_eq!(rm1.path_params, vec![("id".to_string(), "42".to_string())]);

    // Same path: cache hit — same params
    let rm2 = cache.find_proxy(None, "/users/42/profile").unwrap();
    assert_eq!(rm2.path_params, vec![("id".to_string(), "42".to_string())]);

    // Different path: different params
    let rm3 = cache.find_proxy(None, "/users/99/profile").unwrap();
    assert_eq!(rm3.path_params, vec![("id".to_string(), "99".to_string())]);
}

#[test]
fn test_regex_prefix_no_path_params() {
    // Prefix routes should always have empty path_params
    let config = test_config(vec![test_proxy("api", "/api")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/api/test").unwrap();
    assert!(rm.path_params.is_empty());
    assert_eq!(rm.matched_prefix_len, "/api".len());
}

#[test]
fn test_regex_invalid_pattern_skipped() {
    // Invalid regex should be skipped (logged as warning), not crash
    let config = test_config(vec![
        test_proxy("fallback", "/"),
        test_regex_proxy("bad", r"/users/[invalid"),
    ]);
    let cache = RouterCache::new(&config, 100);

    // The invalid regex route is skipped, fallback catches everything
    let matched = cache.find_proxy(None, "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "fallback");
    // Only the prefix route should be counted (invalid regex skipped)
    assert_eq!(cache.route_count(), 1);
}

#[tokio::test]
async fn test_regex_concurrent_find_proxy() {
    let config = test_config(vec![
        test_proxy("api", "/api"),
        test_regex_proxy("users", r"/users/(?P<id>[^/]+)"),
    ]);
    let cache = std::sync::Arc::new(RouterCache::new(&config, 1000));

    let mut handles = vec![];
    for i in 0..50 {
        let cache = cache.clone();
        handles.push(tokio::spawn(async move {
            if i % 2 == 0 {
                let result = cache.find_proxy(None, "/api/resource");
                assert_eq!(result.unwrap().proxy.id, "api");
            } else {
                let result = cache.find_proxy(None, &format!("/users/{}", i));
                let rm = result.unwrap();
                assert_eq!(rm.proxy.id, "users");
                assert_eq!(rm.path_params[0].0, "id");
                assert_eq!(rm.path_params[0].1, i.to_string());
            }
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

#[test]
fn test_regex_explicit_start_anchor() {
    // Users can provide their own ^ anchor — $ is still auto-appended
    let config = test_config(vec![test_regex_proxy("anchored", r"^/users/[^/]+")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "anchored");

    // Extra segments don't match
    let no_match = cache.find_proxy(None, "/users/42/profile");
    assert!(no_match.is_none());
}

#[test]
fn test_regex_explicit_end_anchor() {
    // Users can provide their own $ anchor — no double $
    let config = test_config(vec![test_regex_proxy("anchored", r"/users/[^/]+$")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "anchored");
}

#[test]
fn test_regex_explicit_both_anchors() {
    // Users can provide both ^ and $ — no modification needed
    let config = test_config(vec![test_regex_proxy("anchored", r"^/users/[^/]+$")]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache.find_proxy(None, "/users/42");
    assert_eq!(matched.unwrap().proxy.id, "anchored");

    let no_match = cache.find_proxy(None, "/users/42/profile");
    assert!(no_match.is_none());
}

#[test]
fn test_regex_exact_path_no_remaining() {
    // When the regex matches the entire path exactly
    let config = test_config(vec![test_regex_proxy("exact", r"/status")]);
    let cache = RouterCache::new(&config, 100);

    let rm = cache.find_proxy(None, "/status").unwrap();
    assert_eq!(rm.matched_prefix_len, "/status".len());

    let url = build_backend_url(&rm.proxy, "/status", "", rm.matched_prefix_len).unwrap();
    assert_eq!(url, "http://regex-backend:3000/");
}

// ============================================================
// cache_stats tests
// ============================================================

#[test]
fn test_cache_stats_reports_correct_values() {
    let config = test_config(vec![test_proxy("p1", "/api")]);
    let cache = RouterCache::new(&config, 5_000);

    let (prefix, regex, prefix_evictions, regex_evictions, max) = cache.cache_stats();
    assert_eq!(prefix, 0);
    assert_eq!(regex, 0);
    assert_eq!(prefix_evictions, 0);
    assert_eq!(regex_evictions, 0);
    assert_eq!(max, 5_000);

    // Populate a prefix cache entry
    cache.find_proxy(None, "/api/test");
    let (prefix, _, _, _, _) = cache.cache_stats();
    assert!(prefix > 0, "Should have prefix cache entries after lookup");
}

// ============================================================
// Host-only tier tests
// ============================================================

/// Build a host-only proxy (listen_path == None, non-empty hosts).
fn host_only_proxy(id: &str, hosts: &[&str]) -> Proxy {
    let mut p = test_proxy(id, "/placeholder");
    p.listen_path = None;
    p.hosts = hosts.iter().map(|s| s.to_string()).collect();
    p
}

#[test]
fn test_host_only_matches_any_path_under_exact_host() {
    let config = test_config(vec![host_only_proxy("p1", &["a.example.com"])]);
    let cache = RouterCache::new(&config, 10_000);

    // Every path under a.example.com hits p1
    for path in ["/", "/api", "/api/v1/users", "/anything/at/all"] {
        let matched = cache.find_proxy(Some("a.example.com"), path);
        assert!(
            matched.is_some(),
            "host-only should match path {} on exact host",
            path
        );
        let m = matched.unwrap();
        assert_eq!(m.proxy.id, "p1");
        assert_eq!(
            m.matched_prefix_len, 0,
            "host-only match strips nothing (matched_prefix_len == 0)"
        );
    }

    // Different host → no match
    let matched = cache.find_proxy(Some("other.example.com"), "/api");
    assert!(matched.is_none(), "unmatched host should not route");
}

#[test]
fn test_host_only_matches_wildcard_host() {
    let config = test_config(vec![host_only_proxy("p1", &["*.example.com"])]);
    let cache = RouterCache::new(&config, 10_000);

    let matched = cache.find_proxy(Some("api.example.com"), "/anything");
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().proxy.id, "p1");

    // Wildcard still requires the domain tail to match
    let matched = cache.find_proxy(Some("api.other.com"), "/anything");
    assert!(matched.is_none());
}

#[test]
fn test_host_only_is_fallback_after_path_match() {
    // Same host, one with path "/api", one host-only.
    let mut path_proxy = test_proxy("path-p", "/api");
    path_proxy.hosts = vec!["shared.example.com".to_string()];
    let mut ho_proxy = test_proxy("host-only-p", "/placeholder");
    ho_proxy.listen_path = None;
    ho_proxy.hosts = vec!["shared.example.com".to_string()];

    let config = test_config(vec![path_proxy, ho_proxy]);
    let cache = RouterCache::new(&config, 10_000);

    // /api/* → path proxy
    let matched = cache
        .find_proxy(Some("shared.example.com"), "/api/v1")
        .unwrap();
    assert_eq!(
        matched.proxy.id, "path-p",
        "matching path should win over host-only fallback"
    );

    // Non-matching path → host-only fallback
    let matched = cache
        .find_proxy(Some("shared.example.com"), "/other-path")
        .unwrap();
    assert_eq!(
        matched.proxy.id, "host-only-p",
        "non-matching path should fall through to host-only"
    );
}

#[test]
fn test_host_only_two_disjoint_hosts_coexist() {
    let config = test_config(vec![
        host_only_proxy("a", &["a.example.com"]),
        host_only_proxy("b", &["b.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 10_000);

    assert_eq!(
        cache
            .find_proxy(Some("a.example.com"), "/any")
            .unwrap()
            .proxy
            .id,
        "a"
    );
    assert_eq!(
        cache
            .find_proxy(Some("b.example.com"), "/any")
            .unwrap()
            .proxy
            .id,
        "b"
    );
}

#[test]
fn test_host_only_no_match_without_host_header() {
    // Host-only entries require a Host header to match — a request with no
    // Host header cannot resolve to any host tier (only catch-all paths can).
    let config = test_config(vec![host_only_proxy("p1", &["a.example.com"])]);
    let cache = RouterCache::new(&config, 10_000);

    let matched = cache.find_proxy(None, "/anything");
    assert!(
        matched.is_none(),
        "host-only should not match when no host is provided"
    );
}

// ── Encoded slash normalization (security: prevent prefix auth bypass) ──

#[test]
fn encoded_slash_matches_protected_prefix() {
    let config = test_config(vec![
        test_proxy("protected", "/api"),
        test_proxy("fallback", "/"),
    ]);
    let cache = RouterCache::new(&config, 10_000);

    // Normal path matches protected proxy
    let normal = cache.find_proxy(None, "/api/admin").unwrap();
    assert_eq!(normal.proxy.id, "protected");

    // Encoded slash must also match the protected proxy, not fall through
    let encoded = cache.find_proxy(None, "/api%2Fadmin").unwrap();
    assert_eq!(encoded.proxy.id, "protected");

    // Double-encoded slash must also match
    let double = cache.find_proxy(None, "/api%252Fadmin").unwrap();
    assert_eq!(double.proxy.id, "protected");
}

#[test]
fn encoded_slash_case_insensitive_hex() {
    let config = test_config(vec![
        test_proxy("protected", "/api"),
        test_proxy("fallback", "/"),
    ]);
    let cache = RouterCache::new(&config, 10_000);

    let lower = cache.find_proxy(None, "/api%2fadmin").unwrap();
    assert_eq!(lower.proxy.id, "protected");

    let upper = cache.find_proxy(None, "/api%2Fadmin").unwrap();
    assert_eq!(upper.proxy.id, "protected");
}

#[test]
fn port_scoped_siblings_select_by_frontend_port() {
    let mut plain = test_proxy("plain", "/api");
    plain.hosts = vec!["app.example.com".into()];
    plain.listen_port = Some(80);
    plain.backend_port = 8080;

    let mut tls = test_proxy("tls", "/api");
    tls.hosts = vec!["app.example.com".into()];
    tls.listen_port = Some(443);
    tls.backend_port = 8443;

    let tls_namespace = tls.namespace.clone();
    let mut config = test_config(vec![plain, tls]);
    config.http_tls_listen_ports.insert((tls_namespace, 443));
    let cache = RouterCache::new(&config, 100);

    let on_http = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
        .expect("plaintext remap to the single nontls listen_port");
    assert_eq!(on_http.proxy.id, "plain");

    let on_https = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8443), true)
        .expect("TLS remap to the single tls listen_port");
    assert_eq!(on_https.proxy.id, "tls");

    let exact_plain = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(80), false)
        .expect("exact nontls port");
    assert_eq!(exact_plain.proxy.id, "plain");
}

/// Dedicated Sidecar ingress `bind` routes must not ride single-listener
/// Service remap onto `:15006` / process-global frontends (issue #3266).
///
/// A lone `__mesh-ingress-bind:*` listen_port would otherwise arm
/// `single_nontls_listen_port`, beat the port-agnostic capture sibling on the
/// shared inbound listener, then fail the bind-route exact-port gate and 502
/// mesh peers that should have stayed on the capture path.
#[test]
fn dedicated_sidecar_ingress_bind_does_not_service_remap_over_capture() {
    let host = "reviews.default.svc.cluster.local";
    let mut capture = test_proxy("__mesh-ingress-default-reviews-8443", "/");
    capture.hosts = vec![host.into()];
    capture.listen_port = None;
    capture.backend_port = 8080;

    let mut dedicated = test_proxy("__mesh-ingress-bind:default-reviews-8443", "/");
    dedicated.hosts = vec![host.into()];
    dedicated.listen_port = Some(8443);
    dedicated.backend_port = 8080;

    let config = test_config(vec![capture, dedicated]);
    let cache = RouterCache::new(&config, 100);

    let on_shared = cache
        .find_proxy_on_frontend(Some(host), "/", Some(15006), false)
        .expect("shared capture frontend must keep the port-agnostic ingress route");
    assert_eq!(
        on_shared.proxy.id, "__mesh-ingress-default-reviews-8443",
        "dedicated bind must not steal :15006 via Service remap"
    );

    let on_dedicated = cache
        .find_proxy_on_frontend(Some(host), "/", Some(8443), false)
        .expect("exact dedicated bind frontend");
    assert_eq!(
        on_dedicated.proxy.id, "__mesh-ingress-bind:default-reviews-8443",
        "dedicated bind still wins on its own OS listener"
    );
}

/// A TLS listener on `:443` in one namespace must not reclassify another
/// namespace's plaintext `:443` route. The classification key is
/// `(namespace, port)`, resolved once per candidate at table build time.
#[test]
fn tls_classification_does_not_leak_across_namespaces() {
    let mut plain = test_proxy("plain", "/api");
    plain.namespace = "team-a".to_string();
    plain.hosts = vec!["a.example.com".into()];
    plain.listen_port = Some(443);
    plain.backend_port = 8080;

    let mut secure = test_proxy("secure", "/api");
    secure.namespace = "team-b".to_string();
    secure.hosts = vec!["b.example.com".into()];
    secure.listen_port = Some(443);
    secure.backend_port = 8443;

    let mut config = test_config(vec![plain, secure]);
    // Only team-b terminates TLS on 443.
    config
        .http_tls_listen_ports
        .insert(("team-b".to_string(), 443));
    let cache = RouterCache::new(&config, 100);

    let on_plaintext = cache
        .find_proxy_on_frontend(Some("a.example.com"), "/api/x", Some(443), false)
        .expect("team-a's plaintext :443 route must still match a plaintext frontend");
    assert_eq!(on_plaintext.proxy.id, "plain");

    let on_tls = cache
        .find_proxy_on_frontend(Some("b.example.com"), "/api/x", Some(443), true)
        .expect("team-b's TLS :443 route must match a TLS frontend");
    assert_eq!(on_tls.proxy.id, "secure");

    assert!(
        cache
            .find_proxy_on_frontend(Some("a.example.com"), "/api/x", Some(443), true)
            .is_none(),
        "a plaintext-classified route must not be served on a TLS frontend"
    );
    assert!(
        cache
            .find_proxy_on_frontend(Some("b.example.com"), "/api/x", Some(443), false)
            .is_none(),
        "a TLS-classified route must not be served on a plaintext frontend"
    );
}

#[test]
fn same_protocol_distinct_ports_require_exact_frontend_match() {
    let mut a = test_proxy("a", "/api");
    a.hosts = vec!["app.example.com".into()];
    a.listen_port = Some(9001);
    a.backend_port = 7001;

    let mut b = test_proxy("b", "/api");
    b.hosts = vec!["app.example.com".into()];
    b.listen_port = Some(9002);
    b.backend_port = 7002;

    let config = test_config(vec![a, b]);
    let cache = RouterCache::new(&config, 100);

    assert_eq!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api", Some(9001), false)
            .unwrap()
            .proxy
            .id,
        "a"
    );
    assert_eq!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api", Some(9002), false)
            .unwrap()
            .proxy
            .id,
        "b"
    );
    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api", Some(8000), false)
            .is_none(),
        "multiple nontls listen_ports disable protocol remap"
    );
}

#[test]
fn port_scoped_regex_beats_its_port_agnostic_fallback_on_the_exact_listener() {
    let mut fallback = test_proxy("fallback", "~^/items/(?P<id>[^/]+)$");
    fallback.hosts = vec!["app.example.com".into()];

    let mut scoped = test_proxy("scoped", "~^/items/(?P<id>[^/]+)$");
    scoped.hosts = vec!["app.example.com".into()];
    scoped.listen_port = Some(9001);

    // A second plaintext listener disables the documented single-listener
    // protocol remap, leaving the agnostic route as the fallback off :9001.
    let mut other_listener = test_proxy("other-listener", "/other");
    other_listener.hosts = vec!["other.example.com".into()];
    other_listener.listen_port = Some(9003);

    // Put the agnostic route first to pin the regression: regex lookup used to
    // return the first admissible config-order match without applying the port
    // rank shared by exact, prefix, and host-only routes.
    let config = test_config(vec![fallback, scoped, other_listener]);
    let cache = RouterCache::new(&config, 100);

    let exact = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/items/42", Some(9001), false)
        .expect("the exact listener-scoped regex must match");
    assert_eq!(exact.proxy.id, "scoped");
    assert_eq!(
        exact.path_params,
        vec![("id".to_string(), "42".to_string())]
    );

    let elsewhere = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/items/42", Some(9002), false)
        .expect("the agnostic regex remains the fallback elsewhere");
    assert_eq!(elsewhere.proxy.id, "fallback");
}

/// A listener refused by Gateway admission must not become reachable through
/// the single-listener Service remap or an exact-port match, while an unrelated
/// sibling listen_port keeps serving.
#[test]
fn refused_listener_ports_fail_closed_without_poisoning_siblings() {
    use std::collections::BTreeSet;

    let mut refused = test_proxy("refused", "/api");
    refused.hosts = vec!["app.example.com".into()];
    refused.listen_port = Some(80);

    let mut refused_exact = test_proxy("refused-exact", "=/exact");
    refused_exact.hosts = vec!["exact.example.com".into()];
    refused_exact.listen_port = Some(80);

    let mut refused_regex = test_proxy("refused-regex", "~/items/[0-9]+");
    refused_regex.hosts = vec!["regex.example.com".into()];
    refused_regex.listen_port = Some(80);

    let mut sibling = test_proxy("sibling", "/api");
    sibling.hosts = vec!["other.example.com".into()];
    sibling.listen_port = Some(8080);

    let sibling_namespace = sibling.namespace.clone();
    let mut config = test_config(vec![refused, refused_exact, refused_regex, sibling]);
    config
        .http_tls_listen_ports
        .insert((sibling_namespace, 8080));
    let cache = RouterCache::new(&config, 100);

    // Warm positive cache entries before the refusal is published.
    let before = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
        .expect("Service remap reaches the sole nontls listener before refusal");
    assert_eq!(before.proxy.id, "refused");
    assert_eq!(
        cache
            .find_proxy_on_frontend(Some("exact.example.com"), "/exact", Some(80), false)
            .expect("exact path before refusal")
            .proxy
            .id,
        "refused-exact"
    );
    assert_eq!(
        cache
            .find_proxy_on_frontend(Some("regex.example.com"), "/items/42", Some(80), false)
            .expect("regex path before refusal")
            .proxy
            .id,
        "refused-regex"
    );

    cache.publish_listener_admission_for_test(false, BTreeSet::from([80]));

    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
            .is_none(),
        "refused listener must not escape through single-listener remapping"
    );
    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(80), false)
            .is_none(),
        "refused listener must not match its own listen_port either"
    );
    assert!(
        cache
            .find_proxy_on_frontend(Some("exact.example.com"), "/exact", Some(80), false)
            .is_none(),
        "refused listener must reject exact-path cache hits"
    );
    assert!(
        cache
            .find_proxy_on_frontend(Some("regex.example.com"), "/items/42", Some(80), false)
            .is_none(),
        "refused listener must reject regex cache hits"
    );

    let sibling_hit = cache
        .find_proxy_on_frontend(Some("other.example.com"), "/api/x", Some(8080), true)
        .expect("an unrelated listen_port must keep routing");
    assert_eq!(sibling_hit.proxy.id, "sibling");
}

/// Withdrawing the refused-port snapshot must restore Service remap without
/// leaving a stale fail-closed cache entry behind.
#[test]
fn refused_listener_withdrawal_restores_remap_and_resists_stale_cache() {
    use std::collections::BTreeSet;

    let mut scoped = test_proxy("scoped", "/api");
    scoped.hosts = vec!["app.example.com".into()];
    scoped.listen_port = Some(80);
    let cache = RouterCache::new(&test_config(vec![scoped]), 100);

    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
            .is_some(),
        "baseline remap"
    );

    cache.publish_listener_admission_for_test(false, BTreeSet::from([80]));
    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
            .is_none(),
        "refusal must fail closed"
    );

    // Populate a negative cache entry under the refused generation.
    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
            .is_none()
    );

    cache.publish_listener_admission_for_test(false, BTreeSet::new());
    let restored = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/x", Some(8000), false)
        .expect("withdrawing refusal must restore remap");
    assert_eq!(restored.proxy.id, "scoped");
}

/// A positive cache hit populated before refusal must not resurrect the route
/// after the admission snapshot flips; the hit path re-validates against the
/// current refused-port set.
#[test]
fn refused_listener_invalidates_positive_cache_hits() {
    use std::collections::BTreeSet;

    let mut scoped = test_proxy("scoped", "/api");
    scoped.hosts = vec!["app.example.com".into()];
    scoped.listen_port = Some(80);
    let cache = RouterCache::new(&test_config(vec![scoped]), 100);

    let warm = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/api/warm", Some(80), false)
        .expect("warm exact-port cache entry");
    assert_eq!(warm.proxy.id, "scoped");
    assert!(cache.cache_len() >= 1, "positive entry must be cached");

    cache.publish_listener_admission_for_test(false, BTreeSet::from([80]));
    assert!(
        cache
            .find_proxy_on_frontend(Some("app.example.com"), "/api/warm", Some(80), false)
            .is_none(),
        "cache hit must fail closed once the listener is refused"
    );
}

#[test]
fn later_port_scoped_regex_cannot_shadow_an_earlier_different_pattern() {
    let mut protected = test_proxy("protected-admin", "~^/admin/.*$");
    protected.hosts = vec!["app.example.com".into()];

    let mut scoped_fallback = test_proxy("scoped-fallback", "~^/.*$");
    scoped_fallback.hosts = vec!["app.example.com".into()];
    scoped_fallback.listen_port = Some(9001);

    let config = test_config(vec![protected, scoped_fallback]);
    let cache = RouterCache::new(&config, 100);

    let matched = cache
        .find_proxy_on_frontend(Some("app.example.com"), "/admin/secret", Some(9001), false)
        .expect("the earlier protected regex must match");
    assert_eq!(matched.proxy.id, "protected-admin");
}

// ============================================================
// Path-parameter re-route admission (GHSA-fcqw-793q-wg5x, issue #5938)
// ============================================================

fn opted_in(mut proxy: Proxy) -> Proxy {
    proxy.allow_path_parameters = true;
    proxy
}

fn opted_in_hosted(id: &str, listen_path: &str, hosts: Vec<&str>) -> Proxy {
    opted_in(test_proxy_with_hosts(id, listen_path, hosts))
}

/// Route `path` and its parameter-stripped form the way the frontends do.
/// Returns the proxy the request reached and whether the request is served:
/// a stripped path that routes nowhere is served, and any other is decided by
/// `path_parameter_route_admitted`.
fn reroute(cache: &RouterCache, host: Option<&str>, path: &str) -> (String, bool) {
    let matched = cache.find_proxy(host, path).expect("request must route");
    let stripped = strip_path_parameters(path);
    let Some(stripped_route) = cache.find_proxy(host, &stripped) else {
        return (matched.proxy.id.clone(), true);
    };
    let admitted = path_parameter_route_admitted(&matched.proxy, &stripped_route, host);
    (matched.proxy.id.clone(), admitted)
}

#[test]
fn literal_parameter_listen_path_is_not_shadowed_by_a_catch_all() {
    let config = test_config(vec![
        opted_in(test_proxy("root", "/")),
        opted_in(test_proxy("versioned", "/api;v=1")),
    ]);
    let cache = RouterCache::new(&config, 100);

    for path in [
        "/api;v=1",
        "/api;v=1/",
        "/api;v=1/x",
        "/api;v=1/x;y=2/z",
        "/api;v=1/admin;x/users",
    ] {
        assert_eq!(
            reroute(&cache, None, path),
            ("versioned".to_string(), true),
            "{path}: the catch-all `/` is an ancestor of `/api`"
        );
    }
}

#[test]
fn opted_in_catch_all_still_refuses_a_parameter_that_skips_a_proxy() {
    let config = test_config(vec![
        opted_in(test_proxy("root", "/")),
        test_proxy("admin", "/admin"),
    ]);
    let cache = RouterCache::new(&config, 100);

    for path in ["/admin;x/users", "/admin;/users", "/admin;x", "/admin;x/"] {
        assert_eq!(
            reroute(&cache, None, path),
            ("root".to_string(), false),
            "{path}: the stripped path belongs to `/admin`"
        );
    }
    assert_eq!(
        reroute(&cache, None, "/other;x/y"),
        ("root".to_string(), true),
        "a stripped path that stays on the catch-all is served"
    );
}

#[test]
fn sibling_or_descendant_of_the_stripped_listen_path_still_refuses() {
    for (sibling, path) in [
        ("/api", "/api;v=1/x"),
        ("/api/", "/api;v=1/x"),
        ("/api/private", "/api;v=1/private/x"),
        ("/api/private", "/api;v=1/private;x/y"),
        ("=/api/x", "/api;v=1/x"),
        ("~/api/.*", "/api;v=1/x"),
    ] {
        let config = test_config(vec![
            opted_in(test_proxy("versioned", "/api;v=1")),
            test_proxy("sibling", sibling),
        ]);
        let cache = RouterCache::new(&config, 100);
        assert_eq!(
            reroute(&cache, None, path),
            ("versioned".to_string(), false),
            "{path}: `{sibling}` owns the stripped path"
        );
    }

    let config = test_config(vec![
        test_proxy("root", "/"),
        opted_in(test_proxy("versioned", "/api;v=1")),
        test_proxy("private", "/api/private"),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, None, "/api;v=1/public/x"),
        ("versioned".to_string(), true),
        "a path outside the descendant still reaches the literal route"
    );
}

#[test]
fn trailing_slash_parameter_listen_path_claims_its_segment() {
    for (listen_path, path) in [
        ("/api;v=1/", "/api;v=1/secret"),
        ("=/api;v=1/", "/api;v=1/"),
    ] {
        let config = test_config(vec![
            opted_in(test_proxy("versioned", listen_path)),
            test_proxy("api", "/api"),
        ]);
        let cache = RouterCache::new(&config, 100);
        assert_eq!(
            reroute(&cache, None, path),
            ("versioned".to_string(), false),
            "{listen_path}: `/api` owns the same segment"
        );

        let config = test_config(vec![
            opted_in(test_proxy("versioned", listen_path)),
            test_proxy("root", "/"),
        ]);
        let cache = RouterCache::new(&config, 100);
        assert_eq!(
            reroute(&cache, None, path),
            ("versioned".to_string(), true),
            "{listen_path}: the catch-all `/` is an ancestor"
        );
    }
}

#[test]
fn exact_parameter_listen_path_is_not_shadowed_by_a_catch_all() {
    let config = test_config(vec![
        test_proxy("root", "/"),
        opted_in(test_proxy("exact", "=/exact;v=1")),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, None, "/exact;v=1"),
        ("exact".to_string(), true)
    );

    for sibling in ["/exact", "=/exact"] {
        let config = test_config(vec![
            test_proxy("root", "/"),
            opted_in(test_proxy("exact", "=/exact;v=1")),
            test_proxy("sibling", sibling),
        ]);
        let cache = RouterCache::new(&config, 100);
        assert_eq!(
            reroute(&cache, None, "/exact;v=1"),
            ("exact".to_string(), false),
            "`{sibling}` owns the stripped path"
        );
    }
}

#[test]
fn path_parameter_reroute_respects_host_tiers() {
    let config = test_config(vec![
        test_proxy("root", "/"),
        test_proxy("private", "/api/private"),
        opted_in_hosted("api-v", "/api;v=1", vec!["api.test"]),
        opted_in_hosted("www-v", "/api;v=1", vec!["www.org.test"]),
        test_proxy_with_hosts("wild-root", "/", vec!["*.org.test"]),
        opted_in(test_proxy("svc-v", "/svc;v=1/v2")),
        test_proxy_with_hosts("api-svc", "/svc", vec!["api.test"]),
        opted_in_hosted("wild-v", "/wild;v=1/v2", vec!["*.org.test"]),
        test_proxy_with_hosts("www-wild", "/wild", vec!["www.org.test"]),
    ]);
    let cache = RouterCache::new(&config, 100);

    for (host, path, expected_proxy, expected) in [
        // Exact-host literal route against a less specific catch-all `/`.
        ("api.test", "/api;v=1/x", "api-v", true),
        // Exact-host literal route against a less specific wildcard `/`.
        ("www.org.test", "/api;v=1/x", "www-v", true),
        // A catch-all descendant owns the stripped path on a host whose own
        // routes do not cover it.
        ("api.test", "/api;v=1/private/x", "api-v", false),
        // On a host with a wildcard `/`, that wildcard owns the stripped path
        // ahead of the catch-all descendant, exactly as plain routing does.
        ("www.org.test", "/api;v=1/private/x", "www-v", true),
        // An exact-host `/svc` owns `/svc/v2/x` ahead of the catch-all
        // `/svc;v=1/v2`, although its prefix is shorter.
        ("api.test", "/svc;v=1/v2/x", "svc-v", false),
        // On a host without that route the catch-all `/` is an ancestor.
        ("other.test", "/svc;v=1/v2/x", "svc-v", true),
        // An exact-host `/wild` outranks the wildcard `/wild;v=1/v2`.
        ("www.org.test", "/wild;v=1/v2/x", "wild-v", false),
    ] {
        assert_eq!(
            reroute(&cache, Some(host), path),
            (expected_proxy.to_string(), expected),
            "{host} {path}"
        );
    }
}

#[test]
fn path_parameter_reroute_ranks_wildcard_patterns_by_specificity() {
    let config = test_config(vec![
        opted_in_hosted("broad-v", "/w;v=1/v2", vec!["*.example.com"]),
        test_proxy_with_hosts("narrow-w", "/w", vec!["*.a.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, Some("x.a.example.com"), "/w;v=1/v2/x"),
        ("broad-v".to_string(), false),
        "a longer wildcard pattern outranks a shorter one"
    );

    let config = test_config(vec![
        opted_in_hosted("narrow-v", "/w;v=1/v2", vec!["*.a.example.com"]),
        test_proxy_with_hosts("broad-w", "/w", vec!["*.example.com"]),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, Some("x.a.example.com"), "/w;v=1/v2/x"),
        ("narrow-v".to_string(), true),
        "a shorter wildcard ancestor does not shadow a longer one"
    );
}

#[test]
fn regex_and_host_only_proxies_keep_the_strict_reroute_rule() {
    let config = test_config(vec![
        opted_in(test_proxy("regex", "~/re;v=1/v2/.*")),
        test_proxy("re", "/re"),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, None, "/re;v=1/v2/x"),
        ("regex".to_string(), false),
        "a regex proxy claims no literal prefix, so even an ancestor refuses"
    );

    let config = test_config(vec![
        opted_in(host_only_proxy("host-only", &["api.test"])),
        test_proxy_with_hosts("admin", "/admin", vec!["api.test"]),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, Some("api.test"), "/admin;x/users"),
        ("host-only".to_string(), false)
    );
    assert_eq!(
        reroute(&cache, Some("api.test"), "/other;x/y"),
        ("host-only".to_string(), true),
        "a stripped path that stays on the host-only proxy is served"
    );
}

#[test]
fn path_parameter_reroute_refuses_a_direction_scoped_mesh_route() {
    let config = test_config(vec![
        test_proxy("__mesh-inbound-default-web-8080", "/"),
        opted_in(test_proxy("versioned", "/api;v=1")),
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        reroute(&cache, None, "/api;v=1/x"),
        ("versioned".to_string(), false),
        "the re-lookup does not filter mesh direction (ferrum-edge#5937)"
    );
}

// ============================================================
// Mesh-scoped path-parameter re-route (issue #5937, N2 of #5938)
// ============================================================

const MESH_NAMESPACE: &str = "default";

/// A mesh-materialised-style `/` route: the reserved id, the service's hosts,
/// and the mesh namespace the router groups port siblings under.
fn mesh_route(id: &str, hosts: Vec<&str>, allow_path_parameters: bool) -> Proxy {
    let mut proxy = test_proxy_with_hosts(id, "/", hosts);
    proxy.namespace = MESH_NAMESPACE.to_string();
    proxy.allow_path_parameters = allow_path_parameters;
    proxy
}

/// The mesh block the router derives per-port sibling groups from.
fn mesh_services(services: &[(&str, &[u16])]) -> Option<Box<MeshConfig>> {
    Some(Box::new(MeshConfig {
        services: services
            .iter()
            .map(|(name, ports)| MeshService {
                cluster_ips: Vec::new(),
                name: name.to_string(),
                namespace: MESH_NAMESPACE.to_string(),
                ports: ports
                    .iter()
                    .map(|port| ServicePort {
                        port: *port,
                        protocol: AppProtocol::Http,
                        name: None,
                        target_port: None,
                    })
                    .collect(),
                workloads: Vec::new(),
                protocol_overrides: std::collections::HashMap::new(),
                uid: None,
                allow_path_parameters: true,
            })
            .collect(),
        ..MeshConfig::default()
    }))
}

fn outbound(orig_dst_port: Option<u16>) -> MeshRouteScope {
    MeshRouteScope {
        direction: Some(MeshTrafficDirection::Outbound),
        orig_dst_port,
        authority_port: None,
    }
}

fn inbound(authority_port: Option<u16>) -> MeshRouteScope {
    MeshRouteScope {
        direction: Some(MeshTrafficDirection::Inbound),
        orig_dst_port: None,
        authority_port,
    }
}

/// Resolve `path` the way a plaintext request frontend with no frontend port
/// resolves it, mesh steps included.
fn scoped(
    cache: &RouterCache,
    host: Option<&str>,
    path: &str,
    mesh: MeshRouteScope,
) -> MeshScopedResolution {
    cache.resolve_mesh_scoped_route_for_test(host, path, None, false, mesh)
}

/// [`scoped`] for a request accepted on `frontend_port`.
fn scoped_on_port(
    cache: &RouterCache,
    host: Option<&str>,
    path: &str,
    frontend_port: Option<u16>,
    mesh: MeshRouteScope,
) -> MeshScopedResolution {
    cache.resolve_mesh_scoped_route_for_test(host, path, frontend_port, false, mesh)
}

/// What the frontends decide for a `;` request, with both lookups resolved
/// the way the request itself is (mesh direction filter and port-sibling
/// selection included): the proxy the request reached, and whether it is
/// served.
fn mesh_reroute(
    cache: &RouterCache,
    host: Option<&str>,
    path: &str,
    mesh: MeshRouteScope,
) -> (String, bool) {
    let MeshScopedResolution::Routed(matched) = scoped(cache, host, path, mesh) else {
        panic!("request {path} must route");
    };
    let matched = matched.route_match().proxy.clone();
    if !matched.allow_path_parameters {
        return (matched.id.clone(), false);
    }
    let stripped = strip_path_parameters(path);
    let served = match scoped(cache, host, &stripped, mesh) {
        MeshScopedResolution::NotFound => true,
        MeshScopedResolution::Refused => false,
        MeshScopedResolution::Routed(stripped_route) => {
            path_parameter_scoped_route_admitted(&matched, &stripped_route, host)
        }
    };
    (matched.id.clone(), served)
}

#[test]
fn mesh_scoped_reroute_serves_an_opted_in_mesh_route_that_strips_to_itself() {
    let route = mesh_route("__mesh-outbound-default-web-8080", vec!["web"], true);
    let config = test_config(vec![route]);
    let cache = RouterCache::new(&config, 100);

    for path in ["/app/;jsessionid=x", "/app/page;jsessionid=x", "/a;x/b;y/c"] {
        assert_eq!(
            mesh_reroute(&cache, Some("web"), path, outbound(None)),
            ("__mesh-outbound-default-web-8080".to_string(), true),
            "{path} must re-resolve to the same opted-in mesh route"
        );
    }
}

#[test]
fn mesh_scoped_reroute_refuses_a_mesh_route_without_the_opt_in() {
    let route = mesh_route("__mesh-inbound-default-web-8080", vec!["web"], false);
    let config = test_config(vec![route]);
    let cache = RouterCache::new(&config, 100);

    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/app/;jsessionid=x", inbound(None)),
        ("__mesh-inbound-default-web-8080".to_string(), false)
    );
}

#[test]
fn mesh_scoped_reroute_refuses_a_sibling_route_on_the_mesh_hosts() {
    // An operator route on the service's own host, next to the opted-in mesh
    // `/` route: `/admin;x/users` misses `/admin` and reaches the mesh route,
    // whose parameter-stripping backend would execute `/admin/users`.
    let mut admin = test_proxy_with_hosts("admin", "/admin", vec!["web"]);
    admin.namespace = MESH_NAMESPACE.to_string();
    let config = test_config(vec![
        mesh_route("__mesh-outbound-default-web-8080", vec!["web"], true),
        admin,
    ]);
    let cache = RouterCache::new(&config, 100);

    for path in ["/admin;x/users", "/admin;/users", "/admin;x"] {
        assert_eq!(
            mesh_reroute(&cache, Some("web"), path, outbound(None)),
            ("__mesh-outbound-default-web-8080".to_string(), false),
            "{path} must be refused: its stripped path belongs to /admin"
        );
    }
    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/other;x/y", outbound(None)),
        ("__mesh-outbound-default-web-8080".to_string(), true)
    );
}

#[test]
fn mesh_scoped_reroute_selects_the_port_sibling_the_request_selected() {
    // Two HTTP ports of one service: the tiers hold the lowest-port
    // representative, and the captured original destination picks the
    // sibling. A plain re-lookup names the representative, so it used to
    // refuse the 90 sibling's own requests.
    let mut config = test_config(vec![
        mesh_route("__mesh-outbound-default-web-80", vec!["web"], true),
        mesh_route("__mesh-outbound-default-web-90", vec!["web"], true),
    ]);
    config.mesh = mesh_services(&[("web", &[80, 90])]);
    let cache = RouterCache::new(&config, 100);

    for port in [80u16, 90] {
        assert_eq!(
            mesh_reroute(
                &cache,
                Some("web"),
                "/app/;jsessionid=x",
                outbound(Some(port))
            ),
            (format!("__mesh-outbound-default-web-{port}"), true)
        );
    }

    let raw = cache
        .find_proxy(Some("web"), "/app/")
        .expect("representative routes");
    assert_eq!(raw.proxy.id, "__mesh-outbound-default-web-80");
    let MeshScopedResolution::Routed(sibling) =
        scoped(&cache, Some("web"), "/app/", outbound(Some(90)))
    else {
        panic!("the 90 sibling must route");
    };
    assert!(
        !path_parameter_route_admitted(&sibling.route_match().proxy, &raw, Some("web")),
        "the plain lookup cannot tell a port sibling from another route"
    );

    // Without an original destination a multi-port service is ambiguous:
    // the frontend refuses it, and so does the re-resolve.
    assert!(matches!(
        scoped(&cache, Some("web"), "/app/", outbound(None)),
        MeshScopedResolution::Refused
    ));
}

#[test]
fn mesh_scoped_reroute_filters_the_other_direction() {
    // The inbound and outbound capture listeners share one route table. On
    // the outbound listener the local service's inbound route is dropped, so
    // the stripped path of a request to an operator route resolves to no
    // route rather than to the inbound loopback route.
    let mut versioned = opted_in_hosted("versioned", "/api;v=1", vec!["web"]);
    versioned.namespace = MESH_NAMESPACE.to_string();
    let config = test_config(vec![
        mesh_route("__mesh-inbound-default-web-8080", vec!["web"], true),
        versioned,
    ]);
    let cache = RouterCache::new(&config, 100);

    assert!(matches!(
        scoped(&cache, Some("web"), "/api/x", outbound(None)),
        MeshScopedResolution::NotFound
    ));
    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/api;v=1/x", outbound(None)),
        ("versioned".to_string(), true)
    );
    // A non-mesh listener sees no mesh route either.
    assert!(matches!(
        scoped(&cache, Some("web"), "/api/x", MeshRouteScope::default()),
        MeshScopedResolution::NotFound
    ));
}

#[test]
fn mesh_scoped_reroute_admits_a_mesh_ancestor_of_a_literal_parameter_route() {
    // An operator `/api;v=1` on a mesh service's host strips to `/api/...`,
    // which the mesh `/` route owns on the inbound listener. That route is a
    // less specific ancestor on the same host tier, so the request is served
    // once the re-resolve is faithful. The plain decision still refuses it.
    let mut versioned = opted_in_hosted("versioned", "/api;v=1", vec!["web"]);
    versioned.namespace = MESH_NAMESPACE.to_string();
    let config = test_config(vec![
        mesh_route("__mesh-inbound-default-web-8080", vec!["web"], false),
        versioned,
    ]);
    let cache = RouterCache::new(&config, 100);

    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/api;v=1/x", inbound(None)),
        ("versioned".to_string(), true)
    );
    let matched = cache
        .find_proxy(Some("web"), "/api;v=1/x")
        .expect("literal route");
    let raw = cache
        .find_proxy(Some("web"), "/api/x")
        .expect("the mesh route owns the stripped path");
    assert!(!path_parameter_route_admitted(
        &matched.proxy,
        &raw,
        Some("web")
    ));

    // A mesh `/` route never outranks a sibling or descendant: the opted-in
    // mesh route itself stays refused for a path an operator route owns.
    let mut private = test_proxy_with_hosts("private", "/api/private", vec!["web"]);
    private.namespace = MESH_NAMESPACE.to_string();
    let config = test_config(vec![
        mesh_route("__mesh-inbound-default-web-8080", vec!["web"], true),
        private,
    ]);
    let cache = RouterCache::new(&config, 100);
    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/api/private;x/y", inbound(None)),
        ("__mesh-inbound-default-web-8080".to_string(), false)
    );
}

#[test]
fn mesh_scoped_reroute_refuses_an_ambiguous_inbound_port_signal() {
    // A multi-port local service needs a port signal to pick its inbound
    // sibling; the re-resolve applies the same selection.
    let mut config = test_config(vec![
        mesh_route("__mesh-inbound-default-web-80", vec!["web"], true),
        mesh_route("__mesh-inbound-default-web-90", vec!["web"], true),
    ]);
    config.mesh = mesh_services(&[("web", &[80, 90])]);
    let cache = RouterCache::new(&config, 100);

    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/app/;jsessionid=x", inbound(Some(90))),
        ("__mesh-inbound-default-web-90".to_string(), true)
    );
    assert!(matches!(
        scoped(&cache, Some("web"), "/app/", inbound(None)),
        MeshScopedResolution::Refused
    ));
}

#[test]
fn mesh_scoped_reroute_checks_the_dedicated_ingress_bind_port() {
    // A dedicated Sidecar ingress bind route owns its own OS listener. The
    // re-resolve repeats the frontend's bind-port check: the route serves only
    // requests accepted on the port it declares.
    let mut bind = mesh_route("__mesh-ingress-bind:default-web-16379", vec!["web"], true);
    bind.listen_port = Some(16379);
    // A bind-family route that declares no listener port matches on every
    // frontend port, and the bind-port check refuses it (the frontend answers
    // 502).
    let unbound = mesh_route("__mesh-ingress-bind:default-api-16380", vec!["api"], true);
    let config = test_config(vec![bind, unbound]);
    let cache = RouterCache::new(&config, 100);

    let MeshScopedResolution::Routed(route) =
        scoped_on_port(&cache, Some("web"), "/app/", Some(16379), inbound(None))
    else {
        panic!("the bind route serves its own listener");
    };
    assert_eq!(
        route.route_match().proxy.id,
        "__mesh-ingress-bind:default-web-16379"
    );
    // The router scopes the bind route to its own listener, so on another
    // frontend port the stripped path routes nowhere.
    assert!(matches!(
        scoped_on_port(&cache, Some("web"), "/app/", Some(15006), inbound(None)),
        MeshScopedResolution::NotFound
    ));
    assert!(matches!(
        scoped_on_port(&cache, Some("api"), "/app/", Some(15006), inbound(None)),
        MeshScopedResolution::Refused
    ));
    assert!(matches!(
        scoped_on_port(&cache, Some("api"), "/app/", None, inbound(None)),
        MeshScopedResolution::Refused
    ));
}

#[test]
fn mesh_scoped_reroute_from_the_http3_frontend_filters_every_mesh_route() {
    // The HTTP/3 frontend is never a mesh capture listener. It replays a `;`
    // request with no direction and no port signals, so the stripped lookup
    // drops every direction-scoped mesh route, as the request's own lookup
    // does, and still refuses a stripped path owned by another route.
    let mut versioned = opted_in_hosted("versioned", "/api;v=1", vec!["web"]);
    versioned.namespace = MESH_NAMESPACE.to_string();
    let config = test_config(vec![
        mesh_route("__mesh-inbound-default-web-8080", vec!["web"], true),
        mesh_route("__mesh-outbound-default-web-8080", vec!["web"], true),
        versioned,
        opted_in_hosted("catch-all", "/", vec!["h3.test"]),
        test_proxy_with_hosts("admin", "/admin", vec!["h3.test"]),
    ]);
    let cache = RouterCache::new(&config, 100);
    let h3 = MeshRouteScope::default();

    assert!(matches!(
        scoped(&cache, Some("web"), "/app/", h3),
        MeshScopedResolution::NotFound
    ));
    assert_eq!(
        mesh_reroute(&cache, Some("web"), "/api;v=1/x", h3),
        ("versioned".to_string(), true),
        "the stripped /api/x reaches no mesh route on HTTP/3"
    );
    assert_eq!(
        mesh_reroute(&cache, Some("h3.test"), "/admin;x/users", h3),
        ("catch-all".to_string(), false),
        "the stripped /admin/users belongs to /admin"
    );
}

#[test]
fn direct_pod_ip_routes_skip_the_stripped_lookup_only_after_the_direct_decision() {
    // The direct Pod-IP HTTP egress decision reads only the captured original
    // destination, never the path, so a `;` request it routed needs no
    // stripped re-lookup. Both halves are required: the frontend took that
    // decision, and the matched proxy is a direct Pod-IP route.
    let bywl = mesh_route(
        "__mesh-outbound-http-bywl-default-web-8080-10-0-0-1",
        vec!["bywl-default-web-8080-10-0-0-1.mesh.internal"],
        true,
    );
    let host_routed = mesh_route("__mesh-outbound-default-web-8080", vec!["web"], true);

    assert!(path_parameter_direct_workload_route_admitted(&bywl, true));
    assert!(
        !path_parameter_direct_workload_route_admitted(&bywl, false),
        "a direct Pod-IP route reached by host routing is re-resolved"
    );
    assert!(
        !path_parameter_direct_workload_route_admitted(&host_routed, true),
        "only a direct Pod-IP route may skip the re-lookup"
    );
}

#[test]
fn host_route_rank_orders_host_tiers() {
    let hosts = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();

    assert_eq!(
        host_route_rank(&[], Some("api.test")),
        Some(HostRouteRank::CatchAll)
    );
    assert_eq!(host_route_rank(&[], None), Some(HostRouteRank::CatchAll));
    assert_eq!(
        host_route_rank(&hosts(&["api.test"]), Some("api.test")),
        Some(HostRouteRank::Exact)
    );
    assert_eq!(
        host_route_rank(&hosts(&["*.test", "*.a.test"]), Some("x.a.test")),
        Some(HostRouteRank::Wildcard { pattern_len: 8 })
    );
    assert_eq!(
        host_route_rank(&hosts(&["*.test", "x.a.test"]), Some("x.a.test")),
        Some(HostRouteRank::Exact)
    );
    assert_eq!(
        host_route_rank(&hosts(&["api.test"]), Some("other.test")),
        None
    );
    assert_eq!(
        host_route_rank(&hosts(&["*.a.test"]), Some("a.test")),
        None,
        "a wildcard does not match its base domain"
    );
    assert_eq!(host_route_rank(&hosts(&["api.test"]), None), None);

    let broad = HostRouteRank::Wildcard { pattern_len: 6 };
    let narrow = HostRouteRank::Wildcard { pattern_len: 8 };
    assert!(HostRouteRank::CatchAll < broad);
    assert!(broad < narrow);
    assert!(narrow < HostRouteRank::Exact);
}

// ── Sidecar ingress[] listener port vs. Service port (issue #7813) ─────────

const SRVA_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/srva";

fn srva_workload(spiffe: &str, service_name: &str, http_port: u16) -> serde_json::Value {
    serde_json::json!({
        "spiffe_id": spiffe,
        "service_name": service_name,
        "namespace": MESH_NAMESPACE,
        "trust_domain": "cluster.local",
        "service_account": "srva",
        "addresses": ["10.0.0.7"],
        "ports": [{"port": http_port, "protocol": "http", "name": "http"}],
        "selector": {"labels": {"app": service_name}, "namespace": MESH_NAMESPACE}
    })
}

/// A Sidecar-ingress route table for local service `srva` in `default`:
/// one HTTP `ingress[]` listener per `(listener_port, endpoint_port)`, and a
/// mesh block holding `srva` with `service_ports` (JSON `ServicePort`s) and
/// `workloads`. The listener aliases are computed the way mesh preparation
/// computes them, for the local identity [`SRVA_SPIFFE`].
fn sidecar_ingress_cache_with(
    service_ports: serde_json::Value,
    workloads: serde_json::Value,
    listeners: &[(u16, u16)],
) -> RouterCache {
    use ferrum_edge::modes::mesh::config::ResolvedIngressListener;

    let mut mesh: MeshConfig = serde_json::from_value(serde_json::json!({
        "workloads": workloads,
        "services": [{
            "name": "srva",
            "namespace": MESH_NAMESPACE,
            "ports": service_ports,
            "workloads": [{"spiffe_id": SRVA_SPIFFE}]
        }]
    }))
    .expect("mesh fixture deserializes");
    mesh.local_ingress_listeners = listeners
        .iter()
        .map(|(port, endpoint_port)| ResolvedIngressListener {
            port: *port,
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: *endpoint_port,
            protocol: AppProtocol::Http,
            endpoint_unix_path: None,
            endpoint_unix_h2c: false,
            owner_namespace: MESH_NAMESPACE.to_string(),
            owner_service: "srva".to_string(),
            bind: None,
        })
        .collect();
    mesh.declared_ingress_http_ports = listeners.len();
    mesh.local_ingress_authority_aliases = mesh
        .local_ingress_listeners
        .iter()
        .map(|listener| {
            (
                listener.port,
                ferrum_edge::_test_support::mesh_ingress_listener_service_port_aliases_for_test(
                    &mesh.services,
                    &mesh.workloads,
                    Some(SRVA_SPIFFE),
                    listener,
                ),
            )
        })
        .collect();
    let proxies = listeners
        .iter()
        .map(|(port, endpoint_port)| {
            let mut proxy = mesh_route(
                &format!("__mesh-ingress-{MESH_NAMESPACE}-srva-{port}"),
                vec!["srva"],
                false,
            );
            proxy.backend_host = "127.0.0.1".to_string();
            proxy.backend_port = *endpoint_port;
            proxy
        })
        .collect();
    let config = GatewayConfig {
        proxies,
        mesh: Some(Box::new(mesh)),
        ..GatewayConfig::default()
    };
    RouterCache::new(&config, 100)
}

/// [`sidecar_ingress_cache_with`] with one local `srva` workload whose
/// container port `http` is 8080.
fn sidecar_ingress_config(
    service_ports: serde_json::Value,
    listeners: &[(u16, u16)],
) -> RouterCache {
    sidecar_ingress_cache_with(
        service_ports,
        serde_json::json!([srva_workload(SRVA_SPIFFE, "srva", 8080)]),
        listeners,
    )
}

fn inbound_signals(orig_dst_port: Option<u16>, authority_port: Option<u16>) -> MeshRouteScope {
    MeshRouteScope {
        direction: Some(MeshTrafficDirection::Inbound),
        orig_dst_port,
        authority_port,
    }
}

fn routed_ingress_id(
    cache: &RouterCache,
    orig_dst_port: Option<u16>,
    authority_port: Option<u16>,
) -> Option<String> {
    match scoped(
        cache,
        Some("srva"),
        "/x",
        inbound_signals(orig_dst_port, authority_port),
    ) {
        MeshScopedResolution::Routed(route) => Some(route.route_match().proxy.id.clone()),
        MeshScopedResolution::NotFound | MeshScopedResolution::Refused => None,
    }
}

#[test]
fn sidecar_ingress_listener_accepts_the_service_port_that_targets_it() {
    // Service srva 80 -> 8080, Istio-style `ingress.port: 8080`. A plaintext
    // caller through the Service arrives with orig-dst 8080; a mesh caller
    // dials the pod directly and names the Service port (`Host: srva:80`).
    // Both must reach the one listener.
    let cache = sidecar_ingress_config(
        serde_json::json!([{"port": 80, "protocol": "http", "name": "http", "target_port": 8080}]),
        &[(8080, 18080)],
    );
    let listener = Some("__mesh-ingress-default-srva-8080".to_string());
    assert_eq!(
        routed_ingress_id(&cache, Some(8080), None),
        listener,
        "plaintext via Service"
    );
    assert_eq!(
        routed_ingress_id(&cache, None, Some(80)),
        listener,
        "mesh Host srva:80"
    );
    assert_eq!(
        routed_ingress_id(&cache, None, Some(8080)),
        listener,
        "mesh Host srva:8080"
    );
    assert_eq!(
        routed_ingress_id(&cache, None, None),
        listener,
        "mesh bare Host"
    );

    // Neither signal may name an unrelated port, and the orig-dst stays the
    // listener (container) port: the Service port is never a dialed pod port.
    assert_eq!(routed_ingress_id(&cache, None, Some(81)), None);
    assert_eq!(routed_ingress_id(&cache, Some(80), None), None);
    assert_eq!(routed_ingress_id(&cache, Some(18080), None), None);
}

#[test]
fn sidecar_ingress_listener_resolves_a_named_target_port() {
    // Service 8000 -> targetPort "http", which the local workload declares as
    // container port 8080.
    let cache = sidecar_ingress_config(
        serde_json::json!([{"port": 8000, "protocol": "http", "name": "web", "target_port": "http"}]),
        &[(8080, 18080)],
    );
    let listener = Some("__mesh-ingress-default-srva-8080".to_string());
    assert_eq!(routed_ingress_id(&cache, None, Some(8000)), listener);
    assert_eq!(routed_ingress_id(&cache, Some(8080), None), listener);
    assert_eq!(routed_ingress_id(&cache, None, Some(8001)), None);
}

#[test]
fn sidecar_ingress_named_target_port_reads_only_the_local_workload() {
    // Another Service's workload sharing the service account, and another
    // identity attached to `srva`, both resolve `http` to 9090. Neither is the
    // local workload of `srva`, so the alias still resolves to 8080.
    let cache = sidecar_ingress_cache_with(
        serde_json::json!([{"port": 8000, "protocol": "http", "name": "web", "target_port": "http"}]),
        serde_json::json!([
            srva_workload(SRVA_SPIFFE, "srva", 8080),
            srva_workload(SRVA_SPIFFE, "other", 9090),
            srva_workload("spiffe://cluster.local/ns/default/sa/peer", "srva", 9090)
        ]),
        &[(8080, 18080)],
    );
    assert_eq!(
        routed_ingress_id(&cache, None, Some(8000)),
        Some("__mesh-ingress-default-srva-8080".to_string())
    );
}

#[test]
fn sidecar_ingress_listener_does_not_alias_a_service_port_without_target_port() {
    // An absent targetPort forwards to the Service port itself (80), not to
    // the 8080 listener, so `Host: srva:80` stays refused.
    let cache = sidecar_ingress_config(
        serde_json::json!([{"port": 80, "protocol": "http", "name": "http"}]),
        &[(8080, 18080)],
    );
    assert_eq!(routed_ingress_id(&cache, None, Some(80)), None);
    assert_eq!(
        routed_ingress_id(&cache, None, Some(8080)),
        Some("__mesh-ingress-default-srva-8080".to_string())
    );
}

#[test]
fn sidecar_ingress_listener_ignores_a_non_http_service_port() {
    // A UDP Service port that targets the HTTP listener's container port is
    // not an HTTP authority for it.
    let cache = sidecar_ingress_config(
        serde_json::json!([{"port": 80, "protocol": "udp", "name": "dns", "target_port": 8080}]),
        &[(8080, 18080)],
    );
    assert_eq!(routed_ingress_id(&cache, None, Some(80)), None);
}

#[test]
fn sidecar_ingress_multi_listener_maps_each_service_port_to_its_listener() {
    // Two listeners. Service 80 -> 8080 and 90 -> 9090 select their own
    // listener; a Service port whose number equals another listener's port
    // (9090 -> 8080) never overrides that listener's exact match.
    let cache = sidecar_ingress_config(
        serde_json::json!([
            {"port": 80, "protocol": "http", "name": "a", "target_port": 8080},
            {"port": 90, "protocol": "http", "name": "b", "target_port": 9090},
            {"port": 9090, "protocol": "http", "name": "c", "target_port": 8080}
        ]),
        &[(8080, 18080), (9090, 19090)],
    );
    let l8080 = Some("__mesh-ingress-default-srva-8080".to_string());
    let l9090 = Some("__mesh-ingress-default-srva-9090".to_string());
    assert_eq!(routed_ingress_id(&cache, None, Some(80)), l8080);
    assert_eq!(routed_ingress_id(&cache, None, Some(90)), l9090);
    assert_eq!(routed_ingress_id(&cache, None, Some(9090)), l9090);
    assert_eq!(routed_ingress_id(&cache, Some(8080), Some(90)), l8080);
    assert_eq!(routed_ingress_id(&cache, None, Some(91)), None);
    assert_eq!(routed_ingress_id(&cache, None, None), None);
}

// ============================================================
// Indexed host and path lookup against a linear reference
// (issues #8282 and #8283)
// ============================================================

/// A small deterministic generator (xorshift64), so a failure reproduces.
struct Generator(u64);

impl Generator {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn labels(&mut self, alphabet: &[&str], max: usize) -> String {
        let count = 1 + self.below(max);
        let labels: Vec<&str> = (0..count).map(|_| self.pick(alphabet)).collect();
        labels.join(".")
    }

    fn path(&mut self, alphabet: &[&str], max_segments: usize) -> String {
        let mut path = String::new();
        for _ in 0..self.below(max_segments + 1) {
            path.push('/');
            path.push_str(self.pick(alphabet));
        }
        if path.is_empty() || self.one_in(4) {
            path.push('/');
        }
        path
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReferenceTier {
    ExactHost,
    WildcardHost,
    CatchAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReferenceKind {
    ExactPath,
    Prefix,
    Regex,
    HostOnly,
}

/// The only regex route the generator emits: `/a/` followed by anything.
const REFERENCE_REGEX: &str = "~/a/.*";

/// Port selection with at least two listener ports in the table, so the
/// single-listener remap is off: the exact port wins, then a port-agnostic
/// route, and config order breaks ties.
fn reference_port_pick<'a>(candidates: &[&'a Proxy], port: u16) -> Option<&'a Proxy> {
    candidates
        .iter()
        .find(|proxy| proxy.listen_port == Some(port))
        .or_else(|| candidates.iter().find(|proxy| proxy.listen_port.is_none()))
        .copied()
}

/// Match one path kind among the proxies that share one host key.
fn reference_kind_match<'a>(
    kind: ReferenceKind,
    members: &[&'a Proxy],
    path: &str,
    port: u16,
) -> Option<(&'a Proxy, usize)> {
    let without_query = path.split('?').next().unwrap_or_default();
    match kind {
        ReferenceKind::ExactPath => {
            let candidates: Vec<&Proxy> = members
                .iter()
                .filter(|proxy| {
                    proxy
                        .listen_path
                        .as_deref()
                        .and_then(|p| p.strip_prefix('='))
                        == Some(without_query)
                })
                .copied()
                .collect();
            reference_port_pick(&candidates, port).map(|proxy| (proxy, without_query.len()))
        }
        ReferenceKind::Prefix => {
            let mut prefixes: Vec<&str> = members
                .iter()
                .filter_map(|proxy| proxy.listen_path.as_deref())
                .filter(|prefix| !prefix.starts_with(['=', '~']))
                .filter(|prefix| {
                    without_query.strip_prefix(prefix).is_some_and(|rest| {
                        rest.is_empty() || prefix.ends_with('/') || rest.starts_with('/')
                    })
                })
                .collect();
            prefixes.sort_by_key(|prefix| std::cmp::Reverse(prefix.len()));
            prefixes.dedup();
            prefixes.into_iter().find_map(|prefix| {
                let candidates: Vec<&Proxy> = members
                    .iter()
                    .filter(|proxy| proxy.listen_path.as_deref() == Some(prefix))
                    .copied()
                    .collect();
                reference_port_pick(&candidates, port).map(|proxy| (proxy, prefix.len()))
            })
        }
        ReferenceKind::Regex => {
            if !path.starts_with("/a/") {
                return None;
            }
            let candidates: Vec<&Proxy> = members
                .iter()
                .filter(|proxy| proxy.listen_path.as_deref() == Some(REFERENCE_REGEX))
                .copied()
                .collect();
            reference_port_pick(&candidates, port).map(|proxy| (proxy, path.len()))
        }
        ReferenceKind::HostOnly => {
            let candidates: Vec<&Proxy> = members
                .iter()
                .filter(|proxy| proxy.listen_path.is_none())
                .copied()
                .collect();
            reference_port_pick(&candidates, port).map(|proxy| (proxy, 0))
        }
    }
}

/// The documented route order as plain linear scans over the proxy list.
fn reference_lookup<'a>(
    proxies: &'a [Proxy],
    host: Option<&str>,
    path: &str,
    port: u16,
) -> Option<(ReferenceTier, ReferenceKind, &'a Proxy, usize)> {
    let with_host = |wanted: &str| -> Vec<&'a Proxy> {
        proxies
            .iter()
            .filter(|proxy| proxy.hosts.iter().any(|host| host == wanted))
            .collect()
    };
    let mut tiers: Vec<(ReferenceTier, Vec<Vec<&'a Proxy>>)> = Vec::new();
    if let Some(host) = host {
        if !host.starts_with("*.") {
            tiers.push((ReferenceTier::ExactHost, vec![with_host(host)]));
        }
        let mut patterns: Vec<&str> = proxies
            .iter()
            .flat_map(|proxy| proxy.hosts.iter().map(String::as_str))
            .filter(|pattern| pattern.starts_with("*.") && wildcard_matches(pattern, host))
            .collect();
        patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
        patterns.dedup();
        tiers.push((
            ReferenceTier::WildcardHost,
            patterns.into_iter().map(with_host).collect(),
        ));
    }
    tiers.push((
        ReferenceTier::CatchAll,
        vec![proxies.iter().filter(|p| p.hosts.is_empty()).collect()],
    ));

    for (tier, groups) in &tiers {
        for kind in [
            ReferenceKind::ExactPath,
            ReferenceKind::Prefix,
            ReferenceKind::Regex,
            ReferenceKind::HostOnly,
        ] {
            for members in groups {
                if let Some((proxy, matched)) = reference_kind_match(kind, members, path, port) {
                    return Some((*tier, kind, proxy, matched));
                }
            }
        }
    }
    None
}

/// `dense` adds a prefix route of every length from 2 to 21 bytes to the
/// catch-all tier and to one wildcard host, so that paths with few segments have
/// fewer boundaries than the table has prefix lengths.
fn generated_proxies(generator: &mut Generator, dense: bool) -> Vec<Proxy> {
    // Two listener ports are always declared, on a host no lookup asks for.
    let mut proxies: Vec<Proxy> = [9001, 9002]
        .into_iter()
        .map(|port| {
            let mut proxy =
                test_proxy_with_hosts(&format!("port-{port}"), "/", vec!["ports.invalid"]);
            proxy.listen_port = Some(port);
            proxy
        })
        .collect();
    for index in 0..24 {
        let mut hosts: Vec<String> = Vec::new();
        for _ in 0..generator.below(3) {
            let name = generator.labels(&["a", "b", "com", "com", "b-1"], 3);
            let host = if generator.one_in(3) {
                name
            } else {
                format!("*.{name}")
            };
            // Only hosts that a configuration can hold. An empty one would also
            // share its cache key with a request that has no host.
            assert_eq!(validate_host_entry(&host), Ok(()));
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        let path = generator.path(&["a", "b", "ab", "é", "%41", ""], 3);
        let listen_path = match generator.below(8) {
            0 if !hosts.is_empty() => None,
            1 => Some(REFERENCE_REGEX.to_string()),
            2 | 3 => Some(format!("={path}")),
            _ => Some(path),
        };
        let mut proxy = test_proxy(&format!("proxy-{index}"), "/");
        proxy.hosts = hosts;
        proxy.listen_path = listen_path;
        proxy.listen_port = match generator.below(5) {
            0 => Some(9001),
            1 => Some(9002),
            _ => None,
        };
        proxies.push(proxy);
    }
    if dense {
        for length in 1..=20 {
            let path = format!("/{}", "a".repeat(length));
            proxies.push(test_proxy(&format!("dense-{length}"), &path));
            proxies.push(test_proxy_with_hosts(
                &format!("dense-com-{length}"),
                &path,
                vec!["*.com"],
            ));
        }
    }
    proxies
}

/// The indexed lookup must select the same proxy, and report the same matched
/// length, as linear scans in the documented order. The inputs include nested
/// and absent suffixes, bare apexes, trailing and doubled dots, mixed case,
/// multi-byte names and paths, encoded separators, empty segments, queries,
/// paths with no leading slash, and listener ports that refuse a candidate.
/// Every second table is dense in prefix lengths, so both ways to enumerate the
/// candidate lengths run.
#[test]
fn indexed_lookup_agrees_with_a_linear_reference() {
    let mut generator = Generator(0x9E37_79B9_7F4A_7C15);
    let mut winners = std::collections::BTreeSet::new();
    let mut misses = 0usize;

    for round in 0..60 {
        let proxies = generated_proxies(&mut generator, round % 2 == 1);
        let cache = RouterCache::new(&test_config(proxies.clone()), 10_000);

        for _ in 0..400 {
            let host = (!generator.one_in(12))
                .then(|| generator.labels(&["a", "b", "com", "com", "b-1", "é", "A", "*", ""], 4));
            let mut path = generator.path(
                &[
                    "a",
                    "b",
                    "ab",
                    "é",
                    "éa",
                    "%41",
                    "a%2Fb",
                    "",
                    "aaaaaaaaaaaa",
                ],
                5,
            );
            if generator.one_in(10) {
                path.remove(0);
            }
            if generator.one_in(6) {
                path.push_str("?next=/a/b");
            }
            let port = [9001, 9002, 9003][generator.below(3)];

            let folded = path.replace("%2F", "/");
            let expected = reference_lookup(&proxies, host.as_deref(), &folded, port);
            match &expected {
                Some((tier, kind, _, _)) => {
                    winners.insert((*tier, *kind));
                }
                None => misses += 1,
            }
            let expected = expected.map(|(_, _, proxy, matched)| (proxy.id.clone(), matched));

            // The first lookup searches the table unless an equal request came
            // before it; the second one reads the cached result.
            for attempt in ["first", "repeated"] {
                let found = cache
                    .find_proxy_on_frontend(host.as_deref(), &path, Some(port), false)
                    .map(|found| (found.proxy.id.clone(), found.matched_prefix_len));
                assert_eq!(
                    found, expected,
                    "round {round}, {attempt} lookup: host {host:?}, path {path:?}, port {port}"
                );
            }
        }
    }

    // Guard against a generator that stops reaching part of the lookup. The
    // catch-all tier has no host-only routes, so 11 combinations exist.
    assert_eq!(winners.len(), 11, "reached only {winners:?}");
    assert!(misses > 0, "no lookup missed");
}

#[test]
fn wildcard_index_keeps_the_host_match_rules() {
    let config = test_config(vec![test_proxy_with_hosts(
        "wildcard",
        "/",
        vec!["*.example.com"],
    )]);
    let cache = RouterCache::new(&config, 100);

    for (host, matches) in [
        ("a.example.com", true),
        ("a.b.example.com", true),
        ("é.example.com", true),
        ("..example.com", true),
        ("example.com", false),
        (".example.com", false),
        ("badexample.com", false),
        ("a.example.com.", false),
        ("a.Example.com", false),
        ("a.example.org", false),
        ("com", false),
        ("", false),
    ] {
        assert_eq!(wildcard_matches("*.example.com", host), matches, "{host:?}");
        assert_eq!(
            cache.find_proxy(Some(host), "/").is_some(),
            matches,
            "{host:?}"
        );
    }
}

#[test]
fn nested_wildcards_fall_through_when_the_specific_one_has_no_route() {
    let mut scoped = test_proxy_with_hosts("scoped", "/shared", vec!["*.b.example.com"]);
    scoped.listen_port = Some(9001);
    let mut other_port = test_proxy_with_hosts("other-port", "/", vec!["ports.invalid"]);
    other_port.listen_port = Some(9002);
    let config = test_config(vec![
        test_proxy_with_hosts("broad", "/", vec!["*.example.com"]),
        test_proxy_with_hosts("middle", "/orders", vec!["*.b.example.com"]),
        test_proxy_with_hosts("specific", "/users", vec!["*.a.b.example.com"]),
        scoped,
        other_port,
    ]);
    let cache = RouterCache::new(&config, 100);
    let host = Some("x.a.b.example.com");
    let id = |path: &str, port: u16| {
        cache
            .find_proxy_on_frontend(host, path, Some(port), false)
            .map(|found| found.proxy.id.clone())
    };

    assert_eq!(id("/users/1", 9001).as_deref(), Some("specific"));
    assert_eq!(id("/orders/1", 9001).as_deref(), Some("middle"));
    assert_eq!(id("/other", 9001).as_deref(), Some("broad"));
    assert_eq!(id("/shared", 9001).as_deref(), Some("scoped"));
    // The more specific pattern has the path, but only on another listener.
    assert_eq!(id("/shared", 9002).as_deref(), Some("broad"));
}

#[test]
fn every_wildcard_of_a_large_table_stays_reachable() {
    let proxies: Vec<Proxy> = (0..2_000)
        .map(|index| {
            let pattern = format!("*.tenant-{index}.example.com");
            test_proxy_with_hosts(&format!("tenant-{index}"), "/", vec![pattern.as_str()])
        })
        .collect();
    let cache = RouterCache::new(&test_config(proxies), 10_000);
    assert_eq!(cache.route_count(), 2_000);

    for index in 0..2_000 {
        let found = cache.find_proxy(Some(&format!("api.tenant-{index}.example.com")), "/items");
        assert_eq!(
            found.map(|found| found.proxy.id.clone()),
            Some(format!("tenant-{index}"))
        );
    }
    let absent = cache.find_proxy(Some("api.tenant-2000.example.com"), "/items");
    assert!(absent.is_none());
}

#[test]
fn prefix_lengths_match_only_at_segment_boundaries() {
    let config = test_config(vec![
        test_proxy("root", "/"),
        test_proxy("api", "/api"),
        test_proxy("slash", "/api/v1/"),
        test_proxy("accent", "/é"),
        test_proxy("encoded", "/caf%C3%A9"),
    ]);
    let cache = RouterCache::new(&config, 100);

    for (path, id, matched) in [
        ("/", "root", 1),
        ("/api", "api", 4),
        ("/api/", "api", 4),
        ("/api//v1", "api", 4),
        ("/apis", "root", 1),
        ("/api/v1", "api", 4),
        ("/api/v1/", "slash", 8),
        ("/api/v1/users", "slash", 8),
        ("/api/v12", "api", 4),
        ("/api%2Fv1%2Fusers", "slash", 8),
        ("/api?next=/api/v1/", "api", 4),
        ("/é", "accent", 3),
        ("/é/x", "accent", 3),
        // A configured length falls inside a multi-byte character here.
        ("/aé/x", "root", 1),
        ("/日本語/x", "root", 1),
        ("/caf%C3%A9/menu", "encoded", 10),
        ("/caf%C3%A9s", "root", 1),
    ] {
        let found = cache.find_proxy(None, path).expect(path);
        assert_eq!(
            (found.proxy.id.as_str(), found.matched_prefix_len),
            (id, matched),
            "{path}"
        );
    }
    // The root route needs a leading slash.
    assert!(cache.find_proxy(None, "api").is_none());
    assert!(cache.find_proxy(None, "").is_none());
}

#[test]
fn deep_path_reaches_a_short_prefix_past_a_refused_longer_one() {
    let mut scoped = test_proxy("scoped", "/a/a/a");
    scoped.listen_port = Some(9001);
    let mut other_port = test_proxy_with_hosts("other-port", "/", vec!["ports.invalid"]);
    other_port.listen_port = Some(9002);
    let config = test_config(vec![test_proxy("root", "/"), scoped, other_port]);
    let cache = RouterCache::new(&config, 100);
    let path = "/a".repeat(512);
    let id = |port: u16| {
        cache
            .find_proxy_on_frontend(None, &path, Some(port), false)
            .map(|found| found.proxy.id.clone())
    };

    assert_eq!(id(9001).as_deref(), Some("scoped"));
    assert_eq!(id(9002).as_deref(), Some("root"));
}

#[test]
fn dense_prefix_lengths_keep_the_longest_segment_match() {
    // 40 distinct lengths, more than any path below has segment boundaries.
    let mut proxies: Vec<Proxy> = (1..=40)
        .map(|length| test_proxy(&format!("x{length}"), &format!("/{}", "x".repeat(length))))
        .collect();
    proxies.push(test_proxy("root", "/"));
    proxies.push(test_proxy("slash", "/x/y/"));
    proxies.push(test_proxy("accent", "/é"));
    let mut scoped = test_proxy("scoped", "/xx/y");
    scoped.listen_port = Some(9001);
    proxies.push(scoped);
    let mut other_port = test_proxy_with_hosts("other-port", "/", vec!["ports.invalid"]);
    other_port.listen_port = Some(9002);
    proxies.push(other_port);
    let cache = RouterCache::new(&test_config(proxies), 100);

    let tail = "z".repeat(60);
    for (path, port, id, matched) in [
        (format!("/x/y/{tail}"), 9001, "slash", 5),
        (format!("/x/y//{tail}"), 9001, "slash", 5),
        (format!("/x//{tail}/"), 9001, "x1", 2),
        (format!("/xx/y/{tail}"), 9001, "scoped", 5),
        (format!("/xx/y/{tail}"), 9002, "x2", 3),
        (format!("/é/{tail}"), 9001, "accent", 3),
        (format!("/{tail}"), 9001, "root", 1),
        (format!("//{tail}"), 9001, "root", 1),
        (format!("/{}", "x".repeat(40)), 9001, "x40", 41),
        (format!("/{}", "x".repeat(41)), 9001, "root", 1),
        ("/x".to_string(), 9001, "x1", 2),
    ] {
        let found = cache
            .find_proxy_on_frontend(None, &path, Some(port), false)
            .expect(&path);
        assert_eq!(
            (found.proxy.id.as_str(), found.matched_prefix_len),
            (id, matched),
            "{path} on {port}"
        );
    }
    let rootless = cache.find_proxy_on_frontend(None, &tail, Some(9001), false);
    assert!(rootless.is_none());
}

/// Every configured pattern is admitted on its own, but all patterns of one
/// host are also compiled into a combined set with its own size limit. When
/// that set does not fit, lookups scan the routes one by one, and must resolve
/// exactly as the set does: earlier patterns win, and listener scope only ranks
/// siblings that share a pattern.
#[test]
fn regex_routes_keep_precedence_when_the_combined_set_is_too_large() {
    use ferrum_edge::config::config_pattern;

    let on_host = |mut proxy: Proxy, port: Option<u16>| {
        proxy.hosts = vec!["app.example.com".into()];
        proxy.listen_port = port;
        proxy
    };
    let admin = r"^/items/(?P<id>[^/]+)/admin$";
    let bulk: Vec<String> = (0..16)
        .map(|i| format!("^/bulk{i}/[a-z]{{1,12000}}$"))
        .collect();
    assert!(
        bulk.iter().all(|p| config_pattern::compile(p).is_ok()),
        "each pattern must be admissible on its own"
    );
    assert!(
        config_pattern::compile_set(&bulk).is_err(),
        "the combined set must exceed its size limit for this test to mean anything"
    );

    // A second plaintext listener disables the single-listener remap.
    let mut other_listener = test_proxy("other-listener", "/other");
    other_listener.hosts = vec!["other.example.com".into()];
    other_listener.listen_port = Some(9003);

    let mut proxies = vec![
        on_host(test_regex_proxy("admin-fallback", admin), None),
        on_host(test_regex_proxy("admin-scoped", admin), Some(9001)),
    ];
    proxies.extend(
        bulk.iter()
            .enumerate()
            .map(|(i, pattern)| on_host(test_regex_proxy(&format!("bulk{i}"), pattern), None)),
    );
    // Later, broader, and scoped to the exact listener.
    proxies.push(on_host(
        test_regex_proxy("broad-scoped", "^/items/.*$"),
        Some(9001),
    ));
    proxies.push(other_listener);

    let cache = RouterCache::new(&test_config(proxies), 100);
    let lookup = |path: &str, port: u16| {
        cache
            .find_proxy_on_frontend(Some("app.example.com"), path, Some(port), false)
            .map(|matched| (matched.proxy.id.clone(), matched.path_params))
    };
    let id_param = vec![("id".to_string(), "42".to_string())];

    assert_eq!(
        lookup("/items/42/admin", 9001),
        Some(("admin-scoped".to_string(), id_param.clone())),
        "the listener-scoped sibling beats its port-agnostic twin"
    );
    assert_eq!(
        lookup("/items/42/admin", 9002),
        Some(("admin-fallback".to_string(), id_param)),
        "elsewhere the port-agnostic route serves"
    );
    assert_eq!(
        lookup("/bulk15/abc", 9001),
        Some(("bulk15".to_string(), vec![])),
        "a route late in the list must stay reachable"
    );
    assert_eq!(
        lookup("/items/42", 9001),
        Some(("broad-scoped".to_string(), vec![]))
    );
    assert_eq!(lookup("/items/42", 9002), None);
}

/// A listener-scoped pattern must not shadow an earlier, different pattern even
/// though it outranks it on listener scope.
#[test]
fn scoped_broad_regex_does_not_shadow_an_earlier_pattern_in_the_linear_scan() {
    use ferrum_edge::config::config_pattern;

    let bulk: Vec<String> = (0..16)
        .map(|i| format!("^/bulk{i}/[a-z]{{1,12000}}$"))
        .collect();
    assert!(config_pattern::compile_set(&bulk).is_err());

    let mut proxies = vec![test_regex_proxy("admin", "^/items/[^/]+/admin$")];
    proxies.extend(
        bulk.iter()
            .enumerate()
            .map(|(i, pattern)| test_regex_proxy(&format!("bulk{i}"), pattern)),
    );
    let mut broad = test_regex_proxy("broad-scoped", "^/items/.*$");
    broad.listen_port = Some(9001);
    proxies.push(broad);
    let mut other_listener = test_proxy("other-listener", "/other");
    other_listener.listen_port = Some(9003);
    proxies.push(other_listener);

    let cache = RouterCache::new(&test_config(proxies), 100);
    let matched = cache
        .find_proxy_on_frontend(
            Some("app.example.com"),
            "/items/42/admin",
            Some(9001),
            false,
        )
        .expect("route");
    assert_eq!(matched.proxy.id, "admin");
}
