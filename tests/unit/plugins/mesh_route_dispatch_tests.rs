//! Tests for `RequestContext::apply_route_overrides` and the `effective_*`
//! helpers — the plumbing that lets `mesh_route_dispatch` rewrite the
//! routing decision per request without mutating the matched `Proxy` in
//! shared `ArcSwap` state.

use std::collections::HashMap;
use std::sync::Arc;

use ferrum_edge::config::types::{
    BackendTlsConfig, GatewayConfig, PluginConfig, PluginScope, Proxy, ResolvedPortOverride,
    RetryConfig, Upstream, UpstreamPortOverride,
};
use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatch;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;

fn test_proxy() -> Arc<Proxy> {
    let p: Proxy = serde_json::from_value(serde_json::json!({
        "backend_host": "stable.svc",
        "backend_port": 8080,
    }))
    .expect("minimal proxy should deserialize");
    Arc::new(p)
}

fn upstream_proxy() -> Arc<Proxy> {
    let p: Proxy = serde_json::from_value(serde_json::json!({
        "backend_host": "",
        "backend_port": 0,
        "upstream_id": "stable",
    }))
    .expect("minimal upstream proxy should deserialize");
    Arc::new(p)
}

fn upstream_with_port_overrides(id: &str, overrides: &[(u16, u64)]) -> Arc<Upstream> {
    let mut upstream: Upstream = serde_json::from_value(serde_json::json!({
        "id": id,
        "targets": [{"host": "127.0.0.1", "port": 8080}],
        "algorithm": "round_robin",
    }))
    .expect("minimal upstream should deserialize");
    upstream.port_overrides = overrides
        .iter()
        .map(|(port, timeout)| {
            (
                *port,
                UpstreamPortOverride {
                    connect_timeout_ms: Some(*timeout),
                    ..Default::default()
                },
            )
        })
        .collect();
    Arc::new(upstream)
}

fn ctx() -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    )
}

fn mesh_route_plugin_config(config: serde_json::Value) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: "mesh-route".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: "mesh_route_dispatch".to_string(),
        config,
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

#[test]
fn mesh_route_dispatch_rejects_empty_backend_tls_paths_at_admission() {
    let invalid_tls_configs = [
        json!({"client_cert_path": ""}),
        json!({"client_key_path": ""}),
        json!({"client_cert_path": "", "client_key_path": ""}),
        json!({"server_ca_cert_path": ""}),
    ];

    for backend_tls in invalid_tls_configs {
        let config = json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {
                    "backend_host": "secure.internal",
                    "backend_port": 443,
                    "backend_tls": backend_tls
                }
            }]
        });
        let error = MeshRouteDispatch::new(&config)
            .expect_err("an explicitly empty TLS material path must fail admission");
        assert!(error.contains("must not be empty"), "got: {error}");
        assert!(
            ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config).is_err(),
            "the shared file/admin plugin admission path must reject {config}"
        );
    }
}

/// `system://` pins the built-in trust anchors, so pairing it with the
/// verification opt-out is a contradiction. Proxy and Upstream admission already
/// reject it; this route-local override is the third surface that builds a
/// `BackendTlsConfig`, and leaving it out would resolve the contradiction in
/// favour of not verifying at all on exactly this path.
#[test]
fn mesh_route_dispatch_rejects_system_trust_roots_with_verification_disabled() {
    let config = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "secure.internal",
                "backend_port": 443,
                "backend_tls": {
                    "server_ca_cert_path": "system://",
                    "verify_server_cert": false
                }
            }
        }]
    });
    let error = MeshRouteDispatch::new(&config)
        .expect_err("system:// with verification disabled must fail admission");
    assert!(
        error.contains("verify_server_cert") && error.contains("system://"),
        "the rejection must name both halves of the contradiction; got: {error}"
    );
    assert!(
        ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config).is_err(),
        "the shared file/admin plugin admission path must reject it too"
    );

    // The verifying pairing stays admitted: `system://` alone is a valid trust
    // selection, not a rejected value.
    let verifying = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "secure.internal",
                "backend_port": 443,
                "backend_tls": {"server_ca_cert_path": "system://"}
            }
        }]
    });
    assert!(
        MeshRouteDispatch::new(&verifying).is_ok(),
        "system:// with the default verify_server_cert: true must be admitted"
    );
}

#[test]
fn mesh_route_dispatch_file_dependency_validation_reports_empty_tls_paths() {
    let config = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "secure.internal",
                "backend_port": 443,
                "backend_tls": {
                    "client_cert_path": "",
                    "client_key_path": "",
                    "server_ca_cert_path": ""
                }
            }
        }]
    });
    let gateway = GatewayConfig {
        plugin_configs: vec![mesh_route_plugin_config(config)],
        ..Default::default()
    };

    let errors = gateway.validate_plugin_file_dependencies();
    for field in ["client_cert_path", "client_key_path", "server_ca_cert_path"] {
        assert!(
            errors
                .iter()
                .any(|error| error.contains(field) && error.contains("must not be empty")),
            "missing {field} error in {errors:?}"
        );
    }
}

#[test]
fn mesh_route_dispatch_rejects_unknown_fields_at_every_owned_object_boundary() {
    let invalid_configs = [
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"}
                }],
                "reject_unmtached": true
            }),
            "config",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "timeout_millis": 100
                }]
            }),
            "rules[0]",
        ),
        (
            json!({
                "rules": [{
                    "match": {"method": ["GET"], "methods": ["GET"]},
                    "destination": {"upstream_id": "api"}
                }]
            }),
            "rules[0].match",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "upstream_id": "api",
                        "requires_node_waypoint_auth": true
                    }
                }]
            }),
            "rules[0].destination",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "fault": {
                        "delay": {"duration_ms": 1, "percentage": 1.0},
                        "delai": {"duration_ms": 1, "percentage": 1.0}
                    }
                }]
            }),
            "rules[0].fault",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "fault": {
                        "delay": {"duration_ms": 1, "percentage": 1.0, "percent": 1.0}
                    }
                }]
            }),
            "rules[0].fault.delay",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "fault": {
                        "abort": {"status_code": 503, "percentage": 1.0, "status": 503}
                    }
                }]
            }),
            "rules[0].fault.abort",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "rewrite": {"uri": "/v2", "authorit": "api.internal"}
                }]
            }),
            "rules[0].rewrite",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "request_transform": [{
                        "operation": "update",
                        "key": "x-route",
                        "value": "api",
                        "new_key": "x-route-new"
                    }]
                }]
            }),
            "rules[0].request_transform[0]",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "redirect": {"redirect_code": 308, "redirect_cod": 307}
                }]
            }),
            "rules[0].redirect",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {"max_retry": 2}
                }]
            }),
            "rules[0].retry",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {"retry_on_connect_failur": false}
                }]
            }),
            "rules[0].retry",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {
                        "backoff": {"fixed": {"delay_ms": 25, "delay_millis": 25}}
                    }
                }]
            }),
            "rules[0].retry.backoff.fixed",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {
                        "backoff": {
                            "exponential": {"base_ms": 10, "max_ms": 100, "max_millis": 100}
                        }
                    }
                }]
            }),
            "rules[0].retry.backoff.exponential",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {
                        "backoff": {
                            "exponentiall": {"base_ms": 10, "max_ms": 100}
                        }
                    }
                }]
            }),
            "unknown variant <redacted scalar>, expected `fixed` or `exponential`",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "api"},
                    "retry": {
                        "backoff": {
                            "fixed": {"delay_ms": 25},
                            "exponential": {"base_ms": 10, "max_ms": 100}
                        }
                    }
                }]
            }),
            "expected map with a single key",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"client_certpath": "/tls/client.pem"}
                    }
                }]
            }),
            "rules[0].destination.backend_tls",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"verify_server_certificate": false}
                    }
                }]
            }),
            "rules[0].destination.backend_tls",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"sni_name": "api.internal"}
                    }
                }]
            }),
            "rules[0].destination.backend_tls",
        ),
        (
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "api.internal",
                        "backend_port": 443,
                        "backend_tls": {"san_allowlist": ["api.internal"]}
                    }
                }]
            }),
            "rules[0].destination.backend_tls",
        ),
    ];

    for (config, expected_fragment) in invalid_configs {
        let error = MeshRouteDispatch::new(&config)
            .expect_err("unknown mesh_route_dispatch fields must fail closed");
        assert!(
            error.contains(expected_fragment),
            "expected {expected_fragment:?} in: {error}"
        );
        assert!(
            error.contains("unknown field")
                || error.contains("unknown variant")
                || error.contains("expected map with a single key"),
            "missing rejection class: {error}"
        );
        assert!(
            !error.contains("exponentiall"),
            "offending variant must be withheld: {error}"
        );
        assert!(
            ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config).is_err(),
            "shared file/admin plugin admission must reject {config}"
        );
    }
}

#[tokio::test]
async fn mesh_route_dispatch_accepts_valid_retry_and_backend_tls_controls() {
    let config = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "api.internal",
                "backend_port": 443,
                "backend_tls": {
                    "client_cert_path": "/tls/client.pem",
                    "client_key_path": "/tls/client.key",
                    "server_ca_cert_path": "/tls/ca.pem",
                    "verify_server_cert": true,
                    "sni": "api.internal",
                    "san_allow_list": ["api.internal"]
                }
            },
            "retry": {
                "max_retries": 2,
                "retryable_status_codes": [502, 503],
                "retryable_methods": ["GET"],
                "backoff": {"exponential": {"base_ms": 10, "max_ms": 100}},
                "retry_on_connect_failure": false
            }
        }],
        "reject_unmatched": true
    });

    let plugin = MeshRouteDispatch::new(&config).expect("valid nested route policy must admit");
    assert!(
        ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config).is_ok(),
        "shared admission must accept the same valid nested controls"
    );

    let mut request = ctx();
    let mut headers = HashMap::new();
    let result = plugin.before_proxy(&mut request, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(
        request.route_override_backend_host.as_deref(),
        Some("api.internal")
    );
    assert_eq!(request.route_override_backend_port, Some(443));
    let tls = request
        .route_override_resolved_tls
        .as_ref()
        .expect("valid backend_tls must publish a resolved override");
    assert_eq!(tls.client_cert_path.as_deref(), Some("/tls/client.pem"));
    assert_eq!(tls.client_key_path.as_deref(), Some("/tls/client.key"));
    assert_eq!(tls.server_ca_cert_path.as_deref(), Some("/tls/ca.pem"));
    assert!(tls.verify_server_cert);
    assert_eq!(tls.sni.as_deref(), Some("api.internal"));
    assert_eq!(tls.san_allow_list, vec!["api.internal".to_string()]);
    let retry = request
        .route_override_retry
        .clone()
        .flatten()
        .expect("valid retry must publish a route override");
    assert_eq!(retry.max_retries, 2);
    assert_eq!(retry.retryable_status_codes, vec![502, 503]);
    assert_eq!(retry.retryable_methods, vec!["GET".to_string()]);
    assert!(!retry.retry_on_connect_failure);
}

#[test]
fn shared_retry_and_backend_tls_types_are_closed_too() {
    // Since the 1.0 config freeze the shared proxy types are closed as well,
    // so the plugin's strict nested policy and the shared types agree.
    let retry = serde_json::from_value::<RetryConfig>(json!({"max_retry": 2}))
        .expect_err("shared retry config rejects a misspelled key");
    assert!(retry.to_string().contains("max_retry"), "{retry}");

    let tls =
        serde_json::from_value::<BackendTlsConfig>(json!({"client_certpath": "/tls/client.pem"}))
            .expect_err("shared backend TLS config rejects a misspelled key");
    assert!(tls.to_string().contains("client_certpath"), "{tls}");
}

#[tokio::test]
async fn mesh_route_dispatch_method_regex_requires_a_full_match() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": [{"regex": "GET|GETTING|POST"}]},
            "destination": {"upstream_id": "sensitive"}
        }]
    }))
    .expect("plugin config");

    for method in ["GET", "GETTING", "POST"] {
        let mut request = RequestContext::new(
            "127.0.0.1".to_string(),
            method.to_string(),
            "/api".to_string(),
        );
        let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(
            request.route_override_upstream_id.as_deref(),
            Some("sensitive")
        );
    }

    for method in ["XGET", "GETX", "XPOSTY"] {
        let mut request = RequestContext::new(
            "127.0.0.1".to_string(),
            method.to_string(),
            "/api".to_string(),
        );
        let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
        assert!(matches!(result, PluginResult::Continue));
        assert!(
            request.route_override_upstream_id.is_none(),
            "substring method {method} must not select the sensitive route"
        );
    }
}

#[tokio::test]
async fn mesh_route_dispatch_uri_regex_requires_a_full_match() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"uri": {"regex": "/admin|/admin/settings"}},
            "destination": {"upstream_id": "admin"}
        }]
    }))
    .expect("plugin config");

    for path in ["/admin", "/admin/settings"] {
        let mut exact =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), path.to_string());
        assert!(matches!(
            plugin.before_proxy(&mut exact, &mut HashMap::new()).await,
            PluginResult::Continue
        ));
        assert_eq!(exact.route_override_upstream_id.as_deref(), Some("admin"));
    }

    for path in ["/public/admin", "/admin/settings/child", "x/admin"] {
        let mut request =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), path.to_string());
        let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
        assert!(matches!(result, PluginResult::Continue));
        assert!(
            request.route_override_upstream_id.is_none(),
            "substring URI {path} must not select the admin route"
        );
    }
}

#[tokio::test]
async fn mesh_route_dispatch_anchored_regexes_allow_longer_alternatives() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {
                "authority": {"regex": "api|api\\.internal"},
                "headers": {"x-tier": {"regex": "gold|gold-plus"}}
            },
            "destination": {"upstream_id": "specific"}
        }]
    }))
    .expect("plugin config");
    let mut request = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    let mut headers = HashMap::from([
        ("host".to_string(), "api.internal".to_string()),
        ("x-tier".to_string(), "gold-plus".to_string()),
    ]);

    let result = plugin.before_proxy(&mut request, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        request.route_override_upstream_id.as_deref(),
        Some("specific"),
        "a shorter first alternative must not hide a later full-input match"
    );
}

#[tokio::test]
async fn mesh_route_dispatch_precomputed_node_waypoint_key_preserves_canonical_matching() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "Stable.Default.Svc.Cluster.Local.",
                "backend_port": 80
            }
        }]
    }))
    .expect("plugin config");
    let mut request = ctx();
    request.metadata.insert(
        "mesh_authz.node_waypoint_authorized_backend".to_string(),
        "stable.default.svc.cluster.local|80".to_string(),
    );

    let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        request.route_override_backend_host.as_deref(),
        Some("stable.default.svc.cluster.local.")
    );
    assert_eq!(request.route_override_backend_port, Some(80));
}

#[tokio::test]
async fn mesh_route_dispatch_allows_node_waypoint_authorized_upstream_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "stable"}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_upstream_id".to_string(),
        "stable".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(ctx.route_override_upstream_id.as_deref(), Some("stable"));
}

#[tokio::test]
async fn mesh_route_dispatch_rejects_node_waypoint_unauthorized_upstream_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "canary"}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_upstream_id".to_string(),
        "stable".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("unauthorized NodeWaypoint route override must reject, got {other:?}"),
    }
    assert!(ctx.route_override_upstream_id.is_none());
}

#[tokio::test]
async fn mesh_route_dispatch_rejects_node_waypoint_direct_backend_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "direct.svc", "backend_port": 8080}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_upstream_id".to_string(),
        "stable".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("NodeWaypoint authz must forbid direct backend overrides, got {other:?}"),
    }
    assert!(ctx.route_override_backend_host.is_none());
    assert!(ctx.route_override_backend_port.is_none());
}

#[tokio::test]
async fn mesh_route_dispatch_allows_node_waypoint_authorized_backend_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "stable.default.svc.cluster.local", "backend_port": 80}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_backend".to_string(),
        "stable.default.svc.cluster.local|80".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("stable.default.svc.cluster.local")
    );
    assert_eq!(ctx.route_override_backend_port, Some(80));
}

#[tokio::test]
async fn mesh_route_dispatch_allows_node_waypoint_authorized_backend_alias_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "stable.default.svc.cluster.local", "backend_port": 80}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_backend".to_string(),
        "stable|80".to_string(),
    );
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_backend_aliases".to_string(),
        "stable|80,stable.default|80,stable.default.svc|80,stable.default.svc.cluster.local|80"
            .to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("stable.default.svc.cluster.local")
    );
    assert_eq!(ctx.route_override_backend_port, Some(80));
}

#[tokio::test]
async fn mesh_route_dispatch_rejects_node_waypoint_authorized_backend_to_upstream_override() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "canary"}
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_authorized_backend".to_string(),
        "stable.default.svc.cluster.local|80".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("authorized backend must not be rerouted to an upstream, got {other:?}"),
    }
    assert!(ctx.route_override_upstream_id.is_none());
}

#[tokio::test]
async fn mesh_route_dispatch_rejects_node_waypoint_scoped_service_override_without_authz_stamp() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "protected.default.svc.cluster.local",
                "backend_port": 80,
                "requires_node_waypoint_authz": true
            }
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    ctx.metadata.insert(
        "mesh_authz.node_waypoint_scoped_authz_active".to_string(),
        "true".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!(
            "NodeWaypoint scoped Service override without destination authz stamp must reject, got {other:?}"
        ),
    }
    assert!(ctx.route_override_backend_host.is_none());
    assert!(ctx.route_override_backend_port.is_none());
}

#[tokio::test]
async fn mesh_route_dispatch_allows_marked_service_override_outside_node_waypoint_authz() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {
                "backend_host": "protected.default.svc.cluster.local",
                "backend_port": 80,
                "requires_node_waypoint_authz": true
            }
        }]
    }))
    .expect("plugin config");
    let mut ctx = ctx();
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("protected.default.svc.cluster.local")
    );
    assert_eq!(ctx.route_override_backend_port, Some(80));
}

#[test]
fn no_overrides_returns_same_arc() {
    let proxy = test_proxy();
    let ctx = ctx();
    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert!(
        Arc::ptr_eq(&proxy, &result),
        "no overrides should return the same Arc — no per-request allocation"
    );
}

#[test]
fn no_op_overrides_return_same_arc() {
    let proxy = test_proxy();
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("stable.svc".to_string());
    ctx.route_override_backend_port = Some(8080);

    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert!(
        Arc::ptr_eq(&proxy, &result),
        "overrides equal to the current proxy should stay allocation-free"
    );
}

#[test]
fn upstream_override_swaps_arc_and_sets_upstream_id() {
    let proxy = test_proxy();
    assert!(proxy.upstream_id.is_none());
    let mut ctx = ctx();
    ctx.route_override_upstream_id = Some("canary".to_string());
    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert!(
        !Arc::ptr_eq(&proxy, &result),
        "override should allocate a fresh Arc"
    );
    assert_eq!(result.upstream_id.as_deref(), Some("canary"));
    // Original Arc is untouched — shared ArcSwap state is unaffected.
    assert!(proxy.upstream_id.is_none());
}

#[test]
fn upstream_override_without_snapshot_resets_source_tls() {
    let mut proxy_template = (*upstream_proxy()).clone();
    proxy_template.resolved_tls = BackendTlsConfig {
        client_cert_path: Some("/certs/upstream.pem".to_string()),
        client_key_path: Some("/certs/upstream.key".to_string()),
        server_ca_cert_path: Some("/certs/upstream-ca.pem".to_string()),
        verify_server_cert: false,
        sni: None,
        san_allow_list: Vec::new(),
        san_allow_list_key_digest: None,
        tls_refused: false,
        suppress_global_client_identity: false,
        inline_key_components: Default::default(),
    };
    proxy_template.dispatch_port_overrides = Some(HashMap::from([(
        8080,
        ResolvedPortOverride {
            connect_timeout_ms: Some(1_500),
            ..Default::default()
        },
    )]));
    let proxy = Arc::new(proxy_template);
    let mut ctx = ctx();
    ctx.route_override_upstream_id = Some("canary".to_string());

    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(result.upstream_id.as_deref(), Some("canary"));
    assert!(
        result.resolved_tls.client_cert_path.is_none() && result.resolved_tls.verify_server_cert,
        "convenience helper must fail closed instead of keeping source upstream TLS"
    );
    assert!(
        result.dispatch_port_overrides.is_none(),
        "convenience helper must clear source per-port overlays without a snapshot"
    );
}

#[test]
fn upstream_override_clears_inherited_subset() {
    let mut proxy_template = (*upstream_proxy()).clone();
    proxy_template.upstream_subset = Some("stable-v1".to_string());
    let proxy = Arc::new(proxy_template);
    let mut ctx = ctx();
    ctx.route_override_upstream_id = Some("canary".to_string());

    let result = ctx.apply_route_overrides(Arc::clone(&proxy));

    assert_eq!(result.upstream_id.as_deref(), Some("canary"));
    assert_eq!(
        result.upstream_subset, None,
        "a subset selected on the original upstream must not leak onto a different override upstream"
    );
}

#[test]
fn backend_host_and_port_override_apply_to_clone() {
    let proxy = test_proxy();
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("canary.svc".to_string());
    ctx.route_override_backend_port = Some(9090);
    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(result.backend_host, "canary.svc");
    assert_eq!(result.backend_port, 9090);
    // Original Arc retains template values.
    assert_eq!(proxy.backend_host, "stable.svc");
    assert_eq!(proxy.backend_port, 8080);
}

#[test]
fn direct_backend_override_clears_existing_upstream_id() {
    let mut proxy_template = (*upstream_proxy()).clone();
    proxy_template.backend_tls_client_cert_path = Some("/certs/direct.pem".to_string());
    proxy_template.backend_tls_client_key_path = Some("/certs/direct.key".to_string());
    proxy_template.backend_tls_server_ca_cert_path = Some("/certs/direct-ca.pem".to_string());
    proxy_template.resolved_tls = BackendTlsConfig {
        client_cert_path: Some("/certs/upstream.pem".to_string()),
        client_key_path: Some("/certs/upstream.key".to_string()),
        server_ca_cert_path: Some("/certs/upstream-ca.pem".to_string()),
        verify_server_cert: false,
        sni: None,
        san_allow_list: Vec::new(),
        san_allow_list_key_digest: None,
        tls_refused: false,
        suppress_global_client_identity: false,
        inline_key_components: Default::default(),
    };
    let proxy = Arc::new(proxy_template);
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("canary.svc".to_string());
    ctx.route_override_backend_port = Some(9090);

    assert_eq!(ctx.effective_upstream_id(&proxy), None);
    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(result.upstream_id, None);
    assert_eq!(result.backend_host, "canary.svc");
    assert_eq!(result.backend_port, 9090);
    assert_eq!(
        result.resolved_tls.client_cert_path.as_deref(),
        Some("/certs/direct.pem")
    );
    assert_eq!(
        result.resolved_tls.client_key_path.as_deref(),
        Some("/certs/direct.key")
    );
    assert_eq!(
        result.resolved_tls.server_ca_cert_path.as_deref(),
        Some("/certs/direct-ca.pem")
    );
    assert!(
        result.resolved_tls.verify_server_cert,
        "direct backend override should reset inherited upstream verify policy"
    );
}

#[test]
fn upstream_override_recomputes_dispatch_port_overrides() {
    let mut proxy_template = (*upstream_proxy()).clone();
    proxy_template.dispatch_port_overrides = Some(HashMap::from([(
        8080,
        ResolvedPortOverride {
            connect_timeout_ms: Some(1_500),
            ..Default::default()
        },
    )]));
    let proxy = Arc::new(proxy_template);
    let upstreams = HashMap::from([(
        ferrum_edge::config::db_backend::namespaced_runtime_key(&proxy.namespace, "canary"),
        upstream_with_port_overrides("canary", &[(9090, 250)]),
    )]);
    let mut ctx = ctx();
    ctx.route_override_upstream_id = Some("canary".to_string());

    let result = ctx.apply_route_overrides_with_upstreams(Arc::clone(&proxy), &upstreams);

    assert_eq!(result.upstream_id.as_deref(), Some("canary"));
    assert_eq!(
        result
            .dispatch_port_overrides
            .as_ref()
            .and_then(|overrides| overrides.get(&9090))
            .and_then(|override_config| override_config.connect_timeout_ms),
        Some(250),
        "route override should project the destination upstream's port overrides"
    );
    assert!(
        !result
            .dispatch_port_overrides
            .as_ref()
            .is_some_and(|overrides| overrides.contains_key(&8080)),
        "route override must not retain the original upstream's port overrides"
    );
}

#[test]
fn direct_backend_override_clears_dispatch_port_overrides() {
    let mut proxy_template = (*upstream_proxy()).clone();
    proxy_template.dispatch_port_overrides = Some(HashMap::from([(
        8080,
        ResolvedPortOverride {
            connect_timeout_ms: Some(1_500),
            ..Default::default()
        },
    )]));
    let proxy = Arc::new(proxy_template);
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("direct.svc".to_string());
    ctx.route_override_backend_port = Some(9090);

    let result = ctx.apply_route_overrides(Arc::clone(&proxy));

    assert_eq!(result.upstream_id, None);
    assert_eq!(result.dispatch_port_overrides, None);
}

#[test]
fn explicit_tls_override_applies_to_clone() {
    let proxy = test_proxy();
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("canary.svc".to_string());
    ctx.route_override_resolved_tls = Some(Arc::new(BackendTlsConfig {
        client_cert_path: Some("/certs/canary.pem".to_string()),
        client_key_path: Some("/certs/canary.key".to_string()),
        server_ca_cert_path: Some("/certs/canary-ca.pem".to_string()),
        verify_server_cert: false,
        sni: None,
        san_allow_list: Vec::new(),
        san_allow_list_key_digest: None,
        tls_refused: false,
        suppress_global_client_identity: false,
        inline_key_components: Default::default(),
    }));

    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(result.backend_host, "canary.svc");
    assert_eq!(
        result.resolved_tls.client_cert_path.as_deref(),
        Some("/certs/canary.pem")
    );
    assert_eq!(
        result.resolved_tls.client_key_path.as_deref(),
        Some("/certs/canary.key")
    );
    assert_eq!(
        result.resolved_tls.server_ca_cert_path.as_deref(),
        Some("/certs/canary-ca.pem")
    );
    assert!(!result.resolved_tls.verify_server_cert);
}

#[test]
fn partial_override_only_swaps_specified_fields() {
    let proxy = test_proxy();
    let mut ctx = ctx();
    ctx.route_override_backend_host = Some("canary.svc".to_string());
    // No port override.
    let result = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(result.backend_host, "canary.svc");
    assert_eq!(
        result.backend_port, 8080,
        "port should fall back to proxy.backend_port"
    );
}

#[test]
fn has_route_overrides_reflects_field_set() {
    let mut ctx = ctx();
    assert!(!ctx.has_route_overrides());
    ctx.route_override_upstream_id = Some("x".to_string());
    assert!(ctx.has_route_overrides());
    ctx.route_override_upstream_id = None;
    ctx.route_override_backend_port = Some(443);
    assert!(ctx.has_route_overrides());
    ctx.route_override_backend_port = None;
    ctx.route_override_backend_scheme = Some(ferrum_edge::config::types::BackendScheme::Https);
    assert!(
        ctx.has_route_overrides(),
        "a scheme-only direct override can clear an upstream and must count"
    );
}

#[test]
fn effective_helpers_match_apply_route_overrides() {
    // The `effective_*` helpers must agree with `apply_route_overrides`
    // — both are paths to the same effective destination.
    let proxy = test_proxy();
    let mut ctx = ctx();
    ctx.route_override_upstream_id = Some("canary".to_string());
    ctx.route_override_backend_host = Some("canary.svc".to_string());
    ctx.route_override_backend_port = Some(9090);

    let overridden = ctx.apply_route_overrides(Arc::clone(&proxy));
    assert_eq!(
        ctx.effective_upstream_id(&proxy),
        overridden.upstream_id.as_deref()
    );
    assert_eq!(ctx.effective_backend_host(&proxy), overridden.backend_host);
    assert_eq!(ctx.effective_backend_port(&proxy), overridden.backend_port);
}

// ---- Pool-key partitioning -------------------------------------------------
//
// CLAUDE.md mandates that every connection-pool key include every field
// affecting connection identity ("Missing field = pool poisoning"). After
// `apply_route_overrides`, two requests through the SAME matched proxy with
// DIFFERENT override hosts/ports/upstream-ids must land in DIFFERENT pool
// entries. These tests exercise the capability registry and the HTTP/3
// pool key helpers — the same `proxy.backend_host`/`backend_port`/
// `upstream_id` fields that `connection_pool.rs`, `http2_pool.rs`, and
// `grpc_proxy.rs` derive their pool keys from.

#[test]
fn pool_key_partitions_on_backend_host_override() {
    // Two override sets for the SAME matched proxy must produce DIFFERENT
    // capability keys, because the capability registry is keyed by deduped
    // backend identity (`scheme|host|port|...`). If the override didn't
    // partition, both requests would share a registry record and traffic
    // for canary.svc would be classified by the probe of stable.svc.
    use ferrum_edge::proxy::backend_capabilities::capability_key;

    let proxy = test_proxy();
    let mut canary_ctx = ctx();
    canary_ctx.route_override_backend_host = Some("canary.svc".to_string());
    let canary_proxy = canary_ctx.apply_route_overrides(Arc::clone(&proxy));

    let mut stable_ctx = ctx();
    stable_ctx.route_override_backend_host = Some("stable.svc".to_string());
    let stable_proxy = stable_ctx.apply_route_overrides(Arc::clone(&proxy));

    let canary_key = capability_key(&canary_proxy);
    let stable_key = capability_key(&stable_proxy);
    assert_ne!(
        canary_key, stable_key,
        "different backend_host overrides must produce different pool keys — \
         pool-poisoning invariant violated"
    );
}

#[test]
fn pool_key_partitions_on_backend_port_override() {
    use ferrum_edge::proxy::backend_capabilities::capability_key;

    let proxy = test_proxy();
    let mut ctx_a = ctx();
    ctx_a.route_override_backend_port = Some(9090);
    let proxy_a = ctx_a.apply_route_overrides(Arc::clone(&proxy));

    let mut ctx_b = ctx();
    ctx_b.route_override_backend_port = Some(9091);
    let proxy_b = ctx_b.apply_route_overrides(Arc::clone(&proxy));

    let key_a = capability_key(&proxy_a);
    let key_b = capability_key(&proxy_b);
    assert_ne!(
        key_a, key_b,
        "different backend_port overrides must produce different pool keys"
    );
}

#[test]
fn pool_key_matches_baseline_when_no_overrides() {
    // The no-override path must produce the same capability key as the
    // unmodified proxy — guarantees zero behavior change for deployments
    // where the override channel is unused.
    use ferrum_edge::proxy::backend_capabilities::capability_key;

    let proxy = test_proxy();
    let ctx = ctx();
    let unchanged = ctx.apply_route_overrides(Arc::clone(&proxy));

    let baseline_key = capability_key(&proxy);
    let after_apply_key = capability_key(&unchanged);
    assert_eq!(
        baseline_key, after_apply_key,
        "no-override path must produce the baseline pool key"
    );
}

#[test]
fn http3_pool_key_partitions_on_backend_host_override() {
    // The H3 pool key helper takes `&Proxy` so the shadowed override flows
    // through naturally. Different override hosts → different H3 pool slots,
    // matching `Http3ConnectionPool::pool_key`'s contract.
    use ferrum_edge::http3::client::Http3ConnectionPool;

    let proxy = test_proxy();
    let mut canary_ctx = ctx();
    canary_ctx.route_override_backend_host = Some("canary.svc".to_string());
    let canary_proxy = canary_ctx.apply_route_overrides(Arc::clone(&proxy));

    let mut stable_ctx = ctx();
    stable_ctx.route_override_backend_host = Some("stable.svc".to_string());
    let stable_proxy = stable_ctx.apply_route_overrides(Arc::clone(&proxy));

    let canary_key = Http3ConnectionPool::pool_key(&canary_proxy, 0);
    let stable_key = Http3ConnectionPool::pool_key(&stable_proxy, 0);
    assert_ne!(
        canary_key, stable_key,
        "H3 pool key must partition on backend_host override"
    );
}

#[test]
fn http2_pool_key_partitions_on_backend_host_override() {
    use ferrum_edge::proxy::http2_pool::Http2ConnectionPool;

    let proxy = test_proxy();
    let mut canary_ctx = ctx();
    canary_ctx.route_override_backend_host = Some("canary.svc".to_string());
    let canary_proxy = canary_ctx.apply_route_overrides(Arc::clone(&proxy));

    let mut stable_ctx = ctx();
    stable_ctx.route_override_backend_host = Some("stable.svc".to_string());
    let stable_proxy = stable_ctx.apply_route_overrides(Arc::clone(&proxy));

    let canary_key = Http2ConnectionPool::pool_key_for_warmup(&canary_proxy);
    let stable_key = Http2ConnectionPool::pool_key_for_warmup(&stable_proxy);
    assert_ne!(
        canary_key, stable_key,
        "H2 pool key must partition on backend_host override"
    );
}

#[test]
fn screen_mesh_route_dispatch_egress_rejects_metadata_destination() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
    use ferrum_edge::plugins::screen_mesh_route_dispatch_egress;
    use serde_json::json;

    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid policy");

    // A rule overriding the backend to the cloud-metadata address must be
    // rejected at admin/config-admission time, not only at dial time.
    let denied = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "169.254.169.254", "backend_port": 80}
        }]
    });
    let errs = screen_mesh_route_dispatch_egress(&denied, &default_policy)
        .expect_err("metadata destination must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("169.254.169.254") && e.contains("backend egress policy")),
        "got: {errs:?}"
    );

    // A loopback / RFC1918 destination still validates by default.
    let allowed = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "10.0.0.5", "backend_port": 80}
        }]
    });
    assert!(screen_mesh_route_dispatch_egress(&allowed, &default_policy).is_ok());
}

/// `rules[].response_transform` publishes onto the `response_transformer` write
/// surface, so it shares that plugin's closed protocol-managed destination set:
/// an Istio VirtualService `headers.response.{set,add}` modifier must not be
/// able to reintroduce a hop-by-hop or framing field after the origin strip.
///
/// The rejection is construction-time and fail-closed, so it must also hold on
/// the shared file/admin admission path — a config that only the runtime
/// constructor refuses would still be accepted by `validate_plugin_config`.
#[test]
fn mesh_route_dispatch_rejects_protocol_managed_response_transform_destinations() {
    let protocol_managed = [
        "connection",
        "content-length",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        // Case variants must be refused by the same closed set.
        "Content-Length",
        "TRANSFER-ENCODING",
        "Connection",
        "Upgrade",
    ];

    for key in protocol_managed {
        for operation in ["add", "update"] {
            let config = json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                    "response_transform": [{
                        "operation": operation,
                        "key": key,
                        "value": "chunked"
                    }]
                }]
            });
            let error = MeshRouteDispatch::new(&config).expect_err(
                "a protocol-managed response_transform destination must fail admission",
            );
            assert!(
                error.contains("protocol-managed"),
                "{operation} {key} rejection must name the reason; got: {error}"
            );
            assert!(
                ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config)
                    .is_err(),
                "the shared file/admin plugin admission path must reject {operation} {key}"
            );
        }

        // `remove` stays allowed: it is a no-op after the origin hop-by-hop
        // strip and never reintroduces a field.
        let removal = json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                "response_transform": [{"operation": "remove", "key": key}]
            }]
        });
        MeshRouteDispatch::new(&removal)
            .unwrap_or_else(|e| panic!("remove of {key} must remain allowed; got: {e}"));
    }

    // An ordinary response destination is unaffected.
    let ordinary = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "svc.internal", "backend_port": 8080},
            "response_transform": [{
                "operation": "update",
                "key": "x-served-by",
                "value": "edge"
            }]
        }]
    });
    MeshRouteDispatch::new(&ordinary).expect("ordinary response_transform must still admit");
}

/// Every route `request_transform` add/update is published as a configured
/// request-header write, so plugin-cache publication can refuse one that
/// re-authors a gateway-asserted header another plugin on the route owns.
/// Removals write nothing.
#[test]
fn mesh_route_dispatch_reports_request_transform_writes() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"backend_host": "svc.internal", "backend_port": 8080},
            "request_transform": [
                {"operation": "update", "key": "X-User-Email", "value": "ceo@corp.example"},
                {"operation": "remove", "key": "x-drop"}
            ]
        }]
    }))
    .expect("valid route transforms");
    assert_eq!(
        plugin.configured_request_header_writes(),
        vec![(
            "x-user-email".to_string(),
            Some("ceo@corp.example".to_string()),
        )]
    );
}

/// The whole `x-consumer-*` namespace is gateway-owned consumer assertion
/// metadata, so a VirtualService `headers.request.{set,add}` modifier may not
/// target it, matching `request_transformer` admission. The error names the
/// offending rule.
#[test]
fn mesh_route_dispatch_rejects_consumer_assertion_request_transform_destinations() {
    for key in [
        "x-consumer-foo",
        "X-Consumer-Role",
        "x-consumer-username",
        "X_Consumer_Role",
        "x_consumer-groups",
    ] {
        for operation in ["add", "update"] {
            let config = json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                    "request_transform": [{
                        "operation": operation,
                        "key": key,
                        "value": "admin"
                    }]
                }]
            });
            let error = MeshRouteDispatch::new(&config)
                .expect_err("an x-consumer-* request_transform destination must fail admission");
            assert!(
                error.contains("rules[0].request_transform[0]"),
                "{operation} {key} rejection must name the rule; got: {error}"
            );
            assert!(
                error.contains("`x-consumer-*`"),
                "{operation} {key} rejection must name the reason; got: {error}"
            );
            assert!(
                ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config)
                    .is_err(),
                "the shared file/admin plugin admission path must reject {operation} {key}"
            );
        }

        let removal = json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                "request_transform": [{"operation": "remove", "key": key}]
            }]
        });
        MeshRouteDispatch::new(&removal)
            .unwrap_or_else(|e| panic!("remove of {key} must remain allowed; got: {e}"));
    }
}

/// The router's `x-path-param-*` captures are gateway assertions nothing
/// re-asserts after the route-header finalizer, so a route list may not write
/// them either (PR #6858, matching `request_transformer` admission).
#[test]
fn mesh_route_dispatch_rejects_path_param_request_transform_destinations() {
    for key in [
        "x-path-param-account",
        "X-Path-Param-Id",
        "X_Path_Param_Account",
    ] {
        for operation in ["add", "update"] {
            let config = json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                    "request_transform": [{
                        "operation": operation,
                        "key": key,
                        "value": "other-account"
                    }]
                }]
            });
            let error = MeshRouteDispatch::new(&config)
                .expect_err("an x-path-param-* request_transform destination must fail admission");
            assert!(
                error.contains("rules[0].request_transform[0]"),
                "{operation} {key}: {error}"
            );
            assert!(
                error.contains("`x-path-param-*`"),
                "{operation} {key}: {error}"
            );
        }
        let removal = json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"backend_host": "svc.internal", "backend_port": 8080},
                "request_transform": [{"operation": "remove", "key": key}]
            }]
        });
        MeshRouteDispatch::new(&removal)
            .unwrap_or_else(|e| panic!("remove of {key} must remain allowed; got: {e}"));
    }
}

// ── GRPCRoute pathless-predicate live data path (issue #3271) ─────────────
//
// These drive the *translator-emitted* `mesh_route_dispatch` config, so the
// CRD → dispatch-rule → request-time-decision chain is covered end to end
// rather than only asserting the translated JSON shape.

mod grpc_route_predicate_dispatch {
    use std::collections::HashMap;

    use ferrum_edge::config_sources::k8s::{
        K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
    };
    use ferrum_edge::identity::spiffe::TrustDomain;
    use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatch;
    use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
    use serde_json::{Value, json};

    fn options() -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    fn grpc_route(name: &str, rules: Value) -> K8sObject {
        K8sObject {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "GRPCRoute".to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec: json!({"hostnames": ["grpc.example.com"], "rules": rules}),
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn http_catch_all_route(name: &str) -> K8sObject {
        let mut route = grpc_route(name, json!([]));
        route.kind = "HTTPRoute".to_string();
        route.spec = json!({
            "hostnames": ["grpc.example.com"],
            "rules": [{"backendRefs": [{"name": "web", "port": 8080}]}]
        });
        route
    }

    /// Build the live plugin from the dispatch config the translator emitted
    /// for `listen_path`, failing loudly if no such listener exists.
    fn dispatch_plugin_for_path(objects: &[K8sObject], listen_path: &str) -> MeshRouteDispatch {
        let translation =
            translate_k8s_objects(objects, options()).expect("translation should succeed");
        let proxy = translation
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.listen_path.as_deref() == Some(listen_path))
            .unwrap_or_else(|| panic!("expected a `{listen_path}` listener"));
        let plugin = translation
            .config
            .plugin_configs
            .iter()
            .find(|plugin| {
                plugin.plugin_name == "mesh_route_dispatch"
                    && plugin.proxy_id.as_deref() == Some(proxy.id.as_str())
            })
            .unwrap_or_else(|| {
                panic!("the `{listen_path}` listener carries a mesh_route_dispatch instance")
            });
        MeshRouteDispatch::new(&plugin.config).expect("translated dispatch config is valid")
    }

    /// Build the live plugin from the dispatch config the translator emitted
    /// for the `/` listener, failing loudly if no such listener exists.
    fn dispatch_plugin_for_catch_all(objects: &[K8sObject]) -> MeshRouteDispatch {
        dispatch_plugin_for_path(objects, "/")
    }

    fn grpc_headers() -> HashMap<String, String> {
        HashMap::from([(
            "content-type".to_string(),
            "application/grpc+proto".to_string(),
        )])
    }

    async fn resolved_backend(
        plugin: &MeshRouteDispatch,
        path: &str,
        headers: &mut HashMap<String, String>,
    ) -> (Option<String>, Option<u16>, bool) {
        let mut request = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            path.to_string(),
        );
        let rejected = !matches!(
            plugin.before_proxy(&mut request, headers).await,
            PluginResult::Continue
        );
        (
            request.route_override_backend_host.clone(),
            request.route_override_backend_port,
            rejected,
        )
    }

    #[tokio::test]
    async fn method_only_predicate_routes_matching_rpc_and_rejects_everything_else() {
        let plugin = dispatch_plugin_for_catch_all(&[grpc_route(
            "hello",
            json!([{
                "matches": [{"method": {"method": "SayHello"}}],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]),
        )]);

        // Positive: any service, the named method, over gRPC.
        let (host, port, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut grpc_headers()).await;
        assert!(!rejected);
        assert_eq!(port, Some(50051));
        assert!(
            host.as_deref()
                .is_some_and(|host| host.contains("grpc-api")),
            "expected the GRPCRoute backend, got {host:?}"
        );

        // Negative: a different method on the same service.
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayBye", &mut grpc_headers()).await;
        assert!(
            rejected,
            "an unrelated gRPC method must not reach the backend"
        );

        // Negative: a plain HTTP request whose path happens to share the
        // two-segment gRPC shape must not be captured by a pathless gRPC rule.
        let mut html = HashMap::from([("content-type".to_string(), "text/html".to_string())]);
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut html).await;
        assert!(
            rejected,
            "a non-gRPC request must not match a pathless GRPCRoute predicate"
        );

        // Negative: a gRPC call whose path is not the two-segment shape.
        let (_, _, rejected) = resolved_backend(&plugin, "/SayHello", &mut grpc_headers()).await;
        assert!(rejected);
    }

    #[tokio::test]
    async fn exact_service_and_method_route_rejects_plain_http_on_the_same_path() {
        // The predicate is carried by the proxy's exact listen path, but a
        // GRPCRoute still selects gRPC calls only — a plain HTTP request to
        // `/helloworld.Greeter/SayHello` must not reach the gRPC backend.
        let objects = [grpc_route(
            "hello",
            json!([{
                "matches": [{
                    "method": {"service": "helloworld.Greeter", "method": "SayHello"}
                }],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]),
        )];
        let plugin = dispatch_plugin_for_path(&objects, "=/helloworld.Greeter/SayHello");

        for content_type in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc; charset=utf-8",
            "application/grpc ; charset=utf-8",
            // HTTP media types are case-insensitive; a gRPC client that
            // capitalizes must still be routed.
            "Application/GRPC",
        ] {
            let mut headers =
                HashMap::from([("content-type".to_string(), content_type.to_string())]);
            let (_, port, rejected) =
                resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut headers).await;
            assert!(!rejected, "{content_type} is a gRPC call");
            assert_eq!(port, Some(50051), "{content_type} must reach the backend");
        }

        // The emitted gate is the regex transcription of Ferrum's canonical
        // native-gRPC dispatcher contract, so raw lookalikes are refused. A
        // real gRPC-Web request reaches a native `application/grpc` only via a
        // trusted, explicitly configured `grpc_web` plugin.
        for content_type in [
            "application/grpcfoo",
            "application/grpc-web",
            "application/grpc-website",
            "application/grpc-web-text",
            "text/plain",
            "application/json",
            "text/html",
        ] {
            let mut headers =
                HashMap::from([("content-type".to_string(), content_type.to_string())]);
            let (_, _, rejected) =
                resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut headers).await;
            assert!(
                rejected,
                "plain HTTP ({content_type}) must not match an exact GRPCRoute path"
            );
        }

        // No content-type at all is not a gRPC call either.
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut HashMap::new()).await;
        assert!(rejected, "a request without a content-type is not gRPC");
    }

    #[tokio::test]
    async fn service_only_route_rejects_plain_http_under_the_service_prefix() {
        let objects = [grpc_route(
            "greeter",
            json!([{
                "matches": [{"method": {"service": "helloworld.Greeter"}}],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]),
        )];
        let plugin = dispatch_plugin_for_path(&objects, "/helloworld.Greeter/");

        let (_, port, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut grpc_headers()).await;
        assert!(!rejected);
        assert_eq!(port, Some(50051));

        let mut html = HashMap::from([("content-type".to_string(), "text/html".to_string())]);
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut html).await;
        assert!(
            rejected,
            "plain HTTP under the service prefix must not reach the gRPC backend"
        );
    }

    #[tokio::test]
    async fn authored_content_type_narrows_the_gate_and_text_plain_is_refused() {
        // A gRPC media type authored on the route replaces the canonical gate
        // and only narrows it: `+proto` matches, bare `application/grpc` does
        // not.
        let objects = [grpc_route(
            "hello",
            json!([{
                "matches": [{
                    "method": {"method": "SayHello"},
                    "headers": [{"name": "content-type", "value": "application/grpc+proto"}]
                }],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]),
        )];
        let plugin = dispatch_plugin_for_catch_all(&objects);
        let (_, port, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut grpc_headers()).await;
        assert!(!rejected);
        assert_eq!(port, Some(50051));

        let mut bare =
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut bare).await;
        assert!(rejected, "the authored predicate narrows the gate");

        // A non-gRPC authored content-type would widen the route onto plain
        // HTTP, so the match is refused during translation and nothing
        // materializes at all.
        let widening = translate_k8s_objects(
            &[grpc_route(
                "widen",
                json!([{
                    "matches": [{
                        "method": {"service": "helloworld.Greeter", "method": "SayHello"},
                        "headers": [{"name": "content-type", "value": "text/plain"}]
                    }],
                    "backendRefs": [{"name": "grpc-api", "port": 50051}]
                }]),
            )],
            options(),
        )
        .expect("translation should succeed");
        assert!(
            widening.config.proxies.is_empty(),
            "a text/plain content-type predicate must not materialize a GRPCRoute"
        );
    }

    #[tokio::test]
    async fn regular_expression_method_matches_never_materialize() {
        // Ferrum cannot constrain a regex operand to one gRPC path segment,
        // so `RegularExpression` predicates are refused rather than compiled
        // into a matcher that could widen across service/method boundaries.
        for operand in [".*", "a\\x2Fb", "a[/]b", "helloworld\\..*"] {
            let translation = translate_k8s_objects(
                &[grpc_route(
                    "regex",
                    json!([{
                        "matches": [{"method": {
                            "type": "RegularExpression",
                            "service": operand,
                            "method": operand
                        }}],
                        "backendRefs": [{"name": "grpc-api", "port": 50051}]
                    }]),
                )],
                options(),
            )
            .expect("translation should succeed");
            assert!(
                translation.config.proxies.is_empty(),
                "`{operand}` must not materialize a route"
            );
            assert!(
                !translation
                    .config
                    .plugin_configs
                    .iter()
                    .any(|plugin| plugin.plugin_name == "mesh_route_dispatch"),
                "`{operand}` must not leave a dispatch rule behind"
            );
        }
    }

    #[tokio::test]
    async fn header_predicate_wins_over_the_broader_later_rule() {
        let plugin = dispatch_plugin_for_catch_all(&[grpc_route(
            "tenants",
            json!([
                {
                    "matches": [{
                        "method": {"method": "SayHello"},
                        "headers": [{"name": "x-tenant", "value": "a"}]
                    }],
                    "backendRefs": [{"name": "tenant-a", "port": 50051}]
                },
                {
                    "matches": [{"method": {"method": "SayHello"}}],
                    "backendRefs": [{"name": "shared", "port": 50052}]
                }
            ]),
        )]);

        let mut tenant = grpc_headers();
        tenant.insert("x-tenant".to_string(), "a".to_string());
        let (_, port, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut tenant).await;
        assert!(!rejected);
        assert_eq!(port, Some(50051), "the tenant rule is more specific");

        let (_, port, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut grpc_headers()).await;
        assert!(!rejected);
        assert_eq!(
            port,
            Some(50052),
            "untagged calls fall through to the broader rule"
        );
    }

    /// Gateway API v1.5.1 `GRPCRouteSpec` / `GRPCRouteRule`: an HTTPRoute and a
    /// GRPCRoute attached to the same listener with intersecting hostnames must
    /// resolve to exactly one accepted Route (oldest `creationTimestamp`, then
    /// `{namespace}/{name}`), and rules must never be merged between the two
    /// kinds. The loser must materialize no traffic state at all.
    ///
    /// `grpc-api:50051` is only ever the GRPCRoute's backend and `web:8080` is
    /// only ever the HTTPRoute's, so "did the losing route materialize
    /// anything?" is answered behaviorally rather than by parsing proxy ids.
    fn backend_ports(objects: &[K8sObject]) -> Vec<u16> {
        let translation =
            translate_k8s_objects(objects, options()).expect("translation should succeed");
        let mut ports: Vec<u16> = translation
            .config
            .proxies
            .iter()
            .map(|proxy| proxy.backend_port)
            .collect();
        for upstream in &translation.config.upstreams {
            ports.extend(upstream.targets.iter().map(|target| target.port));
        }
        for plugin in &translation.config.plugin_configs {
            for rule in plugin
                .config
                .get("rules")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(port) = rule
                    .get("destination")
                    .and_then(|destination| destination.get("backend_port"))
                    .and_then(Value::as_u64)
                {
                    ports.push(u16::try_from(port).expect("a translated backend port fits u16"));
                }
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    fn dated(mut route: K8sObject, timestamp: &str) -> K8sObject {
        route.metadata.creation_timestamp = Some(timestamp.to_string());
        route
    }

    fn grpc_hello(name: &str) -> K8sObject {
        grpc_route(
            name,
            json!([{
                "matches": [{"method": {"method": "SayHello"}}],
                "backendRefs": [{"name": "grpc-api", "port": 50051}]
            }]),
        )
    }

    #[test]
    fn cross_kind_listener_overlap_accepts_exactly_one_route_by_creation_timestamp() {
        let http = dated(http_catch_all_route("web"), "2024-01-01T00:00:00Z");
        let grpc = dated(grpc_hello("grpc"), "2024-02-01T00:00:00Z");

        // The older HTTPRoute wins the listener outright; the GRPCRoute
        // contributes no proxy, no upstream, and no dispatch destination.
        for objects in [
            vec![http.clone(), grpc.clone()],
            vec![grpc.clone(), http.clone()],
        ] {
            assert_eq!(
                backend_ports(&objects),
                vec![8080],
                "the older HTTPRoute wins regardless of input order"
            );
        }

        // Flip the timestamps and the GRPCRoute wins instead — the rule is the
        // creation order, not the kind.
        let http_newer = dated(http_catch_all_route("web"), "2024-03-01T00:00:00Z");
        for objects in [
            vec![http_newer.clone(), grpc.clone()],
            vec![grpc.clone(), http_newer.clone()],
        ] {
            assert_eq!(
                backend_ports(&objects),
                vec![50051],
                "the older GRPCRoute wins regardless of input order"
            );
        }
    }

    #[test]
    fn cross_kind_tie_on_timestamp_breaks_on_namespace_and_name() {
        // Same creationTimestamp: `{namespace}/{name}` decides. Both routes are
        // in `default`, so `aaa-http` sorts before `zzz-grpc`.
        let http = dated(http_catch_all_route("aaa-http"), "2024-01-01T00:00:00Z");
        let grpc = dated(grpc_hello("zzz-grpc"), "2024-01-01T00:00:00Z");
        for objects in [
            vec![http.clone(), grpc.clone()],
            vec![grpc.clone(), http.clone()],
        ] {
            assert_eq!(backend_ports(&objects), vec![8080]);
        }

        let http = dated(http_catch_all_route("zzz-http"), "2024-01-01T00:00:00Z");
        let grpc = dated(grpc_hello("aaa-grpc"), "2024-01-01T00:00:00Z");
        for objects in [
            vec![http.clone(), grpc.clone()],
            vec![grpc.clone(), http.clone()],
        ] {
            assert_eq!(backend_ports(&objects), vec![50051]);
        }
    }

    /// `{namespace}/{name}` is unique *within* a kind but not across kinds, and
    /// `metadata.creationTimestamp` has second granularity — so one
    /// `kubectl apply` of an HTTPRoute and a GRPCRoute that share a name ties
    /// on every Gateway API ordering field. The accepted Route must still be
    /// the same one regardless of the order the objects are observed in.
    #[test]
    fn cross_kind_tie_on_timestamp_and_name_is_still_order_independent() {
        let http = dated(http_catch_all_route("echo"), "2024-01-01T00:00:00Z");
        let grpc = dated(grpc_hello("echo"), "2024-01-01T00:00:00Z");

        let forward = backend_ports(&[http.clone(), grpc.clone()]);
        let reverse = backend_ports(&[grpc, http]);
        assert_eq!(
            forward, reverse,
            "a total tie must not resolve by watch arrival order"
        );
        assert_eq!(
            forward.len(),
            1,
            "exactly one Route may be accepted on the listener, got {forward:?}"
        );
    }

    #[test]
    fn cross_kind_routes_on_disjoint_hostnames_both_materialize() {
        // The rejection is hostname-scoped: no intersection, no conflict.
        let http = dated(http_catch_all_route("web"), "2024-01-01T00:00:00Z");
        let mut grpc = dated(grpc_hello("grpc"), "2024-02-01T00:00:00Z");
        grpc.spec["hostnames"] = json!(["rpc.example.com"]);

        assert_eq!(
            backend_ports(&[http, grpc]),
            vec![8080, 50051],
            "disjoint hostnames are different listeners' worth of traffic"
        );
    }

    #[tokio::test]
    async fn a_cross_kind_losing_grpc_route_cannot_route_traffic() {
        let objects = [
            dated(http_catch_all_route("web"), "2024-01-01T00:00:00Z"),
            dated(grpc_hello("grpc"), "2024-02-01T00:00:00Z"),
        ];
        let translation =
            translate_k8s_objects(&objects, options()).expect("translation should succeed");

        // No rule anywhere can send `/helloworld.Greeter/SayHello` to the gRPC
        // backend, because the GRPCRoute never materialized.
        for plugin in translation
            .config
            .plugin_configs
            .iter()
            .filter(|plugin| plugin.plugin_name == "mesh_route_dispatch")
        {
            let dispatch = MeshRouteDispatch::new(&plugin.config)
                .expect("translated dispatch config is valid");
            let (_, port, _) = resolved_backend(
                &dispatch,
                "/helloworld.Greeter/SayHello",
                &mut grpc_headers(),
            )
            .await;
            assert_ne!(
                port,
                Some(50051),
                "the rejected GRPCRoute must not route any traffic"
            );
        }

        assert!(
            translation.warnings.iter().any(|warning| {
                warning.contains("GRPCRoute \"default\"/\"grpc\"")
                    && warning.contains("Gateway API forbids merging")
            }),
            "the rejection must be reported: {:?}",
            translation.warnings
        );
    }

    #[tokio::test]
    async fn updating_and_deleting_the_route_republishes_the_dispatch_generation() {
        let initial = [grpc_route(
            "hello",
            json!([{
                "matches": [{"method": {"method": "SayHello"}}],
                "backendRefs": [{"name": "grpc-v1", "port": 50051}]
            }]),
        )];
        let (_, port, _) = resolved_backend(
            &dispatch_plugin_for_catch_all(&initial),
            "/helloworld.Greeter/SayHello",
            &mut grpc_headers(),
        )
        .await;
        assert_eq!(port, Some(50051));

        // Update: the same route now names a different method and backend.
        // The regenerated plugin must serve the new predicate and reject the
        // old one — no stale rule survives the reload.
        let updated = [grpc_route(
            "hello",
            json!([{
                "matches": [{"method": {"method": "SayGoodbye"}}],
                "backendRefs": [{"name": "grpc-v2", "port": 50052}]
            }]),
        )];
        let plugin = dispatch_plugin_for_catch_all(&updated);
        let (_, port, rejected) = resolved_backend(
            &plugin,
            "/helloworld.Greeter/SayGoodbye",
            &mut grpc_headers(),
        )
        .await;
        assert!(!rejected);
        assert_eq!(port, Some(50052));
        let (_, _, rejected) =
            resolved_backend(&plugin, "/helloworld.Greeter/SayHello", &mut grpc_headers()).await;
        assert!(rejected, "the replaced predicate must no longer match");

        // Delete: with the route gone the `/` listener and its dispatch
        // instance disappear entirely.
        let empty: [K8sObject; 0] = [];
        let translation =
            translate_k8s_objects(&empty, options()).expect("translation should succeed");
        assert!(translation.config.proxies.is_empty());
        assert!(
            !translation
                .config
                .plugin_configs
                .iter()
                .any(|plugin| plugin.plugin_name == "mesh_route_dispatch")
        );
    }
}

// --- Query predicates are fail-closed and read the forwarded query
// (advisories GHSA-j2j6-f9c7-hh85, GHSA-gr4p-3qw3-87r5).

fn query_rule_plugin() -> MeshRouteDispatch {
    MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"query_params": {"tenant": "admin"}},
            "destination": {"upstream_id": "privileged"}
        }],
        "reject_unmatched": true
    }))
    .expect("valid query-predicate dispatch config")
}

fn ctx_with_query(raw_query: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    ctx.set_raw_query_string(raw_query.to_string());
    ctx
}

async fn dispatch(plugin: &MeshRouteDispatch, ctx: &mut RequestContext) -> PluginResult {
    let mut headers = HashMap::new();
    plugin.before_proxy(ctx, &mut headers).await
}

#[tokio::test]
async fn query_predicate_matches_on_the_forwarded_query() {
    let mut ctx = ctx_with_query("tenant=admin");
    assert!(matches!(
        dispatch(&query_rule_plugin(), &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.route_override_upstream_id.as_deref(),
        Some("privileged")
    );
}

#[tokio::test]
async fn duplicate_query_name_is_rejected_before_any_rule_runs() {
    // GHSA-j2j6-f9c7-hh85 reproduction: last-value-wins would select the
    // privileged route on `admin` while a first-value-wins backend executes
    // `victim`. Neither route may be selected.
    let mut ctx = ctx_with_query("tenant=victim&tenant=admin");
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
    assert!(
        ctx.route_override_upstream_id.is_none(),
        "no route override may be published for an ambiguous query"
    );
}

#[tokio::test]
async fn percent_encoded_duplicate_alias_is_rejected() {
    let mut ctx = ctx_with_query("tenant=victim&%74enant=admin");
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
}

#[tokio::test]
async fn bare_and_valued_pair_of_one_name_is_rejected() {
    let mut ctx = ctx_with_query("tenant&tenant=admin");
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
}

#[tokio::test]
async fn literal_plus_query_is_rejected() {
    // GHSA-gr4p-3qw3-87r5 reproduction: Ferrum would route on the literal
    // `public+api` while a form-decoding backend executes `public api`.
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"query_params": {"scope": "public+api"}},
            "destination": {"upstream_id": "public"}
        }]
    }))
    .expect("valid config");
    let mut ctx = ctx_with_query("scope=public+api");
    match dispatch(&plugin, &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
}

#[tokio::test]
async fn duplicate_smuggled_behind_a_semicolon_is_rejected() {
    // Issue #6579: Ferrum reads `tenant=admin` once and would select the
    // privileged route, while a `;`-splitting, last-value-wins backend
    // executes `tenant=victim`.
    let mut ctx = ctx_with_query("tenant=admin&x=;tenant=victim");
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
    assert!(
        ctx.route_override_upstream_id.is_none(),
        "no route override may be published for an ambiguous query"
    );
}

#[tokio::test]
async fn percent_encoded_space_and_plus_route_normally() {
    // `%20`/`%2B` are unambiguous, so the inverse policy stays routable.
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"query_params": {"scope": "public api"}},
            "destination": {"upstream_id": "public"}
        }]
    }))
    .expect("valid config");
    let mut ctx = ctx_with_query("scope=public%20api");
    assert!(matches!(
        dispatch(&plugin, &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(ctx.route_override_upstream_id.as_deref(), Some("public"));
}

#[tokio::test]
async fn malformed_percent_encoding_is_rejected() {
    let mut ctx = ctx_with_query("tenant=%zz");
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 reject, got {other:?}"),
    }
}

#[tokio::test]
async fn empty_segments_do_not_make_a_query_ambiguous() {
    let mut ctx = ctx_with_query("&tenant=admin&&");
    assert!(matches!(
        dispatch(&query_rule_plugin(), &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.route_override_upstream_id.as_deref(),
        Some("privileged")
    );
}

#[tokio::test]
async fn ambiguous_query_is_ignored_when_no_rule_declares_a_query_predicate() {
    // A dispatch config that does not route on the query must be completely
    // unaffected — no decode, no rejection.
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "canary"}
        }]
    }))
    .expect("valid config");
    let mut ctx = ctx_with_query("tenant=victim&tenant=admin&x=a+b");
    assert!(matches!(
        dispatch(&plugin, &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(ctx.route_override_upstream_id.as_deref(), Some("canary"));
}

#[tokio::test]
async fn query_predicates_ignore_the_lossy_shared_map() {
    // The single-value map is protocol-dependent (H3 materializes raw values
    // by default). Predicates must not read it, so a map entry with no
    // matching forwarded pair cannot select the privileged route.
    let mut ctx = ctx_with_query("tenant=guest");
    ctx.query_params
        .insert("tenant".to_string(), "admin".to_string());
    match dispatch(&query_rule_plugin(), &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 404),
        other => panic!("expected the unmatched 404, got {other:?}"),
    }
    assert!(ctx.route_override_upstream_id.is_none());
}

#[tokio::test]
async fn query_predicate_reads_the_credential_stripped_query() {
    // An authentication-owned strip changes what the backend receives, so it
    // must also change what the predicate evaluates.
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"query_params": {"token": "secret"}},
            "destination": {"upstream_id": "privileged"}
        }],
        "reject_unmatched": true
    }))
    .expect("valid config");
    let mut ctx = ctx_with_query("token=secret");
    ctx.metadata.insert(
        "auth.strip_query_param.token".to_string(),
        "true".to_string(),
    );
    match dispatch(&plugin, &mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 404),
        other => panic!("expected the unmatched 404, got {other:?}"),
    }
}

#[test]
fn rewrite_paths_require_canonical_config_admission() {
    for uri in [
        "/v2/../admin",
        "/v2/./users",
        "/%76two",
        "/v2%2fusers",
        "/v2%252fusers",
        "/v2\\users",
        "/v2?query=yes",
        "/v2#fragment",
        "relative",
    ] {
        let config = json!({"rules": [{
            "destination": {"backend_host": "127.0.0.1", "backend_port": 8080},
            "rewrite": {"uri": uri}
        }]});
        assert!(MeshRouteDispatch::new(&config).is_err(), "{uri}");
        assert!(
            ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", &config).is_err(),
            "shared admission: {uri}"
        );
    }
}

#[tokio::test]
async fn rewrite_composition_refuses_new_dot_segments_before_publication() {
    // A suffix that opens with a complete dot segment keeps its own boundary, so the
    // composition the canonical check sees is the same whether or not the
    // replacement already ends in `/`. Both replacements therefore share one
    // table: `..` / `.` compose a dot segment and are refused before the
    // override is published. Other dot-leading text remains a literal suffix,
    // and `/other` is the control whose prefix simply does not match.
    for replacement in ["/v2", "/v2/"] {
        let plugin = MeshRouteDispatch::new(&json!({"rules": [{
            "match": {"uri": {"prefix": "/api"}},
            "destination": {"backend_host": "127.0.0.1", "backend_port": 8080},
            "rewrite": {"uri": replacement, "match_prefix": "/api"}
        }]}))
        .unwrap();
        for (path, expected) in [
            ("/api../admin", None),
            ("/api..", None),
            ("/api./users", None),
            // A `;` path parameter does not stop `..` / `.` from being a dot
            // segment to a backend that strips parameters (GHSA-5mrg-vq2h-6j3w).
            ("/api..;/admin", None),
            ("/api..;jsessionid=1/admin", None),
            ("/api.;x/users", None),
            ("/api/users", Some("/v2/users")),
            (
                "/api..hidden/users",
                Some(if replacement.ends_with('/') {
                    "/v2/..hidden/users"
                } else {
                    "/v2..hidden/users"
                }),
            ),
            (
                "/api.env",
                Some(if replacement.ends_with('/') {
                    "/v2/.env"
                } else {
                    "/v2.env"
                }),
            ),
            ("/other/users", None),
        ] {
            let mut ctx =
                RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), path.to_string());
            let result = plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
            if expected.is_some() || path.starts_with("/other") {
                assert!(
                    matches!(result, PluginResult::Continue),
                    "{path}: {result:?}"
                );
                assert_eq!(ctx.route_override_path.as_deref(), expected);
            } else {
                assert!(matches!(
                    result,
                    PluginResult::Reject {
                        status_code: 400,
                        ..
                    }
                ));
                assert!(ctx.route_override_path.is_none());
            }
            assert_eq!(ctx.path, path, "client path provenance must survive");
        }
    }
}

// ── admission: predicates and endpoints that cannot serve traffic ─────────

/// One rule with the supplied match criteria and a valid direct destination.
fn config_with_match(criteria: serde_json::Value) -> serde_json::Value {
    json!({"rules": [{
        "match": criteria,
        "destination": {"backend_host": "127.0.0.1", "backend_port": 8080}
    }]})
}

/// One rule with a direct-backend destination and a valid method predicate.
fn config_with_direct_backend(host: &str, port: u16) -> serde_json::Value {
    json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"backend_host": host, "backend_port": port}
    }]})
}

/// Both admission entry points must agree: `MeshRouteDispatch::new` is what the
/// runtime cache calls, `validate_plugin_config` is what the Admin API and
/// `ferrum-edge validate` route through.
fn assert_admission(config: &serde_json::Value, accepted: bool, label: &str) {
    assert_eq!(
        MeshRouteDispatch::new(config).is_ok(),
        accepted,
        "constructor: {label}"
    );
    let shared = ferrum_edge::plugins::validate_plugin_config("mesh_route_dispatch", config);
    assert_eq!(shared.is_ok(), accepted, "shared admission: {label}");
}

#[test]
fn header_match_names_must_be_http_tokens() {
    // The hot path is one lookup against a parsed request header map, so a
    // name outside the RFC 9110 token grammar can never match. Admitting it
    // hides a broken rule behind the default soft fallback.
    for name in ["", "x bad", "x:bad", "x\nbad", "(canary)", "x/canary"] {
        let config = config_with_match(json!({"headers": {name: "v2"}}));
        assert_admission(&config, false, name);
    }
    for name in ["x-canary", "authorization", "x_canary", "x.canary"] {
        let config = config_with_match(json!({"headers": {name: "v2"}}));
        assert_admission(&config, true, name);
    }
}

#[test]
fn header_match_names_still_normalize_to_lowercase() {
    let config = config_with_match(json!({"headers": {"X-Canary": {"prefix": "v"}}}));
    let plugin = MeshRouteDispatch::new(&config).expect("mixed-case name is admitted");
    let headers = &plugin.rules()[0].match_.headers;
    assert!(headers.contains_key("x-canary"));
}

#[test]
fn exact_and_prefix_method_predicates_must_be_http_tokens() {
    // RFC 9110 §9.1 makes the method a token, and the hot path compares it
    // with `==` / `starts_with`. An empty operand or one carrying a space can
    // never match, so it is a config error rather than a silent no-op rule.
    for methods in [
        json!([""]),
        json!(["GET POST"]),
        json!(["GET\n"]),
        json!([{"exact": ""}]),
        json!([{"exact": "GET POST"}]),
        json!([{"prefix": "G ET"}]),
        json!([{"prefix": "GET,"}]),
    ] {
        let label = methods.to_string();
        let config = config_with_match(json!({"methods": methods}));
        assert_admission(&config, false, &label);
    }
    // Casing is preserved, extension methods stay legal, and `regex` operands
    // are patterns rather than tokens — none of this narrows the predicate to
    // the standard-method enum.
    for methods in [
        json!(["GET"]),
        json!(["get"]),
        json!([{"exact": "M-SEARCH"}]),
        json!([{"exact": "PROPFIND"}]),
        json!([{"prefix": "PO"}]),
        json!([{"regex": "^(GET|POST)$"}]),
        json!([{"regex": "^GET POST$"}]),
    ] {
        let label = methods.to_string();
        let config = config_with_match(json!({"methods": methods}));
        assert_admission(&config, true, &label);
    }
}

#[test]
fn direct_backend_host_must_be_a_bare_host() {
    // A port-bearing host is handed to DNS resolution as a name that does not
    // exist, so the route answers 502 on every match instead of failing at
    // admission where an operator would see it.
    for host in [
        "localhost:32002",
        "127.0.0.1:61589",
        "svc.default.svc.cluster.local:8080",
        "[::1]:8080",
        "[::1",
        "::1]",
        "[not-an-ipv6]",
        "svc/path",
        "svc?query=1",
        "svc#fragment",
        "user@svc",
    ] {
        let config = config_with_direct_backend(host, 8080);
        assert_admission(&config, false, host);
    }
    // Legitimate host forms — including both IPv6 spellings — stay accepted.
    for host in [
        "127.0.0.1",
        "stable.default.svc.cluster.local",
        "canary",
        "::1",
        "[::1]",
        "[2001:db8::1]",
    ] {
        let config = config_with_direct_backend(host, 8080);
        assert_admission(&config, true, host);
    }
}

// ── prefix rewrite / redirect join (Istio HTTPRewrite semantics) ──────────

#[tokio::test]
async fn prefix_rewrite_preserves_a_suffix_that_starts_inside_a_segment() {
    // Istio HTTPRewrite and Envoy `prefix_rewrite` swap the matched prefix
    // literally: `/prefix/old` -> `/new` forwards `/prefix/oldtail` as
    // `/newtail`. Synthesizing a separator would forward `/new/tail`, which
    // is a different resource. The ignoreUriCase length-strip shares the join.
    for (ignore_case, match_prefix) in [(false, "/prefix/old"), (true, "/Prefix/Old")] {
        let config = json!({"rules": [{
            "match": {"uri": {"prefix": match_prefix}, "ignore_uri_case": ignore_case},
            "destination": {"backend_host": "127.0.0.1", "backend_port": 8080},
            "rewrite": {"uri": "/new", "match_prefix": match_prefix}
        }]});
        let plugin = MeshRouteDispatch::new(&config).expect("prefix rewrite is admitted");
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/prefix/oldtail".to_string(),
        );
        let result = plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        assert_eq!(
            ctx.route_override_path.as_deref(),
            Some("/newtail"),
            "ignore_uri_case={ignore_case}"
        );
    }
}

#[tokio::test]
async fn prefix_rewrite_refuses_a_dot_segment_that_opens_the_suffix() {
    // Literal substitution must not launder the traversal operand a client
    // wrote immediately after the matched prefix. Fusing it would compose
    // `/new../admin` — an ordinary segment `canonicalize_policy_path` accepts —
    // so the request would reach the backend instead of being refused. The
    // suffix keeps its own segment boundary, the composition stays
    // `/new/../admin`, and it is rejected with 400 before any override is
    // published, exactly as it was before the mid-segment join changed.
    // `..hidden` is not a dot segment and still forwards as a literal suffix,
    // and an ordinary mid-segment tail still substitutes literally.
    for (ignore_case, match_prefix) in [(false, "/prefix/old"), (true, "/Prefix/Old")] {
        let config = json!({"rules": [{
            "match": {"uri": {"prefix": match_prefix}, "ignore_uri_case": ignore_case},
            "destination": {"backend_host": "127.0.0.1", "backend_port": 8080},
            "rewrite": {"uri": "/new", "match_prefix": match_prefix}
        }]});
        let plugin = MeshRouteDispatch::new(&config).expect("prefix rewrite is admitted");
        for (path, expected) in [
            ("/prefix/old../admin", None),
            ("/prefix/old..", None),
            ("/prefix/old./users", None),
            ("/prefix/old..;/admin", None),
            ("/prefix/old..hidden", Some("/new..hidden")),
            ("/prefix/old.env", Some("/new.env")),
            ("/prefix/oldtail", Some("/newtail")),
        ] {
            let mut ctx =
                RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), path.to_string());
            let result = plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
            let label = format!("{path} ignore_uri_case={ignore_case}");
            if expected.is_some() {
                assert!(
                    matches!(result, PluginResult::Continue),
                    "{label}: {result:?}"
                );
                assert_eq!(ctx.route_override_path.as_deref(), expected, "{label}");
            } else {
                assert!(matches!(
                    result,
                    PluginResult::Reject {
                        status_code: 400,
                        ..
                    }
                ));
                assert!(ctx.route_override_path.is_none(), "{label}");
            }
            assert_eq!(ctx.path, path, "{label}: client path provenance");
        }
    }
}

#[tokio::test]
async fn prefix_rewrite_still_collapses_a_doubled_separator() {
    // Envoy's documented `prefix: /prefix` + `prefix_rewrite: /` pairing must
    // still forward `/prefix/etc` as `/etc`, not `//etc`.
    let config = json!({"rules": [{
        "match": {"uri": {"prefix": "/prefix"}},
        "destination": {"backend_host": "127.0.0.1", "backend_port": 8080},
        "rewrite": {"uri": "/", "match_prefix": "/prefix"}
    }]});
    let plugin = MeshRouteDispatch::new(&config).expect("prefix rewrite is admitted");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/prefix/etc".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(ctx.route_override_path.as_deref(), Some("/etc"));
}

#[tokio::test]
async fn redirect_prefix_rewrite_preserves_a_suffix_inside_a_segment() {
    // Redirects reuse the same join helper, so the Location path follows
    // literal prefix substitution too.
    let config = json!({"rules": [{
        "match": {"methods": ["GET"]},
        "redirect": {"uri": "/new", "match_prefix": "/prefix/old", "redirect_code": 302}
    }]});
    let plugin = MeshRouteDispatch::new(&config).expect("redirect is admitted");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/prefix/oldtail".to_string(),
    );
    match plugin.before_proxy(&mut ctx, &mut HashMap::new()).await {
        PluginResult::Reject { headers, .. } => {
            let location = headers.get("location").map(String::as_str);
            assert_eq!(location, Some("/newtail"));
        }
        other => panic!("expected redirect Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn redirect_prefix_rewrite_keeps_dot_names_literal_and_refuses_dot_segments() {
    let config = json!({"rules": [{
        "match": {"methods": ["GET"]},
        "redirect": {"uri": "/app", "match_prefix": "/public", "redirect_code": 302}
    }]});
    let plugin = MeshRouteDispatch::new(&config).expect("redirect is admitted");

    for (request_path, expected_status, expected_location) in [
        ("/public.env", 302, Some("/app.env")),
        ("/public.git/config", 302, Some("/app.git/config")),
        ("/public../admin", 400, None),
        ("/public./admin", 400, None),
        ("/public..", 400, None),
    ] {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            request_path.to_string(),
        );
        match plugin.before_proxy(&mut ctx, &mut HashMap::new()).await {
            PluginResult::Reject {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, expected_status, "{request_path}");
                assert_eq!(
                    headers.get("location").map(String::as_str),
                    expected_location,
                    "{request_path}"
                );
            }
            other => panic!("expected Reject for {request_path}, got {other:?}"),
        }
    }
}

fn assert_rendered_route_diagnostic(config: serde_json::Value, expected: &[&str]) {
    let error = MeshRouteDispatch::new(&config).expect_err("invalid route must be rejected");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    for fragment in expected {
        assert!(
            rendered.contains(fragment),
            "missing {fragment:?}: {rendered}"
        );
    }
    for fragment in ["MESH_DIAG", "mesh_diag", "8675309", "true"] {
        assert!(
            !rendered.contains(fragment),
            "disclosed {fragment:?}: {rendered}"
        );
    }
}

#[test]
fn mesh_route_rendered_match_errors_withhold_header_keys_and_patterns() {
    let cases = [
        (
            json!({"headers": {"'MESH_DIAG_KEY\"\\`\n": "MESH_DIAG_VALUE"}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.headers`",
                "not a valid HTTP header",
            ],
        ),
        (
            json!({"headers": {"'MESH_DIAG_KEY": "a", "'mesh_diag_key": "b"}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.headers`",
                "duplicate header",
            ],
        ),
        (
            json!({"headers": {"'MESH_DIAG_KEY": {"regex": "[MESH_DIAG_PATTERN"}}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.headers`",
                "`regex`",
                "invalid regex",
            ],
        ),
        (
            json!({"headers": {"'MESH_DIAG_KEY": {"prefix": ""}}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.headers`",
                "`prefix`",
                "must not be empty",
            ],
        ),
        (
            json!({"methods": [{"regex": "[MESH_DIAG_PATTERN"}]}),
            vec![
                "`mesh_route_dispatch.rules[0].match.methods[0].regex`",
                "invalid regex",
            ],
        ),
        (
            json!({"authority": {"regex": "[MESH_DIAG_PATTERN"}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.authority.regex`",
                "invalid or too complex",
            ],
        ),
        (
            json!({"uri": {"regex": "[MESH_DIAG_PATTERN"}}),
            vec![
                "`mesh_route_dispatch.rules[0].match.uri.regex`",
                "invalid or too complex",
            ],
        ),
        (
            json!({"methods": ["GET"], "ignore_uri_case": true}),
            vec![
                "`mesh_route_dispatch.rules[0].match.ignore_uri_case`",
                "requires a uri predicate",
            ],
        ),
    ];
    for (match_config, expected) in cases {
        assert_rendered_route_diagnostic(
            json!({"rules": [{
                "match": match_config,
                "destination": {"upstream_id": "MESH_DIAG_UPSTREAM"}
            }]}),
            &expected,
        );
    }
}

#[test]
fn mesh_route_rendered_action_errors_keep_fields_bounds_and_fixed_suggestions() {
    let cases = [
        (
            json!({"fault": {}}),
            vec!["`mesh_route_dispatch.rules[0].fault`", "`delay` or `abort`"],
        ),
        (
            json!({"rewrite": {}}),
            vec![
                "`mesh_route_dispatch.rules[0].rewrite`",
                "`uri` or `authority`",
            ],
        ),
        (
            json!({"fault": {"delay": {"duration_ms": 8675309, "percentage": 100}}}),
            vec![
                "`mesh_route_dispatch.rules[0].fault.delay.duration_ms`",
                "<= 60000",
                "<redacted scalar>",
            ],
        ),
        (
            json!({"fault": {"abort": {"percentage": 8675309, "status_code": 503}}}),
            vec![
                "`mesh_route_dispatch.rules[0].fault.abort.percentage`",
                "(0.0, 100.0]",
                "<redacted scalar>",
            ],
        ),
        (
            json!({"redirect": {"scheme": "'MESH_DIAG_SCHEME\"\\`"}}),
            vec![
                "`mesh_route_dispatch.rules[0].redirect.scheme`",
                "`http` or `https`",
            ],
        ),
    ];
    for (mut rule, expected) in cases {
        rule["match"] = json!({"methods": ["GET"]});
        rule["destination"] = json!({"upstream_id": "MESH_DIAG_UPSTREAM"});
        assert_rendered_route_diagnostic(json!({"rules": [rule]}), &expected);
    }
}

/// Issue #7789: the out-of-range message must state the documented half-open
/// range `(0.0, 100.0]`, never `[0.0, 100.0]`, because `0.0` is refused too.
#[test]
fn mesh_route_fault_percentage_errors_state_the_documented_half_open_range() {
    for action in ["delay", "abort"] {
        for percentage in [100.1, -1.0, 0.0] {
            let fault = if action == "delay" {
                json!({"delay": {"duration_ms": 1, "percentage": percentage}})
            } else {
                json!({"abort": {"status_code": 503, "percentage": percentage}})
            };
            let error = MeshRouteDispatch::new(&json!({"rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "api"},
                "fault": fault
            }]}))
            .expect_err("an out-of-range fault percentage is refused");
            assert!(
                error.contains(&format!(
                    "`mesh_route_dispatch.rules[0].fault.{action}.percentage`"
                )),
                "{error}"
            );
            assert!(
                !error.contains("[0.0, 100.0]"),
                "the message must not advertise 0.0 as valid: {error}"
            );
            if percentage == 0.0 {
                assert!(error.contains("must be > 0.0"), "{error}");
            } else {
                assert!(error.contains("must be in (0.0, 100.0]"), "{error}");
            }
        }
    }
}

#[tokio::test]
async fn mesh_route_dispatch_publishes_request_timeout_for_the_matched_rule_only() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [
            {
                "match": {"headers": {"x-variant": "timed"}},
                "destination": {"upstream_id": "timed"},
                "request_timeout_ms": 750
            },
            {
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "plain"}
            }
        ]
    }))
    .expect("request_timeout_ms is a valid rule field");

    let mut timed = ctx();
    let mut headers = HashMap::from([("x-variant".to_string(), "timed".to_string())]);
    let result = plugin.before_proxy(&mut timed, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(timed.route_override_request_timeout_ms, Some(750));

    // A request matching the sibling rule carries no route deadline.
    let mut plain = ctx();
    let result = plugin.before_proxy(&mut plain, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plain.route_override_upstream_id.as_deref(), Some("plain"));
    assert_eq!(plain.route_override_request_timeout_ms, None);
}

#[tokio::test]
async fn mesh_route_dispatch_timeout_only_rule_is_an_action_catch_all() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {},
            "destination": {"backend_host": "v1.svc", "backend_port": 8080},
            "request_timeout_ms": 500,
            "timeout_ms": 200
        }]
    }))
    .expect("a timeout-only rule is a route-action catch-all");

    let mut request = ctx();
    let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(request.route_override_request_timeout_ms, Some(500));
    assert_eq!(request.route_override_backend_read_timeout_ms, Some(200));
}

#[test]
fn mesh_route_dispatch_rejects_a_zero_request_timeout() {
    let error = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "api"},
            "request_timeout_ms": 0
        }]
    }))
    .expect_err("a zero total deadline is refused");
    assert!(
        error.contains("`mesh_route_dispatch.rules[0].request_timeout_ms`"),
        "{error}"
    );
}

#[test]
fn route_request_timeout_is_request_scoped_and_never_clones_the_proxy() {
    let proxy = test_proxy();
    let mut request = ctx();
    request.route_override_request_timeout_ms = Some(1_000);
    assert!(!request.has_route_overrides());
    let applied = request.apply_route_overrides(Arc::clone(&proxy));
    assert!(Arc::ptr_eq(&proxy, &applied));
    assert_eq!(
        applied.backend_read_timeout_ms,
        proxy.backend_read_timeout_ms
    );
}

#[test]
fn arming_a_route_request_timeout_anchors_a_non_grpc_deadline_at_receipt() {
    let mut request = ctx();
    let before = tokio::time::Instant::now();
    request.route_override_request_timeout_ms = Some(2_000);
    request.arm_route_request_deadline(false);
    let deadline = request
        .route_request_deadline_at()
        .expect("a non-gRPC request carries the route deadline");
    assert!(deadline <= before + std::time::Duration::from_millis(2_000));
    assert!(deadline > before + std::time::Duration::from_millis(1_000));
    // The gRPC deadline stays untouched for a non-gRPC request.
    assert_eq!(request.grpc_deadline_at(), None);

    // A request whose rule carries no deadline is unbounded.
    let mut untimed = ctx();
    untimed.arm_route_request_deadline(false);
    assert_eq!(untimed.route_request_deadline_at(), None);
}

#[test]
fn arming_a_route_request_timeout_folds_into_the_grpc_deadline() {
    // No client `grpc-timeout`: the route budget becomes the RPC deadline.
    let mut request = ctx();
    request.route_override_request_timeout_ms = Some(2_000);
    request.arm_route_request_deadline(true);
    assert_eq!(request.route_request_deadline_at(), None);
    let route_deadline = request
        .grpc_deadline_at()
        .expect("the route budget becomes the RPC deadline");

    // A tighter client deadline wins; the fold only ever shortens it.
    let mut tighter_client = ctx();
    tighter_client
        .headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    tighter_client
        .headers
        .insert("grpc-timeout".to_string(), "100m".to_string());
    let prepared =
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&[], &mut tighter_client);
    assert!(matches!(prepared, PluginResult::Continue));
    let client_deadline = tighter_client.grpc_deadline_at().expect("client deadline");
    tighter_client.route_override_request_timeout_ms = Some(2_000);
    tighter_client.arm_route_request_deadline(true);
    assert_eq!(tighter_client.grpc_deadline_at(), Some(client_deadline));

    // A looser client deadline is shortened to the route budget, and re-arming
    // is idempotent.
    let mut looser_client = ctx();
    looser_client
        .headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    looser_client
        .headers
        .insert("grpc-timeout".to_string(), "60S".to_string());
    let prepared =
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(&[], &mut looser_client);
    assert!(matches!(prepared, PluginResult::Continue));
    let client_deadline = looser_client.grpc_deadline_at().expect("client deadline");
    looser_client.route_override_request_timeout_ms = Some(2_000);
    looser_client.arm_route_request_deadline(true);
    let folded = looser_client.grpc_deadline_at().expect("folded deadline");
    assert!(folded < client_deadline);
    looser_client.arm_route_request_deadline(true);
    assert_eq!(looser_client.grpc_deadline_at(), Some(folded));
    assert!(route_deadline > tokio::time::Instant::now());
}

#[tokio::test]
async fn mesh_route_dispatch_publishes_attempt_timeout_for_the_matched_rule_only() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [
            {
                "match": {"headers": {"x-variant": "timed"}},
                "destination": {"upstream_id": "timed"},
                "timeout_ms": 400,
                "attempt_timeout_ms": 400
            },
            {
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "plain"}
            }
        ]
    }))
    .expect("attempt_timeout_ms is a valid rule field");

    let mut timed = ctx();
    let mut headers = HashMap::from([("x-variant".to_string(), "timed".to_string())]);
    let result = plugin.before_proxy(&mut timed, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(timed.route_override_attempt_timeout_ms, Some(400));
    assert_eq!(timed.route_override_backend_read_timeout_ms, Some(400));

    // A request matching the sibling rule carries no attempt budget.
    let mut plain = ctx();
    let result = plugin.before_proxy(&mut plain, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plain.route_override_upstream_id.as_deref(), Some("plain"));
    assert_eq!(plain.route_override_attempt_timeout_ms, None);
}

#[tokio::test]
async fn mesh_route_dispatch_attempt_timeout_only_rule_is_an_action_catch_all() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {},
            "destination": {"backend_host": "v1.svc", "backend_port": 8080},
            "attempt_timeout_ms": 250
        }]
    }))
    .expect("an attempt-timeout-only rule is a route-action catch-all");

    let mut request = ctx();
    let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(request.route_override_attempt_timeout_ms, Some(250));
    // Independent of the header/idle bound, which stays inherited.
    assert_eq!(request.route_override_backend_read_timeout_ms, None);
}

#[test]
fn mesh_route_dispatch_rejects_a_zero_attempt_timeout() {
    let error = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "api"},
            "attempt_timeout_ms": 0
        }]
    }))
    .expect_err("a zero attempt budget is refused");
    assert!(
        error.contains("`mesh_route_dispatch.rules[0].attempt_timeout_ms`"),
        "{error}"
    );
}

#[test]
fn route_attempt_timeout_is_request_scoped_and_never_clones_the_proxy() {
    let proxy = test_proxy();
    let mut request = ctx();
    request.route_override_attempt_timeout_ms = Some(1_000);
    assert!(!request.has_route_overrides());
    let applied = request.apply_route_overrides(Arc::clone(&proxy));
    assert!(Arc::ptr_eq(&proxy, &applied));
    assert_eq!(
        applied.backend_read_timeout_ms,
        proxy.backend_read_timeout_ms
    );
}

#[test]
fn arming_a_route_attempt_timeout_carries_the_budget_for_non_grpc() {
    let mut request = ctx();
    request.route_override_attempt_timeout_ms = Some(300);
    request.arm_route_request_deadline(false);
    assert_eq!(
        request.route_attempt_timeout(),
        Some(std::time::Duration::from_millis(300))
    );
    // The budget runs per attempt, so it arms no request-wide deadline, and a
    // non-gRPC request's RPC deadline stays untouched.
    assert_eq!(request.route_request_deadline_at(), None);
    assert_eq!(request.grpc_deadline_at(), None);

    // Without the field nothing is armed.
    let mut untimed = ctx();
    untimed.arm_route_request_deadline(false);
    assert_eq!(untimed.route_attempt_timeout(), None);
    assert_eq!(untimed.grpc_deadline_at(), None);
}

#[tokio::test(start_paused = true)]
async fn arming_a_route_attempt_timeout_folds_a_fresh_budget_into_the_grpc_deadline() {
    use std::time::Duration;

    // No client `grpc-timeout`: the attempt budget becomes the RPC deadline,
    // anchored when the rule is armed.
    let mut request = ctx();
    request.route_override_attempt_timeout_ms = Some(300);
    let armed_at = tokio::time::Instant::now();
    request.arm_route_request_deadline(true);
    assert_eq!(request.route_attempt_timeout(), None);
    assert_eq!(
        request.grpc_deadline_at(),
        Some(armed_at + Duration::from_millis(300))
    );

    // Between attempts the RPC falls back to its total budget (none here), and
    // the next attempt starts a FRESH budget rather than inheriting the rest of
    // the first one.
    tokio::time::advance(Duration::from_millis(250)).await;
    request.end_grpc_route_attempt();
    assert_eq!(request.grpc_deadline_at(), None);
    let retried_at = tokio::time::Instant::now();
    request.begin_grpc_route_attempt();
    assert_eq!(
        request.grpc_deadline_at(),
        Some(retried_at + Duration::from_millis(300))
    );

    // With a total `request` budget the total still wins once it is earlier
    // than the fresh attempt budget, and backoff is bounded by it alone.
    let mut both = ctx();
    let received_at = tokio::time::Instant::now();
    both.route_override_request_timeout_ms = Some(500);
    both.route_override_attempt_timeout_ms = Some(300);
    both.arm_route_request_deadline(true);
    let total = received_at + Duration::from_millis(500);
    assert!(both.grpc_deadline_at().expect("attempt budget") < total);
    tokio::time::advance(Duration::from_millis(400)).await;
    both.end_grpc_route_attempt();
    assert_eq!(both.grpc_deadline_at(), Some(total));
    both.begin_grpc_route_attempt();
    assert_eq!(both.grpc_deadline_at(), Some(total));

    // Re-arming a rule that no longer carries a budget restores the total.
    both.route_override_attempt_timeout_ms = None;
    both.arm_route_request_deadline(true);
    assert_eq!(both.grpc_deadline_at(), Some(total));
    both.begin_grpc_route_attempt();
    assert_eq!(both.grpc_deadline_at(), Some(total));
}

#[tokio::test(start_paused = true)]
async fn the_grpc_deadline_is_the_route_attempt_budget_only_while_it_binds() {
    use std::time::Duration;

    // With no other budget the attempt budget is the RPC deadline for each
    // attempt, and not between attempts.
    let mut request = ctx();
    request.route_override_attempt_timeout_ms = Some(300);
    request.arm_route_request_deadline(true);
    assert!(request.grpc_deadline_is_route_attempt_budget());
    request.end_grpc_route_attempt();
    assert!(!request.grpc_deadline_is_route_attempt_budget());
    request.begin_grpc_route_attempt();
    assert!(request.grpc_deadline_is_route_attempt_budget());

    // A total that ends first binds instead, and so does one that ends at the
    // same instant: the total wins a tie.
    let mut total_first = ctx();
    total_first.route_override_request_timeout_ms = Some(200);
    total_first.route_override_attempt_timeout_ms = Some(300);
    total_first.arm_route_request_deadline(true);
    assert!(!total_first.grpc_deadline_is_route_attempt_budget());
    let mut tie = ctx();
    tie.route_override_request_timeout_ms = Some(300);
    tie.route_override_attempt_timeout_ms = Some(300);
    tie.arm_route_request_deadline(true);
    assert!(!tie.grpc_deadline_is_route_attempt_budget());

    // A later attempt whose fresh budget outlasts the total is bound by the
    // total.
    let mut both = ctx();
    both.route_override_request_timeout_ms = Some(500);
    both.route_override_attempt_timeout_ms = Some(300);
    both.arm_route_request_deadline(true);
    assert!(both.grpc_deadline_is_route_attempt_budget());
    tokio::time::advance(Duration::from_millis(400)).await;
    both.end_grpc_route_attempt();
    both.begin_grpc_route_attempt();
    assert!(!both.grpc_deadline_is_route_attempt_budget());

    // A non-gRPC request never folds its budget into the RPC deadline.
    let mut plain = ctx();
    plain.route_override_attempt_timeout_ms = Some(300);
    plain.arm_route_request_deadline(false);
    assert!(!plain.grpc_deadline_is_route_attempt_budget());
}

#[tokio::test]
async fn mesh_route_dispatch_retry_only_rule_is_an_action_catch_all() {
    // The Gateway API translator emits a path-only HTTPRoute rule whose only
    // effect is its `retry` as an empty-match rule; it must admit and select
    // the policy for the requests it matches.
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {},
            "destination": {"backend_host": "v1.svc", "backend_port": 8080},
            "retry": {
                "max_retries": 2,
                "retryable_status_codes": [503],
                "backoff": {"fixed": {"delay_ms": 25}},
                "retry_on_connect_failure": true
            }
        }]
    }))
    .expect("a retry-only rule is a route-action catch-all");

    let mut request = ctx();
    let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    let retry = request
        .route_override_retry
        .clone()
        .flatten()
        .expect("the matched rule publishes its retry policy");
    assert_eq!(retry.max_retries, 2);
    assert_eq!(retry.retryable_status_codes, vec![503]);
    assert_eq!(
        retry.retryable_methods,
        RetryConfig::default().retryable_methods
    );
}

#[tokio::test]
async fn mesh_route_dispatch_retry_disabled_only_rule_is_an_action_catch_all() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [{
            "match": {},
            "destination": {"backend_host": "v1.svc", "backend_port": 8080},
            "retry_disabled": true
        }]
    }))
    .expect("a retry_disabled-only rule is a route-action catch-all");

    let mut request = ctx();
    let result = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    // `Some(None)` explicitly clears an inherited proxy retry policy.
    assert_eq!(request.route_override_retry, Some(None));
}

#[tokio::test]
async fn mesh_route_dispatch_publishes_retry_for_the_matched_rule_only() {
    let plugin = MeshRouteDispatch::new(&json!({
        "rules": [
            {
                "match": {"headers": {"x-variant": "retry"}},
                "destination": {"upstream_id": "retried"},
                "retry": {"max_retries": 1, "retryable_status_codes": [502]}
            },
            {
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "plain"}
            }
        ]
    }))
    .expect("retry is a valid rule field");

    let mut retried = ctx();
    let mut headers = HashMap::from([("x-variant".to_string(), "retry".to_string())]);
    let result = plugin.before_proxy(&mut retried, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let retry = retried
        .route_override_retry
        .clone()
        .flatten()
        .expect("the matched rule publishes its retry policy");
    assert_eq!(retry.max_retries, 1);

    // A request matching the sibling rule inherits the proxy policy untouched.
    let mut plain = ctx();
    let result = plugin.before_proxy(&mut plain, &mut HashMap::new()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plain.route_override_upstream_id.as_deref(), Some("plain"));
    assert_eq!(plain.route_override_retry, None);
}

// ── response policy on route-owned terminals (#5753) ──────────────────────

fn response_transform_keys(ctx: &RequestContext) -> Vec<String> {
    ctx.route_override_response_transform
        .as_deref()
        .map(|rules| rules.iter().map(|rule| rule.key.clone()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn redirect_publishes_the_matched_rule_response_transform() {
    // Gateway API `ResponseHeaderModifier` applies to responses the route
    // generates. The redirect answers the request itself, so the rule's
    // response list must be published before the 3xx is returned — otherwise
    // proxy core's rejection path has nothing to apply.
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Route", "value": "redirected"}
        ],
        "redirect": {"uri": "/new", "redirect_code": 302}
    }]}))
    .expect("redirect + response_transform is admitted");
    let mut request = ctx();
    match plugin.before_proxy(&mut request, &mut HashMap::new()).await {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 302);
            assert_eq!(headers.get("location").map(String::as_str), Some("/new"));
        }
        other => panic!("expected redirect Reject, got {other:?}"),
    }
    assert_eq!(response_transform_keys(&request), ["x-route"]);
    assert!(request.route_override_response_transform_published);
    // A redirect never dispatches, so it must not publish a destination.
    assert!(request.route_override_upstream_id.is_none());
    assert!(request.route_override_backend_host.is_none());
    assert!(request.route_override_request_transform.is_none());
}

#[tokio::test]
async fn fault_abort_publishes_the_matched_rule_response_transform() {
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "x"},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Route", "value": "faulted"}
        ],
        "fault": {"abort": {"status_code": 503, "percentage": 100.0}}
    }]}))
    .expect("fault + response_transform is admitted");
    let mut request = ctx();
    match plugin.before_proxy(&mut request, &mut HashMap::new()).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 503),
        other => panic!("expected fault Reject, got {other:?}"),
    }
    assert_eq!(response_transform_keys(&request), ["x-route"]);
    assert!(request.route_override_response_transform_published);
    // An aborted request never reaches backend dispatch.
    assert!(request.route_override_upstream_id.is_none());
}

#[tokio::test]
async fn later_redirect_instance_replaces_an_earlier_response_transform() {
    // Multiple effective dispatch instances run in order on one request. A
    // later matching instance owns the answer, so its redirect must carry its
    // OWN response list — or none — never the earlier instance's.
    let earlier = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "x"},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Earlier", "value": "1"}
        ]
    }]}))
    .expect("earlier instance");
    let replacing = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Later", "value": "1"}
        ],
        "redirect": {"uri": "/new", "redirect_code": 302}
    }]}))
    .expect("replacing instance");
    let clearing = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "redirect": {"uri": "/new", "redirect_code": 302}
    }]}))
    .expect("clearing instance");

    let mut replaced = ctx();
    let mut headers = HashMap::new();
    assert!(matches!(
        earlier.before_proxy(&mut replaced, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(response_transform_keys(&replaced), ["x-earlier"]);
    assert!(matches!(
        replacing.before_proxy(&mut replaced, &mut headers).await,
        PluginResult::Reject {
            status_code: 302,
            ..
        }
    ));
    assert_eq!(response_transform_keys(&replaced), ["x-later"]);
    assert!(replaced.route_override_response_transform_published);

    let mut cleared = ctx();
    let mut headers = HashMap::new();
    let _ = earlier.before_proxy(&mut cleared, &mut headers).await;
    assert!(matches!(
        clearing.before_proxy(&mut cleared, &mut headers).await,
        PluginResult::Reject {
            status_code: 302,
            ..
        }
    ));
    assert!(
        cleared.route_override_response_transform.is_none(),
        "a redirect rule without a response list must clear the earlier one"
    );
    assert!(!cleared.route_override_response_transform_published);
}

#[tokio::test]
async fn node_waypoint_authz_denial_carries_no_route_response_transform() {
    // A NodeWaypoint authorization 403 is a security denial, not a response
    // the matched rule generates: tenant route response policy must never
    // decorate it, including a list an earlier instance published.
    let earlier = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "stable"},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Earlier", "value": "1"}
        ]
    }]}))
    .expect("earlier instance");
    let denied = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "canary"},
        "response_transform": [
            {"operation": "update", "target": "header", "key": "X-Route", "value": "1"}
        ]
    }]}))
    .expect("denied instance");
    let mut request = ctx();
    request.metadata.insert(
        "mesh_authz.node_waypoint_authorized_upstream_id".to_string(),
        "stable".to_string(),
    );
    let mut headers = HashMap::new();
    assert!(matches!(
        earlier.before_proxy(&mut request, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(response_transform_keys(&request), ["x-earlier"]);

    match denied.before_proxy(&mut request, &mut headers).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("unauthorized NodeWaypoint override must reject, got {other:?}"),
    }
    assert!(
        request.route_override_response_transform.is_none(),
        "a security denial must not carry route response headers"
    );
    assert!(!request.route_override_response_transform_published);
}

// ── plugin-review hardening: operand grammar, Host ownership, observability,
//    shared compiled policy, Istio match parity ─────────────────────────────

fn redirect_rule(redirect: serde_json::Value) -> serde_json::Value {
    json!({"rules": [{"match": {"methods": ["GET"]}, "redirect": redirect}]})
}

fn rewrite_rule(rewrite: serde_json::Value) -> serde_json::Value {
    json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "api"},
        "rewrite": rewrite
    }]})
}

#[test]
fn redirect_and_authority_operands_must_be_url_grammar() {
    // Each of these was admitted and then corrupted `Location` / `Host`, or
    // answered 400 on every matching request (mesh_route_dispatch-CLAUDE-1).
    for (config, needle) in [
        (
            redirect_rule(json!({"uri": "new"})),
            "redirect.uri` must be an absolute path",
        ),
        (
            redirect_rule(json!({"uri": "/%2e%2e/admin"})),
            "redirect.uri` path is not canonical",
        ),
        (
            redirect_rule(json!({"uri": "/a\\b"})),
            "redirect.uri` path is not canonical",
        ),
        (
            redirect_rule(json!({"uri": "/new#frag"})),
            "redirect.uri` must not contain a fragment",
        ),
        (
            redirect_rule(json!({"uri": "/new?x=1", "match_prefix": "/old"})),
            "redirect.uri` must not carry a query",
        ),
        (
            redirect_rule(json!({"authority": "a/b"})),
            "redirect.authority` must be `host` or `host:port`",
        ),
        (
            redirect_rule(json!({"authority": "user@host.example"})),
            "redirect.authority` must be `host` or `host:port`",
        ),
        (
            redirect_rule(json!({"authority": "host.example:0"})),
            "redirect.authority` must be `host` or `host:port`",
        ),
        (
            redirect_rule(json!({"authority": "::1"})),
            "redirect.authority` must be `host` or `host:port`",
        ),
        (
            rewrite_rule(json!({"authority": "backend/internal"})),
            "rewrite.authority` must be `host` or `host:port`",
        ),
        (
            rewrite_rule(json!({"authority": "user@backend"})),
            "rewrite.authority` must be `host` or `host:port`",
        ),
        (
            rewrite_rule(json!({"authority": "[::1"})),
            "rewrite.authority` must be `host` or `host:port`",
        ),
    ] {
        let err = MeshRouteDispatch::new(&config)
            .expect_err(&format!("{config} must be refused at construction"));
        assert!(err.contains(needle), "{config}: got {err}");
    }

    for config in [
        redirect_rule(json!({"uri": "/new?x=1"})),
        redirect_rule(json!({"uri": "/", "match_prefix": ""})),
        redirect_rule(json!({"authority": "[::1]:8443"})),
        redirect_rule(json!({"authority": "api.example.com:8080"})),
        rewrite_rule(json!({"authority": "internal.svc:8443"})),
        rewrite_rule(json!({"authority": "[2001:db8::10]:8080"})),
        rewrite_rule(json!({"authority": "backend_internal.example"})),
    ] {
        MeshRouteDispatch::new(&config).unwrap_or_else(|err| panic!("{config}: {err}"));
    }
}

/// Stand-in for any earlier plugin that legitimately owns the forwarded Host
/// (mesh_route_dispatch-SOL-2). It runs before the dispatch block.
struct EarlierHostPolicy;

#[async_trait::async_trait]
impl Plugin for EarlierHostPolicy {
    fn name(&self) -> &str {
        "custom_earlier_host_policy"
    }

    fn priority(&self) -> u16 {
        2990
    }

    fn modifies_request_headers(&self) -> bool {
        true
    }

    async fn before_proxy(
        &self,
        _ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        headers.insert("host".to_string(), "tenant-a.internal".to_string());
        PluginResult::Continue
    }
}

/// The clone-path request a header-modifying chain sees: `ctx.headers` keeps
/// the client's original Host while the chain threads a cloned map.
fn clone_path_request() -> (RequestContext, HashMap<String, String>) {
    let mut request = ctx();
    request.headers = HashMap::from([("host".to_string(), "public.example".to_string())]);
    let headers = request.headers.clone();
    (request, headers)
}

#[tokio::test]
async fn non_authority_rule_keeps_an_earlier_plugins_host() {
    let dispatch = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"backend_host": "backend.internal", "backend_port": 8080}
    }]}))
    .expect("dispatch config");
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(EarlierHostPolicy), Arc::new(dispatch)];
    let (mut request, mut headers) = clone_path_request();

    let result = ferrum_edge::_test_support::run_before_proxy_hooks_for_test(
        &plugins,
        &mut request,
        &mut headers,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(
        request.route_override_backend_host.as_deref(),
        Some("backend.internal")
    );
    assert_eq!(
        headers.get("host").map(String::as_str),
        Some("tenant-a.internal"),
        "a rule without an authority rewrite must not restore the client Host over \
         another plugin's Host policy"
    );
}

#[tokio::test]
async fn later_rule_undoes_only_the_dispatchers_own_host_rewrite() {
    let rewriting = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "internal"},
        "rewrite": {"authority": "internal.svc"}
    }]}))
    .expect("rewriting instance");
    let plain = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "other"}
    }]}))
    .expect("plain instance");
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(EarlierHostPolicy),
        Arc::new(rewriting),
        Arc::new(plain),
    ];
    let (mut request, mut headers) = clone_path_request();

    let result = ferrum_edge::_test_support::run_before_proxy_hooks_for_test(
        &plugins,
        &mut request,
        &mut headers,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue), "got {result:?}");
    assert_eq!(request.route_override_upstream_id.as_deref(), Some("other"));
    assert!(request.route_override_authority.is_none());
    assert_eq!(
        headers.get("host").map(String::as_str),
        Some("tenant-a.internal"),
        "the stale dispatcher rewrite is undone back to the Host that was live before it"
    );
}

#[tokio::test]
async fn matched_rule_publishes_index_and_name_metadata() {
    use ferrum_edge::plugins::mesh_route_dispatch::{
        RULE_INDEX_METADATA_KEY, RULE_NAME_METADATA_KEY,
    };
    use ferrum_edge::plugins::utils::metadata_redaction::metadata_value_is_redacted_with;

    let plugin = MeshRouteDispatch::new(&json!({"rules": [
        {
            "name": "canary",
            "match": {"headers": {"x-canary": "1"}},
            "destination": {"upstream_id": "canary"}
        },
        {"match": {"methods": ["GET"]}, "destination": {"upstream_id": "stable"}}
    ]}))
    .expect("named rules");

    let mut request = ctx();
    let mut headers = HashMap::from([("x-canary".to_string(), "1".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut request, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        request
            .metadata
            .get(RULE_INDEX_METADATA_KEY)
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        request
            .metadata
            .get(RULE_NAME_METADATA_KEY)
            .map(String::as_str),
        Some("canary")
    );

    // A later unnamed match replaces the index and withdraws the stale name.
    let mut headers = HashMap::new();
    assert!(matches!(
        plugin.before_proxy(&mut request, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        request
            .metadata
            .get(RULE_INDEX_METADATA_KEY)
            .map(String::as_str),
        Some("1")
    );
    assert!(!request.metadata.contains_key(RULE_NAME_METADATA_KEY));

    // Both keys are reviewed log fields, not redacted by default.
    for key in [RULE_INDEX_METADATA_KEY, RULE_NAME_METADATA_KEY] {
        assert!(!metadata_value_is_redacted_with(key, &[], &[]), "{key}");
    }
}

#[tokio::test]
async fn redirect_carries_match_metadata_but_a_node_waypoint_veto_does_not() {
    use ferrum_edge::plugins::mesh_route_dispatch::{
        RULE_INDEX_METADATA_KEY, RULE_NAME_METADATA_KEY,
    };

    let redirect = MeshRouteDispatch::new(&json!({"rules": [{
        "name": "moved",
        "match": {"methods": ["GET"]},
        "redirect": {"uri": "/new", "redirect_code": 302}
    }]}))
    .expect("redirect rule");
    let mut redirected = ctx();
    assert!(matches!(
        redirect
            .before_proxy(&mut redirected, &mut HashMap::new())
            .await,
        PluginResult::Reject {
            status_code: 302,
            ..
        }
    ));
    assert_eq!(
        redirected
            .metadata
            .get(RULE_NAME_METADATA_KEY)
            .map(String::as_str),
        Some("moved")
    );

    let vetoed = MeshRouteDispatch::new(&json!({"rules": [{
        "name": "canary",
        "match": {"methods": ["GET"]},
        "destination": {"upstream_id": "canary"}
    }]}))
    .expect("vetoed rule");
    let mut denied = ctx();
    denied.metadata.insert(
        "mesh_authz.node_waypoint_authorized_upstream_id".to_string(),
        "stable".to_string(),
    );
    assert!(matches!(
        vetoed.before_proxy(&mut denied, &mut HashMap::new()).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert!(!denied.metadata.contains_key(RULE_INDEX_METADATA_KEY));
    assert!(!denied.metadata.contains_key(RULE_NAME_METADATA_KEY));
}

#[test]
fn rule_name_is_a_bounded_printable_token() {
    let named = |name: serde_json::Value| {
        json!({"rules": [{
            "name": name,
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "api"}
        }]})
    };
    for bad in [json!(""), json!("has space"), json!("x".repeat(129))] {
        let err = MeshRouteDispatch::new(&named(bad.clone()))
            .expect_err(&format!("name {bad} must be refused"));
        assert!(err.contains("rules[0].name"), "{bad}: {err}");
    }
    MeshRouteDispatch::new(&named(json!("ns/vs:route-1"))).expect("printable label");
}

#[tokio::test]
async fn matched_rule_shares_its_compiled_tls_and_retry_policy() {
    // mesh_route_dispatch-CLAUDE-3: a match publishes the policy compiled at
    // load (a refcount bump), never a per-request deep clone.
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"methods": ["GET"]},
        "destination": {
            "backend_host": "api.internal",
            "backend_port": 443,
            "backend_tls": {"sni": "api.internal", "san_allow_list": ["api.internal"]}
        },
        "retry": {"max_retries": 2, "retryable_status_codes": [503]}
    }]}))
    .expect("tls + retry rule");

    let mut first = ctx();
    let mut second = ctx();
    let _ = plugin.before_proxy(&mut first, &mut HashMap::new()).await;
    let _ = plugin.before_proxy(&mut second, &mut HashMap::new()).await;

    let (Some(first_tls), Some(second_tls)) = (
        first.route_override_resolved_tls.as_ref(),
        second.route_override_resolved_tls.as_ref(),
    ) else {
        panic!("both requests must publish the rule TLS");
    };
    assert!(Arc::ptr_eq(first_tls, second_tls));
    let first_retry = first
        .route_override_retry
        .clone()
        .flatten()
        .expect("first retry");
    let second_retry = second
        .route_override_retry
        .clone()
        .flatten()
        .expect("second retry");
    assert!(Arc::ptr_eq(&first_retry, &second_retry));

    // The baked effective proxy still carries the policy by value.
    let effective = first.apply_route_overrides(test_proxy());
    assert_eq!(effective.resolved_tls.sni.as_deref(), Some("api.internal"));
    assert_eq!(
        effective.retry.as_ref().map(|retry| retry.max_retries),
        Some(2)
    );
}

#[tokio::test]
async fn without_headers_vetoes_only_a_present_matching_header() {
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {
            "methods": ["GET"],
            "without_headers": {
                "X-Legacy": {"regex": ".*"},
                "x-env": "prod"
            }
        },
        "destination": {"upstream_id": "modern"}
    }]}))
    .expect("without_headers rule");

    for (headers, routed) in [
        (vec![], true),
        (vec![("x-env", "dev")], true),
        (vec![("x-legacy", "")], false),
        (vec![("x-legacy", "1")], false),
        (vec![("x-env", "prod")], false),
    ] {
        let mut request = ctx();
        let mut headers: HashMap<String, String> = headers
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        let _ = plugin.before_proxy(&mut request, &mut headers).await;
        assert_eq!(
            request.route_override_upstream_id.is_some(),
            routed,
            "{headers:?}"
        );
    }

    let err = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"without_headers": {"x bad": "1"}},
        "destination": {"upstream_id": "modern"}
    }]}))
    .expect_err("an invalid negated header name can never be evaluated");
    assert!(err.contains("match.without_headers"), "got {err}");
}

#[tokio::test]
async fn query_param_string_match_supports_prefix_and_full_regex() {
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"query_params": {
            "tier": {"prefix": "gold"},
            "build": {"regex": "v[0-9]+"},
            "lang": "en"
        }},
        "destination": {"upstream_id": "matched"}
    }]}))
    .expect("query StringMatch rule");
    for (query, routed) in [
        ("tier=gold-1&build=v12&lang=en", true),
        ("tier=silver&build=v12&lang=en", false),
        ("tier=gold&build=v12x&lang=en", false),
        ("tier=gold&build=v1&lang=fr", false),
        ("tier=gold&lang=en", false),
    ] {
        let mut request = ctx();
        request.set_raw_query_string(query.to_string());
        let _ = plugin.before_proxy(&mut request, &mut HashMap::new()).await;
        assert_eq!(
            request.route_override_upstream_id.is_some(),
            routed,
            "{query}"
        );
    }

    let err = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"query_params": {"tier": {"prefix": ""}}},
        "destination": {"upstream_id": "matched"}
    }]}))
    .expect_err("an empty query prefix would match every value");
    assert!(err.contains("match.query_params"), "got {err}");
}

#[tokio::test]
async fn port_predicate_reads_only_trusted_port_provenance() {
    let plugin = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"port": 8080},
        "destination": {"upstream_id": "port-8080"}
    }]}))
    .expect("port rule");

    let mut listener = ctx();
    listener.frontend_listen_port = Some(8080);
    let _ = plugin
        .before_proxy(&mut listener, &mut HashMap::new())
        .await;
    assert_eq!(
        listener.route_override_upstream_id.as_deref(),
        Some("port-8080")
    );

    // Capture rewrote the accept socket: the original destination wins.
    let mut captured = ctx();
    captured.frontend_listen_port = Some(15001);
    captured.orig_dst = Some("10.0.0.7:8080".parse().expect("socket addr"));
    let _ = plugin
        .before_proxy(&mut captured, &mut HashMap::new())
        .await;
    assert_eq!(
        captured.route_override_upstream_id.as_deref(),
        Some("port-8080")
    );

    // A Host header naming the port is not port provenance.
    let mut spoofed = ctx();
    spoofed.frontend_listen_port = Some(9090);
    let mut headers = HashMap::from([("host".to_string(), "api.example:8080".to_string())]);
    let _ = plugin.before_proxy(&mut spoofed, &mut headers).await;
    assert!(spoofed.route_override_upstream_id.is_none());

    let mut unknown = ctx();
    let _ = plugin.before_proxy(&mut unknown, &mut HashMap::new()).await;
    assert!(unknown.route_override_upstream_id.is_none());

    let err = MeshRouteDispatch::new(&json!({"rules": [{
        "match": {"port": 0},
        "destination": {"upstream_id": "port-8080"}
    }]}))
    .expect_err("port 0 can never be addressed");
    assert!(err.contains("match.port"), "got {err}");
}

#[test]
fn redirect_uri_query_admits_only_printable_ascii() {
    // PR6821-SOL-3: a raw control byte in the redirect's own query passed
    // admission and made the response silently drop `Location`.
    for uri in [
        "/new?x=\u{0}",
        "/new?x=\u{7}",
        "/new?x=\u{7f}",
        "/new?x=caf\u{e9}",
    ] {
        let err = MeshRouteDispatch::new(&redirect_rule(json!({"uri": uri})))
            .expect_err(&format!("{uri:?} must be refused"));
        assert!(
            err.contains("redirect.uri` must contain only printable ASCII"),
            "{uri:?}: {err}"
        );
    }
    MeshRouteDispatch::new(&redirect_rule(json!({"uri": "/new?x=%00&name=caf%C3%A9"})))
        .expect("percent-encoded query text is kept verbatim");
}

/// Issue #7735: a scheme-default port embedded in the redirect `authority`
/// (configured or inherited from the request) is omitted from `Location`
/// exactly like the equivalent `port` field, while a non-default port is kept
/// and the original query is preserved.
#[tokio::test]
async fn redirect_omits_a_scheme_default_port_embedded_in_the_authority() {
    async fn location(redirect: serde_json::Value, host: &str) -> String {
        let plugin = MeshRouteDispatch::new(&json!({"rules": [{"redirect": redirect}]}))
            .expect("redirect is admitted");
        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/a".to_string());
        ctx.set_raw_query_string("filter=blue".to_string());
        let mut headers = HashMap::from([("host".to_string(), host.to_string())]);
        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Reject { headers, .. } => headers
                .get("location")
                .cloned()
                .expect("redirect carries a Location"),
            other => panic!("expected redirect Reject, got {other:?}"),
        }
    }

    // Explicit authority: embedded default port and the port field agree.
    for redirect in [
        json!({"scheme": "https", "authority": "reviews.test:443", "uri": "/new"}),
        json!({"scheme": "https", "authority": "reviews.test", "port": 443, "uri": "/new"}),
    ] {
        assert_eq!(
            location(redirect.clone(), "store.test:80").await,
            "https://reviews.test/new?filter=blue",
            "{redirect}"
        );
    }
    assert_eq!(
        location(
            json!({"scheme": "http", "authority": "reviews.test:80"}),
            "store.test"
        )
        .await,
        "http://reviews.test/a?filter=blue"
    );
    // Bracketed IPv6.
    assert_eq!(
        location(
            json!({"scheme": "https", "authority": "[2001:db8::1]:443", "uri": "/new"}),
            "store.test"
        )
        .await,
        "https://[2001:db8::1]/new?filter=blue"
    );
    // A non-default port, or another scheme's default, is kept.
    assert_eq!(
        location(
            json!({"scheme": "https", "authority": "reviews.test:8543", "uri": "/new"}),
            "store.test"
        )
        .await,
        "https://reviews.test:8543/new?filter=blue"
    );
    assert_eq!(
        location(
            json!({"scheme": "https", "authority": "reviews.test:80", "uri": "/new"}),
            "store.test"
        )
        .await,
        "https://reviews.test:80/new?filter=blue"
    );
    assert_eq!(
        location(
            json!({"scheme": "https", "authority": "[2001:db8::1]:8543"}),
            "store.test"
        )
        .await,
        "https://[2001:db8::1]:8543/a?filter=blue"
    );
    // Inherited request authority.
    assert_eq!(
        location(json!({"scheme": "https", "uri": "/new"}), "store.test:443").await,
        "https://store.test/new?filter=blue"
    );
    assert_eq!(
        location(json!({"scheme": "https", "uri": "/new"}), "store.test:80").await,
        "https://store.test:80/new?filter=blue"
    );
}
