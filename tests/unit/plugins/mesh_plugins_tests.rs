use std::collections::HashMap;
use std::sync::Arc;

use ferrum_edge::ConsumerIndex;
use ferrum_edge::config::types::{BackendScheme, Proxy};
use ferrum_edge::identity::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::MeshTrafficDirection;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, ConditionMatch, MeshConfig, MeshPolicy, MeshRequestAuthentication, MeshRule,
    MeshService, PolicyAction, PolicyScope, PrincipalMatch, RequestMatch, ServicePort,
    ServiceTargetPort, Workload, WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::plugins::mesh::authz::MeshAuthz;
use ferrum_edge::plugins::mesh::workload_metrics::{
    EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES_KEY, MAX_EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES, WorkloadMetrics,
};
use ferrum_edge::plugins::request_transformer::RequestTransformer;
use ferrum_edge::plugins::{
    HboneReuseContext, Plugin, PluginFailurePolicy, PluginHttpClient, PluginResult, RequestContext,
    StreamConnectionContext, available_plugins, create_plugin, plugin_failure_policy,
};
use serde_json::json;

fn allow_client_policy(action: PolicyAction) -> MeshPolicy {
    MeshPolicy {
        name: "client-policy".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector::default(),
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/client".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action,
        }],
    }
}

fn allow_ztunnel_policy() -> MeshPolicy {
    MeshPolicy {
        name: "ztunnel-policy".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector::default(),
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/ztunnel".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    }
}

fn allow_host_policy(host: &str) -> MeshPolicy {
    MeshPolicy {
        name: "host-policy".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector::default(),
        },
        rules: vec![MeshRule {
            from: Vec::new(),
            to: vec![RequestMatch {
                hosts: vec![host.to_string()],
                ..RequestMatch::default()
            }],
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    }
}

fn request_context(source: Option<&str>) -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
    ctx.peer_spiffe_id = source.map(|id| SpiffeId::new(id).expect("valid spiffe id"));
    ctx
}

fn hbone_relay_request_context(
    peer: &str,
    baggage: Option<&str>,
    backend_host: &str,
    backend_port: u16,
) -> RequestContext {
    let mut ctx = request_context(Some(peer));
    ctx.method = "CONNECT".to_string();
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    if let Some(baggage) = baggage {
        ctx.headers
            .insert("baggage".to_string(), baggage.to_string());
    }
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "default",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": backend_host,
            "backend_port": backend_port
        }))
        .expect("relay proxy"),
    ));
    ctx
}

/// Assertor allow-list used by the Ambient / ServiceWaypoint fixtures below.
///
/// Issue #4274 made a bare `ztunnel` entry grant SAME-NAMESPACE assertion only,
/// so an `ferrum-system` ztunnel asserting an application-namespace workload
/// must now be pinned with an explicit contract. These fixtures are about pod
/// UID binding and destination-scope resolution, not about the assertor
/// relation, so they pin it; the unpinned cross-namespace refusal has its own
/// regressions (`mesh_authz_bare_service_account_assertor_cannot_cross_namespaces`
/// and friends).
fn ambient_ztunnel_assertors() -> serde_json::Value {
    json!([{
        "assertor": "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        "scope": "mesh_wide",
    }])
}

fn ambient_udp_request_context(peer: &str, baggage: Option<&str>) -> RequestContext {
    let mut ctx = hbone_relay_request_context(peer, baggage, "10.0.0.20", 53);
    ctx.metadata
        .insert("hbone_datagram".to_string(), "udp".to_string());
    ctx
}

fn service_waypoint_byte_stream_request_context(
    peer: &str,
    baggage: Option<&str>,
    backend_host: &str,
) -> RequestContext {
    hbone_relay_request_context(peer, baggage, backend_host, 8080)
}

fn ambient_udp_source_scoping_slice() -> MeshSlice {
    let workload = Workload {
        spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "api".to_string())]),
            namespace: None,
        },
        service_name: "api".to_string(),
        service_namespace: None,
        addresses: vec!["10.0.0.20".to_string()],
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: "default".to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("client".to_string()),
        pod_uid: Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };
    MeshSlice {
        namespace: "default".to_string(),
        mesh_policies: vec![
            policy_with_scope(
                "api-deny",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::from([("app".to_string(), "api".to_string())]),
                        namespace: Some("default".to_string()),
                    },
                },
                PolicyAction::Deny,
            ),
            policy_with_scope("mesh-allow", PolicyScope::MeshWide, PolicyAction::Allow),
        ],
        workloads: vec![workload.clone()],
        ambient_udp_source_workloads: vec![workload],
        ..MeshSlice::default()
    }
}

fn stream_context() -> StreamConnectionContext {
    StreamConnectionContext::new(
        "127.0.0.1".to_string(),
        "127.0.0.1".to_string(),
        "tcp-proxy".to_string(),
        None,
        15443,
        BackendScheme::Tcps,
        Arc::new(ConsumerIndex::new(&[])),
    )
}

#[test]
fn mesh_config_normalize_lowercases_policy_hosts() {
    let mut mesh = MeshConfig {
        mesh_policies: vec![allow_host_policy("Api.Example.Com")],
        ..MeshConfig::default()
    };

    mesh.normalize();

    assert_eq!(
        mesh.mesh_policies[0].rules[0].to[0].hosts,
        vec!["api.example.com"]
    );
}

#[tokio::test]
async fn mesh_authz_service_account_conditions_distinguish_accounts_in_namespace_sa() {
    let identities = [
        ("sa", "backend"),
        ("sa", "frontend"),
        ("sa", "sa"),
        ("default", "backend"),
    ];
    for (policy_namespace, policy_account) in identities {
        let mut policy = allow_client_policy(PolicyAction::Allow);
        policy.rules[0].from.clear();
        policy.rules[0].when = vec![ConditionMatch {
            key: "source.serviceAccount".to_string(),
            values: vec![format!("{policy_namespace}/{policy_account}")],
            not_values: Vec::new(),
        }];
        let plugin = MeshAuthz::new(&json!({ "mesh_policies": [policy] })).unwrap();

        for (namespace, account) in identities {
            let principal = format!("spiffe://cluster.local/ns/{namespace}/sa/{account}");
            let allowed = (namespace, account) == (policy_namespace, policy_account);
            let mut http = request_context(Some(&principal));
            let mut stream = stream_context();
            stream.authenticated_identity = Some(principal.clone());
            stream.tls_client_cert_der = Some(Arc::new(vec![1, 2, 3]));

            for result in [
                plugin.authorize(&mut http).await,
                plugin.on_stream_connect(&mut stream).await,
            ] {
                if allowed {
                    assert!(
                        matches!(result, PluginResult::Continue),
                        "{principal}: {result:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            result,
                            PluginResult::Reject {
                                status_code: 403,
                                ..
                            }
                        ),
                        "{principal} must not match {policy_namespace}/{policy_account}: {result:?}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn workload_metrics_preserves_service_accounts_in_namespace_sa() {
    let plugin = WorkloadMetrics::new(&json!({})).unwrap();
    for account in ["backend", "frontend", "sa"] {
        let principal = format!("spiffe://cluster.local/ns/sa/sa/{account}");
        let mut http = request_context(Some(&principal));
        let mut headers = HashMap::new();
        plugin.before_proxy(&mut http, &mut headers).await;
        let mut stream = stream_context();
        stream.authenticated_identity = Some(principal);
        stream.tls_client_cert_der = Some(Arc::new(vec![1, 2, 3]));
        plugin.on_stream_connect(&mut stream).await;

        for metadata in [&http.metadata, stream.metadata.as_ref().unwrap()] {
            assert_eq!(
                metadata.get("mesh.source.namespace").map(String::as_str),
                Some("sa")
            );
            assert_eq!(
                metadata
                    .get("mesh.source.service_account")
                    .map(String::as_str),
                Some(account)
            );
        }
    }
}

#[test]
fn mesh_plugins_are_registered() {
    let available = available_plugins();
    assert!(available.contains(&"mesh_authz"));
    assert!(available.contains(&"mesh_outbound_registry"));
    assert!(available.contains(&"workload_metrics"));
    assert_eq!(
        plugin_failure_policy("mesh_authz"),
        Some(PluginFailurePolicy::FailClosed)
    );
    assert_eq!(
        plugin_failure_policy("mesh_outbound_registry"),
        Some(PluginFailurePolicy::FailClosed)
    );
    assert!(create_plugin("mesh_authz", &json!({})).unwrap().is_some());
    assert!(
        create_plugin("mesh_outbound_registry", &json!({"registry": []}))
            .unwrap()
            .is_some()
    );
    assert!(
        create_plugin("workload_metrics", &json!({}))
            .unwrap()
            .is_some()
    );
}

#[test]
fn mesh_outbound_registry_rejects_zero_listen_port_via_create_plugin() {
    // Match on Err so we never require Debug on `Arc<dyn Plugin>` (Ok arm).
    let err = match create_plugin(
        "mesh_outbound_registry",
        &json!({
            "registry": ["reviews.svc"],
            "outbound_listen_ports": [0],
        }),
    ) {
        Ok(_) => panic!("port 0 must fail closed at construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("outbound_listen_ports"),
        "unexpected error: {err}"
    );
}

#[test]
fn mesh_outbound_registry_metric_contract_matches_docs_and_help() {
    // Keep operator docs, OpenAPI wording, and the exported HELP text aligned
    // on the intentional bounded host buckets (not per-destination admits).
    let configuration = include_str!("../../../docs/configuration.md");
    let mesh = include_str!("../../../docs/mesh.md");
    let plugins = include_str!("../../../docs/plugins.md");
    let dashboards = include_str!("../../../charts/ferrum-mesh/dashboards/README.md");
    for doc in [configuration, mesh, plugins, dashboards] {
        assert!(doc.contains("<admit_explicit>"));
        assert!(doc.contains("<admit_wildcard>"));
        assert!(doc.contains("<denied>"));
        assert!(
            !doc.contains("actual destination only for `admit`")
                && !doc.contains("uses the actual destination as the `host` label")
                && !doc.contains("admit decisions report the\n  real destination"),
            "docs must not claim per-destination admit host labels"
        );
    }

    // Force the series into the scrape output so HELP is rendered.
    ferrum_edge::plugins::prometheus_metrics::global_registry()
        .record_mesh_outbound_registry_decision("metric-contract-ns", "<admit_explicit>", "admit");
    let rendered = ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
    assert!(
        rendered.contains(
            "# HELP ferrum_mesh_outbound_registry_decisions_total Mesh outbound registry decisions with bounded host buckets (<admit_explicit>, <admit_wildcard>, <denied>)."
        ),
        "HELP must name the bounded host buckets; got:\n{rendered}"
    );
}

/// The `host` label has two admit buckets, so ranking or counting admitted
/// hosts on the dashboard would present the buckets as destinations.
#[test]
fn egress_scope_dashboard_does_not_present_admit_buckets_as_destinations() {
    let dashboard: serde_json::Value = serde_json::from_str(include_str!(
        "../../../charts/ferrum-mesh/dashboards/egress-scope.json"
    ))
    .expect("egress-scope dashboard JSON");
    let by_host: Vec<(&str, &str)> = dashboard["panels"]
        .as_array()
        .expect("panels")
        .iter()
        .flat_map(|panel| {
            let title = panel["title"].as_str().expect("title");
            panel["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .map(move |target| (title, target["expr"].as_str().expect("expr")))
        })
        .filter(|(_, expr)| expr.contains("decision=\"admit\"") && expr.contains("by (host"))
        .collect();
    let [(title, expr)] = by_host.as_slice() else {
        panic!("one panel must split admits by bucket, got {by_host:?}");
    };
    assert_eq!(*title, "Admits by match type (exact / wildcard)");
    assert!(
        expr.starts_with("sum by (host) (rate("),
        "unexpected query: {expr}"
    );
}

#[tokio::test]
async fn mesh_outbound_registry_direction_gate_precedes_registry_and_metrics() {
    for ports in [vec![15008], vec![]] {
        let scoped = !ports.is_empty();
        let namespace = format!("registry-direction-gate-scoped-{scoped}");
        let plugin = create_plugin(
            "mesh_outbound_registry",
            &json!({
                "registry": [],
                "outbound_listen_ports": ports,
                "namespace": namespace,
            }),
        )
        .expect("valid empty registry")
        .expect("registered plugin");
        assert!(!plugin.allows_hbone_inner_reuse());

        // Inbound bypasses even a matching scope and a missing Host. Neither
        // registry membership nor the missing-header rejection may run.
        for port in [Some(15008), Some(15006), None] {
            for host in [Some("unknown.example:8080"), None] {
                let mut ctx = RequestContext::new("127.0.0.1".into(), "CONNECT".into(), "/".into());
                ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
                ctx.frontend_listen_port = port;
                assert_eq!(
                    plugin.allows_hbone_inner_reuse_for(&HboneReuseContext::from(&ctx)),
                    scoped
                );
                if let Some(host) = host {
                    ctx.headers.insert("host".into(), host.into());
                }
                assert!(matches!(
                    plugin.on_request_received(&mut ctx).await,
                    PluginResult::Continue
                ));
            }
        }
        let rendered =
            ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
        assert!(
            !rendered.contains(&format!("mesh_namespace=\"{namespace}\"")),
            "skipped inbound requests must not record any registry decision"
        );

        // Outbound and non-mesh listeners retain the existing port gate. An
        // unscoped Host allowlist enforces even without a known frontend port.
        for direction in [Some(MeshTrafficDirection::Outbound), None] {
            for port in [Some(15008), Some(15006), None] {
                let mut ctx = RequestContext::new("127.0.0.1".into(), "CONNECT".into(), "/".into());
                ctx.mesh_direction = direction;
                ctx.frontend_listen_port = port;
                assert_eq!(
                    plugin.allows_hbone_inner_reuse_for(&HboneReuseContext::from(&ctx)),
                    scoped && port != Some(15008)
                );
                ctx.headers
                    .insert("host".into(), "unknown.example:8080".into());
                let result = plugin.on_request_received(&mut ctx).await;
                if !scoped || port == Some(15008) {
                    assert!(
                        matches!(
                            result,
                            PluginResult::Reject {
                                status_code: 502,
                                ..
                            }
                        ),
                        "scope {ports:?}, direction {direction:?}, port {port:?}: {result:?}"
                    );
                } else {
                    assert!(matches!(result, PluginResult::Continue));
                }
            }
        }
    }
}

#[tokio::test]
async fn mesh_outbound_registry_metrics_classify_only_applicable_entries() {
    let cases = [
        (["api.example.com", "*.example.com:443"], true, false),
        (["api.example.com", "*.example.com:*"], true, false),
        (["api.example.com:8443", "*.example.com:443"], true, false),
        (["api.example.com:8443", "*.example.com:*"], true, false),
        (["api.example.com:443", "*.example.com:443"], true, true),
        (["api.example.com:443", "*.example.com:*"], true, true),
        (["api.example.com:*", "*.example.com:443"], true, true),
        (["api.example.com:*", "*.example.com:*"], true, true),
        (["api.example.com", "*.example.com"], false, true),
        (["api.example.com:443", "*.example.com"], false, false),
        (["api.example.com:*", "*.example.com"], false, false),
    ];
    for (index, (entries, explicit_port, exact_match)) in cases.into_iter().enumerate() {
        let namespace = format!("outbound-registry-overlap-{index}");
        let plugin = create_plugin(
            "mesh_outbound_registry",
            &json!({"registry": entries, "namespace": namespace}),
        )
        .unwrap()
        .unwrap();
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        let authority = if explicit_port {
            "API.Example.Com.:443"
        } else {
            "API.Example.Com."
        };
        ctx.headers.insert("host".into(), authority.into());
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));

        let rendered =
            ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
        let prefix = format!(
            "ferrum_mesh_outbound_registry_decisions_total{{mesh_namespace=\"{namespace}\","
        );
        let series: Vec<_> = rendered
            .lines()
            .filter(|line| line.starts_with(&prefix))
            .collect();
        assert_eq!(series.len(), 1, "{namespace}: {series:?}");
        let bucket = if exact_match {
            "<admit_explicit>"
        } else {
            "<admit_wildcard>"
        };
        assert!(series[0].starts_with(&format!("{prefix}host=\"{bucket}\",decision=\"admit\"")));
        assert!(series[0].ends_with("} 1"));
    }
}

#[test]
fn mesh_authz_rejects_namespace_scoped_direct_policy_without_namespace() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "ns-deny",
            PolicyScope::Namespace { namespace: "default".to_string() },
            PolicyAction::Deny,
        )]
    })) {
        Ok(_) => panic!("namespace-scoped direct policy without proxy namespace must fail closed"),
        Err(err) => err,
    };

    assert!(err.contains("namespace scope"));
    assert!(err.contains("proxy namespace"));
}

#[test]
fn mesh_authz_rejects_label_selector_direct_policy_without_labels() {
    let selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        namespace: None,
    };
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "app-deny",
            PolicyScope::WorkloadSelector { selector },
            PolicyAction::Deny,
        )],
        "namespace": "default",
    })) {
        Ok(_) => panic!("label-scoped direct policy without proxy labels must fail closed"),
        Err(err) => err,
    };

    assert!(err.contains("workload selector with labels"));
    assert!(err.contains("proxy labels"));
}

#[test]
fn mesh_authz_rejects_invalid_direct_source_ip_block() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "bad-cidr",
            "namespace": "default",
            "scope": { "kind": "workload_selector", "selector": {} },
            "rules": [{
                "action": "deny",
                "source_negation": { "ip_blocks": ["10.0.0.0/40"] },
                "never_matches": false
            }]
        }],
    })) {
        Ok(_) => panic!("direct mesh_policies with malformed ipBlocks must fail closed"),
        Err(err) => err,
    };

    assert!(
        err.contains(
            "prefix length <redacted scalar> out of range (maximum 32) in CIDR <redacted scalar>"
        ),
        "error should withhold the prefix and retain the reason: {err}"
    );
    assert!(!err.contains("10.0.0.0/40"), "CIDR must be withheld: {err}");
    assert!(!err.contains("40"), "prefix must be withheld: {err}");
}

#[test]
fn mesh_authz_rejects_invalid_mesh_slice_source_ip_block() {
    let err = match MeshAuthz::new(&json!({
        "mesh_slice": {
            "namespace": "default",
            "mesh_policies": [{
                "name": "bad-cidr",
                "namespace": "default",
                "scope": { "kind": "workload_selector", "selector": {} },
                "rules": [{
                    "action": "deny",
                    "source_negation": { "not_remote_ip_blocks": ["not-a-cidr"] },
                    "never_matches": false
                }]
            }]
        },
    })) {
        Ok(_) => panic!("mesh_slice with malformed notRemoteIpBlocks must fail closed"),
        Err(err) => err,
    };

    assert!(
        err.contains("invalid IP in CIDR <redacted scalar>"),
        "error should retain the validation reason: {err}"
    );
    assert!(!err.contains("not-a-cidr"), "CIDR must be withheld: {err}");
}

#[test]
fn mesh_authz_rejects_unsupported_direct_when_key() {
    let mut policy = allow_client_policy(PolicyAction::Deny);
    policy.rules[0].when.push(ConditionMatch {
        key: "destination.labels[app]".to_string(),
        values: vec!["payments".to_string()],
        not_values: Vec::new(),
    });

    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [policy],
    })) {
        Ok(_) => panic!("direct mesh_policies with unsupported when key must fail closed"),
        Err(err) => err,
    };

    assert!(
        err.contains("destination.labels[app]"),
        "error should name unsupported key: {err}"
    );
    assert!(
        err.contains("unsupported"),
        "error should say unsupported: {err}"
    );
}

#[test]
fn mesh_authz_rejects_direct_when_condition_without_values() {
    let mut policy = allow_client_policy(PolicyAction::Deny);
    policy.rules[0].when.push(ConditionMatch {
        key: "connection.sni".to_string(),
        values: Vec::new(),
        not_values: Vec::new(),
    });

    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [policy],
    })) {
        Ok(_) => panic!("direct mesh_policies with empty when condition must fail closed"),
        Err(err) => err,
    };

    assert!(err.contains("connection.sni"));
    assert!(err.contains("values or notValues"));
}

#[test]
fn mesh_authz_rejects_invalid_direct_when_ip_block() {
    let mut policy = allow_client_policy(PolicyAction::Deny);
    policy.rules[0].when.push(ConditionMatch {
        key: "source.ip".to_string(),
        values: vec!["10.0.0.0/40".to_string()],
        not_values: Vec::new(),
    });

    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [policy],
    })) {
        Ok(_) => panic!("direct mesh_policies with malformed when source.ip must fail closed"),
        Err(err) => err,
    };

    assert!(
        err.contains("source.ip"),
        "error should name condition: {err}"
    );
    assert!(err.contains("values"), "error should name field: {err}");
    assert!(err.contains("10.0.0.0/40"), "error should name CIDR: {err}");
}

#[tokio::test]
async fn mesh_authz_stream_connection_sni_denies_matching_sni() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "deny-admin-sni",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{
                "when": [{
                    "key": "connection.sni",
                    "values": ["admin.mesh.internal"]
                }],
                "action": "deny"
            }]
        }]
    }))
    .expect("plugin config");

    let mut blocked = stream_context();
    blocked.sni_hostname = Some("admin.mesh.internal".to_string());
    assert!(matches!(
        plugin.on_stream_connect(&mut blocked).await,
        PluginResult::Reject { .. }
    ));

    let mut admitted = stream_context();
    admitted.sni_hostname = Some("public.mesh.internal".to_string());
    assert!(matches!(
        plugin.on_stream_connect(&mut admitted).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn mesh_authz_allows_matching_spiffe_identity() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_denies_non_matching_identity_when_allow_policy_exists() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/other"));

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 403);
            assert!(body.contains("Mesh authorization denied"));
        }
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
}

#[tokio::test]
async fn mesh_authz_reads_hbone_baggage_source_identity() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_reads_materialized_hbone_baggage_source_identity() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);
    ctx.materialize_headers();

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

fn hbone_wire_context(wire_baggage: Option<&str>) -> RequestContext {
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut wire = http::HeaderMap::new();
    wire.insert("x-request-id", "hbone-wire".parse().expect("header value"));
    if let Some(baggage) = wire_baggage {
        wire.insert("baggage", baggage.parse().expect("header value"));
    }
    ctx.set_raw_headers(wire);
    ctx
}

fn stamped_source_principal(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("mesh.source.principal")
        .map(String::as_str)
}

/// workload_metrics-MUSE-1: telemetry reads HBONE baggage exactly as
/// `mesh_authz` does (every wire field-line plus the folded map), so a wire
/// assertion whose folded copy is absent is still the attributed source, and
/// a transformer that strips the forwarded `baggage` does not undo it.
#[tokio::test]
async fn workload_metrics_attributes_wire_hbone_baggage_like_mesh_authz() {
    let metrics = WorkloadMetrics::new(&json!({})).expect("metrics config");
    let authz = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("authz config");
    // Wire baggage only: the folded `ctx.headers` copy is absent.
    let mut ctx = hbone_wire_context(Some(
        "source.principal=spiffe://cluster.local/ns/default/sa/client",
    ));

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
    // Authorization honors the same wire assertion.
    let result = authz.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    // The backend-visible map no longer carries baggage (stripped before
    // forwarding); attribution still matches the authorized identity.
    let mut headers = HashMap::new();
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
}

/// PR6817-SOL-1: the ASCII-only raw accessor skips a field-line carrying
/// obs-text (here valid UTF-8 `é`), but materialization keeps it in the folded
/// map `mesh_authz` evaluates. The backend restamp must resolve from that same
/// evidence: the later `client` assertion authorization honored, not the
/// earlier `victim` line the raw accessor alone would leave.
#[tokio::test]
async fn workload_metrics_backend_restamp_keeps_obs_text_baggage_authz_evaluated() {
    let metrics = WorkloadMetrics::new(&json!({})).expect("metrics config");
    let authz = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("authz config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut wire = http::HeaderMap::new();
    wire.append(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/victim"
            .parse()
            .expect("header value"),
    );
    wire.append(
        "baggage",
        http::HeaderValue::from_bytes(
            "source.principal=spiffe://cluster.local/ns/default/sa/client,note=é".as_bytes(),
        )
        .expect("obs-text header value"),
    );
    ctx.set_raw_headers(wire);
    ctx.materialize_headers();

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
    // Authorization allows only `client`, so Continue proves it resolved the
    // obs-text field-line's assertion too.
    let result = authz.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut headers = ctx.headers.clone();
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/client"),
        "final attribution must match the identity authorization evaluated"
    );
}

/// workload_metrics-MUSE-1: a `baggage` header added to the backend request
/// after authorization (for example by `request_transformer`) was never
/// evaluated by `mesh_authz`, so telemetry must not newly honor it.
#[tokio::test]
async fn workload_metrics_ignores_baggage_added_after_authorization() {
    let metrics = WorkloadMetrics::new(&json!({})).expect("metrics config");
    let mut ctx = hbone_wire_context(None);
    ctx.materialize_headers();

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/ztunnel")
    );

    let mut headers = ctx.headers.clone();
    headers.insert(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/victim".to_string(),
    );
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        stamped_source_principal(&ctx),
        Some("spiffe://cluster.local/ns/default/sa/ztunnel"),
        "post-authorization baggage must not rewrite the source"
    );
    assert!(!ctx.metadata.contains_key("mesh.ignored_baggage"));
}

#[tokio::test]
async fn mesh_authz_ignores_hbone_baggage_from_untrusted_assertor() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/other"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);
    ctx.materialize_headers();

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    // The peer (sa/client) is not a trusted assertor — the baggage's claim of
    // sa/other must be dropped and surfaced through transaction-log metadata
    // so operators can detect impersonation attempts.
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage")
            .map(String::as_str),
        Some("untrusted_assertor")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.untrusted_assertor")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn mesh_authz_ambient_udp_applies_scope_for_validated_source_pod() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": ambient_udp_source_scoping_slice(),
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(
            "source.principal=spiffe://cluster.local/ns/default/sa/client,source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "selector-scoped DENY for the attributed pod must apply, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("api-deny")
    );
}

#[tokio::test]
async fn mesh_authz_ambient_udp_retains_identical_duplicate_pod_scopes() {
    let mut slice = ambient_udp_source_scoping_slice();
    let mut second_projection = slice.ambient_udp_source_workloads[0].clone();
    second_projection.service_name = "api-alias".to_string();
    slice.ambient_udp_source_workloads.push(second_projection);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(
            "source.principal=spiffe://cluster.local/ns/default/sa/client,source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "one pod projected through multiple Services must retain its scoped policy, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("api-deny")
    );
}

#[tokio::test]
async fn mesh_authz_ambient_udp_suppresses_conflicting_duplicate_pod_scopes() {
    let mut slice = ambient_udp_source_scoping_slice();
    let mut stale_principal_deny = allow_client_policy(PolicyAction::Deny);
    stale_principal_deny.name = "stale-principal-deny".to_string();
    stale_principal_deny.scope = PolicyScope::MeshWide;
    slice.mesh_policies.push(stale_principal_deny);
    let mut conflicting = slice.ambient_udp_source_workloads[0].clone();
    conflicting.selector.labels = HashMap::from([("app".to_string(), "other".to_string())]);
    slice.ambient_udp_source_workloads.push(conflicting);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(
            "source.principal=spiffe://cluster.local/ns/default/sa/client,source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "conflicting pod evidence must use the gateway peer for mesh-wide evaluation, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_udp_source_scope")
            .map(String::as_str),
        Some("pod_not_in_slice")
    );
}

#[tokio::test]
async fn mesh_authz_ambient_udp_missing_or_invalid_pod_evidence_uses_gateway_principal() {
    let mut slice = ambient_udp_source_scoping_slice();
    let mut stale_principal_deny = allow_client_policy(PolicyAction::Deny);
    stale_principal_deny.name = "stale-principal-deny".to_string();
    stale_principal_deny.scope = PolicyScope::MeshWide;
    slice.mesh_policies.push(stale_principal_deny);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    for baggage in [
        "source.principal=spiffe://cluster.local/ns/default/sa/client",
        "source.principal=spiffe://cluster.local/ns/default/sa/client,source.pod_uid=not-a-uid",
    ] {
        let mut ctx = ambient_udp_request_context(
            "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
            Some(baggage),
        );

        let result = plugin.authorize(&mut ctx).await;

        assert!(
            matches!(result, PluginResult::Continue),
            "unbound pod evidence must use the gateway peer for mesh-wide evaluation, got {result:?}"
        );
        assert_eq!(
            ctx.metadata
                .get("mesh_authz.ignored_udp_source_scope")
                .map(String::as_str),
            Some("missing_or_invalid_pod_uid")
        );
    }
}

#[tokio::test]
async fn mesh_authz_ambient_udp_untrusted_stamp_cannot_activate_scoped_policy() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": ambient_udp_source_scoping_slice(),
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/default/sa/untrusted",
        Some(
            "source.principal=spiffe://cluster.local/ns/default/sa/client,source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "untrusted stamp must fall back to mesh-wide-only evaluation, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.untrusted_assertor")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn mesh_authz_ambient_udp_rejects_principal_pod_mismatch_as_scope_evidence() {
    let mut slice = ambient_udp_source_scoping_slice();
    let mut stale_principal_deny = allow_client_policy(PolicyAction::Deny);
    stale_principal_deny.name = "stale-principal-deny".to_string();
    stale_principal_deny.scope = PolicyScope::MeshWide;
    stale_principal_deny.rules[0].from[0].spiffe_id_pattern =
        Some("spiffe://cluster.local/ns/default/sa/other".to_string());
    slice.mesh_policies.push(stale_principal_deny);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(
            "source.principal=spiffe://cluster.local/ns/default/sa/other,source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "mismatched evidence must discard the asserted principal before mesh-wide evaluation, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_udp_source_scope")
            .map(String::as_str),
        Some("principal_pod_mismatch")
    );

    let metrics = WorkloadMetrics::new(&json!({})).expect("metrics config");
    let mut headers = std::mem::take(&mut ctx.headers);
    let metrics_result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(metrics_result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/ferrum-system/sa/ztunnel"),
        "downstream telemetry must use the authenticated peer after authz rejects the evidence"
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("principal_pod_mismatch")
    );
}

/// A cross-namespace Ambient UDP slice: the terminating relay's destination
/// namespace (`slice.namespace`) is `svc-ns`, while the validated source pod
/// lives in `client-ns`. This isolates the two policy arms of the UDP
/// authorization union — a `Namespace{svc-ns}` policy is DESTINATION-scoped only
/// and a `Namespace{client-ns}` policy is SOURCE-scoped only — so a test can
/// prove each arm is evaluated independently.
fn ambient_udp_cross_namespace_slice(policies: Vec<MeshPolicy>) -> MeshSlice {
    let client = Workload {
        spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/client-ns/sa/client").expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "client".to_string())]),
            namespace: None,
        },
        service_name: "client".to_string(),
        service_namespace: None,
        addresses: vec!["10.0.1.20".to_string()],
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: "client-ns".to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("client".to_string()),
        pod_uid: Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };
    MeshSlice {
        // Destination workload identity the relay terminates for. The
        // construction-time retain filters `mesh_policies` to those applicable
        // to THIS namespace/labels, exactly as normal (non-UDP) inbound HBONE
        // evaluates.
        namespace: "svc-ns".to_string(),
        mesh_policies: policies,
        workloads: vec![client.clone()],
        ambient_udp_source_workloads: vec![client],
        ..MeshSlice::default()
    }
}

fn ambient_udp_service_waypoint_slice(policies: Vec<MeshPolicy>) -> MeshSlice {
    let source = Workload {
        spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/client-ns/sa/client")
            .expect("source spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "client".to_string())]),
            namespace: None,
        },
        service_name: "client".to_string(),
        service_namespace: None,
        addresses: vec!["10.0.1.20".to_string()],
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("source trust domain"),
        namespace: "client-ns".to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("client".to_string()),
        pod_uid: Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };
    let destination = Workload {
        spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/svc-ns/sa/reviews")
            .expect("destination spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
            namespace: None,
        },
        service_name: "reviews".to_string(),
        service_namespace: None,
        addresses: vec!["10.0.2.30".to_string()],
        ports: Vec::new(),
        trust_domain: TrustDomain::new("cluster.local").expect("destination trust domain"),
        namespace: "svc-ns".to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("reviews".to_string()),
        pod_uid: Some("7ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };
    MeshSlice {
        namespace: "waypoint-ns".to_string(),
        waypoint_name: Some("reviews-waypoint".to_string()),
        mesh_policies: policies,
        workloads: vec![destination.clone()],
        ambient_udp_source_workloads: vec![source],
        services: vec![MeshService {
            name: "reviews".to_string(),
            namespace: "svc-ns".to_string(),
            ports: vec![
                ServicePort {
                    port: 53,
                    protocol: AppProtocol::Udp,
                    name: Some("dns".to_string()),
                    target_port: None,
                },
                ServicePort {
                    port: 8080,
                    protocol: AppProtocol::Tcp,
                    name: Some("tcp".to_string()),
                    target_port: None,
                },
            ],
            workloads: vec![WorkloadRef {
                spiffe_id: destination.spiffe_id,
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        ..MeshSlice::default()
    }
}

const AMBIENT_UDP_CLIENT_BAGGAGE: &str = "source.principal=spiffe://cluster.local/ns/client-ns/sa/client,\
     source.pod_uid=6ba7b810-9dad-11d1-80b4-00c04fd430c8";

/// A `from.principal`-keyed ALLOW that only matches the given SPIFFE id, with an
/// arbitrary policy scope. Used to build applicable-but-unmatched vs. matched
/// ALLOW policies for the union aggregation test.
fn principal_scoped_policy(
    name: &str,
    scope: PolicyScope,
    principal: &str,
    action: PolicyAction,
) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope,
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(principal.to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action,
        }],
    }
}

/// Byte-stream HBONE must use the same exact ServiceWaypoint destination scope
/// resolution as datagram HBONE. The waypoint namespace is deliberately
/// different from the protected Service namespace so the construction-time
/// retain drops this policy from the ordinary slice policy set.
#[tokio::test]
async fn mesh_authz_service_waypoint_byte_stream_resolves_destination_namespace_deny() {
    let slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "dest-deny-all",
        PolicyScope::Namespace {
            namespace: "svc-ns".to_string(),
        },
        PolicyAction::Deny,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.30",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "destination namespace DENY must block byte-stream HBONE, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("dest-deny-all")
    );
}

/// An applicable destination ALLOW must admit only a matching source and raise
/// the implicit-deny floor for every other authenticated peer. The successful
/// decision also binds later route dispatch to the exact authorized backend.
#[tokio::test]
async fn mesh_authz_service_waypoint_byte_stream_enforces_destination_allow() {
    let slice = ambient_udp_service_waypoint_slice(vec![principal_scoped_policy(
        "dest-allow-client",
        PolicyScope::Namespace {
            namespace: "svc-ns".to_string(),
        },
        "spiffe://cluster.local/ns/client-ns/sa/client",
        PolicyAction::Allow,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");

    let mut allowed = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.30",
    );
    let allowed_result = plugin.authorize(&mut allowed).await;
    assert!(
        matches!(allowed_result, PluginResult::Continue),
        "matching destination ALLOW should admit byte-stream HBONE, got {allowed_result:?}"
    );
    assert_eq!(
        allowed
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.0.2.30|8080"),
        "route dispatch must remain bound to the authorized byte-stream destination"
    );

    let mut denied = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some("source.principal=spiffe://cluster.local/ns/client-ns/sa/other"),
        "10.0.2.30",
    );
    let denied_result = plugin.authorize(&mut denied).await;
    assert!(
        matches!(
            denied_result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "non-matching source must hit destination ALLOW implicit-deny, got {denied_result:?}"
    );
    assert_eq!(
        denied
            .metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
}

#[tokio::test]
async fn mesh_authz_service_waypoint_byte_stream_uses_exact_destination_workload_scope() {
    let destination_selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
        namespace: Some("svc-ns".to_string()),
    };
    let mut slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "reviews-only-deny",
        PolicyScope::WorkloadSelector {
            selector: destination_selector,
        },
        PolicyAction::Deny,
    )]);
    let mut other_destination = slice.workloads[0].clone();
    other_destination.spiffe_id =
        SpiffeId::new("spiffe://cluster.local/ns/svc-ns/sa/ratings").expect("other spiffe");
    other_destination.selector.labels = HashMap::from([("app".to_string(), "ratings".to_string())]);
    other_destination.service_account = Some("ratings".to_string());
    other_destination.addresses = vec!["10.0.2.31".to_string()];
    other_destination.pod_uid = None;
    slice.services[0].workloads.push(WorkloadRef {
        spiffe_id: other_destination.spiffe_id.clone(),
    });
    slice.workloads.push(other_destination);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");

    let mut reviews = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.30",
    );
    let reviews_result = plugin.authorize(&mut reviews).await;
    assert!(
        matches!(
            reviews_result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "selector DENY must apply to the selected reviews workload, got {reviews_result:?}"
    );

    let mut ratings = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.31",
    );
    let ratings_result = plugin.authorize(&mut ratings).await;
    assert!(
        matches!(ratings_result, PluginResult::Continue),
        "selector DENY for a sibling workload must not affect ratings, got {ratings_result:?}"
    );
    assert_eq!(
        ratings
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.0.2.31|8080")
    );
}

/// A RequestAuthentication translation refused (issue #6656) that selects one
/// destination behind a ServiceWaypoint refuses relays to that destination and
/// only that destination (issue #6670). The waypoint's own identity is never
/// selected, so the refusal can only come from the destination.
#[tokio::test]
async fn mesh_authz_service_waypoint_refuses_relay_to_refused_request_auth_destination() {
    let mut slice = ambient_udp_service_waypoint_slice(Vec::new());
    let mut other_destination = slice.workloads[0].clone();
    other_destination.spiffe_id =
        SpiffeId::new("spiffe://cluster.local/ns/svc-ns/sa/ratings").expect("other spiffe");
    other_destination.selector.labels = HashMap::from([("app".to_string(), "ratings".to_string())]);
    other_destination.service_account = Some("ratings".to_string());
    other_destination.addresses = vec!["10.0.2.31".to_string()];
    other_destination.pod_uid = None;
    slice.services[0].workloads.push(WorkloadRef {
        spiffe_id: other_destination.spiffe_id.clone(),
    });
    slice.workloads.push(other_destination);
    slice.request_authentications = vec![MeshRequestAuthentication {
        name: "reviews-jwt".to_string(),
        namespace: "svc-ns".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some("svc-ns".to_string()),
            },
        },
        jwt_rules: Vec::new(),
        refused: true,
    }];
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");

    let mut reviews = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.30",
    );
    let reviews_result = plugin.authorize(&mut reviews).await;
    assert!(
        matches!(
            &reviews_result,
            PluginResult::Reject {
                status_code: 503,
                body,
                ..
            } if body.contains("RequestAuthentication")
        ),
        "a relay to the refused destination must be refused, got {reviews_result:?}"
    );
    assert_eq!(
        reviews
            .metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("request_authentication_refused")
    );

    let mut ratings = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.31",
    );
    let ratings_result = plugin.authorize(&mut ratings).await;
    assert!(
        matches!(ratings_result, PluginResult::Continue),
        "a refused resource for a sibling workload must not affect ratings, got {ratings_result:?}"
    );
}

/// The NodeWaypoint transparent capture relay carries direct plaintext to the
/// destination pod whose scope it stamps; a refused RequestAuthentication
/// selecting that pod refuses the connection, and an unrelated pod is not
/// affected (issue #6670).
#[tokio::test]
async fn mesh_authz_node_waypoint_capture_stream_refuses_refused_request_auth_destination() {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let slice = MeshSlice {
        namespace: "default".to_string(),
        request_authentications: vec![MeshRequestAuthentication {
            name: "api-jwt".to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), "api".to_string())]),
                    namespace: Some("default".to_string()),
                },
            },
            jwt_rules: Vec::new(),
            refused: true,
        }],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let capture_context = |app: &str| {
        let mut ctx = StreamConnectionContext::new(
            "10.0.0.50".to_string(),
            "10.0.0.50".to_string(),
            format!("__mesh-in-tcp-relay-default-{app}-8080"),
            None,
            8080,
            BackendScheme::Tcp,
            Arc::new(ConsumerIndex::new(&[])),
        );
        ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
        ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
            SpiffeId::new(format!("spiffe://cluster.local/ns/default/sa/{app}")).expect("spiffe"),
            "default",
            HashMap::from([("app".to_string(), app.to_string())]),
        )));
        ctx
    };

    let mut api = capture_context("api");
    let api_result = plugin.on_stream_connect(&mut api).await;
    assert!(
        matches!(
            api_result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "captured plaintext to the refused destination must be refused, got {api_result:?}"
    );
    assert_eq!(
        api.metadata
            .as_ref()
            .and_then(|metadata| metadata.get("mesh_authz.deny_policy"))
            .map(String::as_str),
        Some("request_authentication_refused")
    );

    let mut web = capture_context("web");
    let web_result = plugin.on_stream_connect(&mut web).await;
    assert!(
        matches!(web_result, PluginResult::Continue),
        "an unrelated captured destination must not be refused, got {web_result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_service_waypoint_byte_stream_missing_destination_scope_fails_closed() {
    let slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "mesh-allow",
        PolicyScope::MeshWide,
        PolicyAction::Allow,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.99",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.destination_scope_missing")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("destination_scope_missing")
    );
}

#[tokio::test]
async fn mesh_authz_service_waypoint_byte_stream_materializes_destination_condition_inputs() {
    let mut conditional_deny = policy_with_scope(
        "blocked-team-deny",
        PolicyScope::Namespace {
            namespace: "svc-ns".to_string(),
        },
        PolicyAction::Deny,
    );
    conditional_deny.rules[0].when.push(ConditionMatch {
        key: "request.headers[x-team]".to_string(),
        values: vec!["blocked".to_string()],
        not_values: Vec::new(),
    });
    conditional_deny.rules[0].to.push(RequestMatch {
        headers: HashMap::from([("x-route".to_string(), "blocked".to_string())]),
        ..RequestMatch::default()
    });
    let slice = ambient_udp_service_waypoint_slice(vec![conditional_deny]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = service_waypoint_byte_stream_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
        "10.0.2.30",
    );
    ctx.headers
        .insert("x-team".to_string(), "blocked".to_string());
    ctx.headers
        .insert("x-route".to_string(), "blocked".to_string());

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "destination policy request and condition headers must be built from the relay superset, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("blocked-team-deny")
    );
}

/// (a) A DESTINATION-namespace DENY-all must block a `udp` CONNECT even when the
/// validated source pod's own namespace-scoped ALLOW would otherwise permit it.
/// Before the union fix the branch evaluated ONLY source-scoped policies, so the
/// destination DENY (scoped to a different namespace than the source pod) was
/// filtered out and the request fell through to the source ALLOW.
#[tokio::test]
async fn mesh_authz_ambient_udp_destination_namespace_deny_blocks_source_allowed_connect() {
    let slice = ambient_udp_cross_namespace_slice(vec![
        // Destination-only: applies to svc-ns (the slice namespace), not client-ns.
        policy_with_scope(
            "dest-deny-all",
            PolicyScope::Namespace {
                namespace: "svc-ns".to_string(),
            },
            PolicyAction::Deny,
        ),
        // Source-only: applies to the client pod's namespace, not svc-ns.
        policy_with_scope(
            "client-allow",
            PolicyScope::Namespace {
                namespace: "client-ns".to_string(),
            },
            PolicyAction::Allow,
        ),
    ]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "destination-namespace DENY-all must run for a udp CONNECT, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("dest-deny-all")
    );
}

/// ServiceWaypoint's slice namespace is the waypoint's own namespace, not the
/// namespace of the Service it protects. Destination policy resolution must use
/// the CONNECT authority/backend workload scope or a service-namespace DENY is
/// lost after the construction-time waypoint-identity retain.
#[tokio::test]
async fn mesh_authz_service_waypoint_udp_resolves_destination_service_scope() {
    let slice = ambient_udp_service_waypoint_slice(vec![
        policy_with_scope(
            "dest-deny-all",
            PolicyScope::Namespace {
                namespace: "svc-ns".to_string(),
            },
            PolicyAction::Deny,
        ),
        policy_with_scope(
            "client-allow",
            PolicyScope::Namespace {
                namespace: "client-ns".to_string(),
            },
            PolicyAction::Allow,
        ),
    ]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.2.30",
            "backend_port": 53
        }))
        .expect("service-waypoint relay proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "destination Service DENY must run at a cross-namespace waypoint, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("dest-deny-all")
    );
}

#[tokio::test]
async fn mesh_authz_service_waypoint_udp_uses_exact_destination_workload_scope() {
    let destination_selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
        namespace: Some("svc-ns".to_string()),
    };
    let mut slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "reviews-only-deny",
        PolicyScope::WorkloadSelector {
            selector: destination_selector,
        },
        PolicyAction::Deny,
    )]);
    let mut other_destination = slice.workloads[0].clone();
    other_destination.spiffe_id =
        SpiffeId::new("spiffe://cluster.local/ns/svc-ns/sa/ratings").expect("other spiffe");
    other_destination.selector.labels = HashMap::from([("app".to_string(), "ratings".to_string())]);
    other_destination.service_account = Some("ratings".to_string());
    other_destination.addresses = vec!["10.0.2.31".to_string()];
    other_destination.pod_uid = None;
    slice.services[0].workloads.push(WorkloadRef {
        spiffe_id: other_destination.spiffe_id.clone(),
    });
    slice.workloads.push(other_destination);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.2.31",
            "backend_port": 53
        }))
        .expect("service-waypoint relay proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "selector DENY for a sibling backend must not apply to the matched backend, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.0.2.31|53"),
        "ServiceWaypoint UDP must bind later route overrides to the authorized backend"
    );
}

/// Issue #8087: the principal a ServiceWaypoint datagram relay asserts on its
/// NodeWaypoint hop is the one this chain judged. The asserted caller counts only
/// with exact evidence of its pod from a trusted assertor; otherwise the
/// transport peer was judged, and the peer is what the next hop is told.
#[tokio::test]
async fn mesh_authz_service_waypoint_udp_records_the_caller_it_judged() {
    const ZTUNNEL: &str = "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel";
    const UNTRUSTED: &str = "spiffe://cluster.local/ns/client-ns/sa/untrusted";
    const CLIENT: &str = "spiffe://cluster.local/ns/client-ns/sa/client";
    let slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "dest-allow-all",
        PolicyScope::Namespace {
            namespace: "svc-ns".to_string(),
        },
        PolicyAction::Allow,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let without_pod = format!("source.principal={CLIENT}");
    let other_pod =
        format!("source.principal={CLIENT},source.pod_uid=00000000-0000-4000-8000-000000000001");
    for (case, peer, baggage, expected) in [
        (
            "bound caller",
            ZTUNNEL,
            Some(AMBIENT_UDP_CLIENT_BAGGAGE),
            CLIENT,
        ),
        (
            "no pod evidence",
            ZTUNNEL,
            Some(without_pod.as_str()),
            ZTUNNEL,
        ),
        ("unknown pod", ZTUNNEL, Some(other_pod.as_str()), ZTUNNEL),
        (
            "untrusted assertor",
            UNTRUSTED,
            Some(AMBIENT_UDP_CLIENT_BAGGAGE),
            UNTRUSTED,
        ),
        ("no assertion", CLIENT, None, CLIENT),
    ] {
        let mut ctx = hbone_relay_request_context(peer, baggage, "10.0.2.30", 53);
        ctx.metadata
            .insert("hbone_datagram".to_string(), "udp".to_string());

        let result = plugin.authorize(&mut ctx).await;

        assert!(
            matches!(result, PluginResult::Continue),
            "{case}: {result:?}"
        );
        assert_eq!(
            ctx.mesh_source_principal().map(SpiffeId::as_str),
            Some(expected),
            "{case}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_service_waypoint_udp_missing_destination_scope_fails_closed() {
    let slice = ambient_udp_service_waypoint_slice(vec![policy_with_scope(
        "client-allow",
        PolicyScope::Namespace {
            namespace: "client-ns".to_string(),
        },
        PolicyAction::Allow,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("destination_scope_missing")
    );
}

/// (b) A SOURCE-scoped DENY still blocks after the union: bringing destination
/// policies in must not weaken the source-scoped enforcement this PR added.
#[tokio::test]
async fn mesh_authz_ambient_udp_source_scoped_deny_still_blocks_after_union() {
    let slice = ambient_udp_cross_namespace_slice(vec![
        // Destination-only ALLOW-all (matches everything for the destination).
        policy_with_scope(
            "dest-allow-all",
            PolicyScope::Namespace {
                namespace: "svc-ns".to_string(),
            },
            PolicyAction::Allow,
        ),
        // Source-only DENY-all keyed to the client pod's namespace.
        policy_with_scope(
            "client-deny",
            PolicyScope::Namespace {
                namespace: "client-ns".to_string(),
            },
            PolicyAction::Deny,
        ),
    ]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "source-scoped DENY must still deny under the union, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("client-deny")
    );
}

/// (c) ALLOW aggregation across the union follows Istio "if any applicable ALLOW
/// exists, at least one must match" semantics computed over the COMBINED set —
/// not two independent decisions. A destination-scoped ALLOW that is applicable
/// but does not match (`from.principal` = someone else) sets `saw_allow`, and a
/// source-scoped ALLOW that DOES match the client satisfies it, so the request is
/// allowed. A broken two-decision combination would let the destination arm alone
/// resolve to implicit-deny and reject.
#[tokio::test]
async fn mesh_authz_ambient_udp_allow_aggregation_spans_union() {
    let slice = ambient_udp_cross_namespace_slice(vec![
        // Destination-scoped ALLOW that is applicable (svc-ns) but never matches
        // this client principal — on its own it would implicit-deny.
        principal_scoped_policy(
            "dest-allow-other",
            PolicyScope::Namespace {
                namespace: "svc-ns".to_string(),
            },
            "spiffe://cluster.local/ns/svc-ns/sa/other",
            PolicyAction::Allow,
        ),
        // Source-scoped ALLOW that matches the client principal.
        principal_scoped_policy(
            "client-allow",
            PolicyScope::Namespace {
                namespace: "client-ns".to_string(),
            },
            "spiffe://cluster.local/ns/client-ns/sa/client",
            PolicyAction::Allow,
        ),
    ]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some(AMBIENT_UDP_CLIENT_BAGGAGE),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "a matching source ALLOW must satisfy the union's ALLOW aggregation, got {result:?}"
    );
}

/// (d) Absent source evidence must still fail closed to mesh-wide + DESTINATION
/// policies. A destination-namespace DENY must run even when no source pod scope
/// can be resolved (no `source.pod_uid` in baggage), instead of silently allowing.
#[tokio::test]
async fn mesh_authz_ambient_udp_absent_source_evidence_still_applies_destination_deny() {
    let slice = ambient_udp_cross_namespace_slice(vec![policy_with_scope(
        "dest-deny-all",
        PolicyScope::Namespace {
            namespace: "svc-ns".to_string(),
        },
        PolicyAction::Deny,
    )]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "ambient_udp_source_scoping": true,
        "trusted_hbone_assertors": ambient_ztunnel_assertors(),
    }))
    .expect("plugin config");
    // Principal present but no pod_uid → source scope unresolved, evidence falls
    // back to the authenticated gateway peer for mesh-wide-only source scoping.
    let mut ctx = ambient_udp_request_context(
        "spiffe://cluster.local/ns/ferrum-system/sa/ztunnel",
        Some("source.principal=spiffe://cluster.local/ns/client-ns/sa/client"),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "destination DENY must run even with absent source pod evidence, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("dest-deny-all")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_udp_source_scope")
            .map(String::as_str),
        Some("missing_or_invalid_pod_uid")
    );
}

#[tokio::test]
async fn mesh_authz_default_trusts_waypoint_service_account() {
    // The default trusted_hbone_assertors list includes both ztunnel and
    // waypoint — a waypoint peer asserting baggage on behalf of a workload
    // must be honored, with no ignored-baggage diagnostic.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/waypoint"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

#[tokio::test]
async fn mesh_authz_trusted_hbone_assertors_accepts_custom_service_account() {
    // Operators with Gateway-managed waypoints (SA names like
    // "default-waypoint") configure the allow-list to cover their custom
    // names. The configured SA must be treated as a trusted assertor — for
    // identities in its OWN namespace (issue #4274).
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": ["default-waypoint"],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some(
        "spiffe://cluster.local/ns/default/sa/default-waypoint",
    ));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

#[tokio::test]
async fn mesh_authz_trusted_hbone_assertors_accepts_exact_spiffe_id() {
    // Operators pinning a specific assertor identity supply the full SPIFFE
    // id. Matching is exact — bare SA-name semantics do not apply. Since issue
    // #4274 an exact pin still only grants what its contract states, so an
    // `istio-system` ztunnel fronting a `default` workload declares it.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
            "asserts": ["spiffe://cluster.local/ns/default/sa/client"],
        }],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/istio-system/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

#[tokio::test]
async fn mesh_authz_trusted_hbone_assertors_exact_spiffe_id_rejects_other_trust_domains() {
    // Pinned-by-SPIFFE-id mode must NOT honor an `sa/ztunnel` peer from a
    // different trust domain. Baggage is dropped, peer identity is used, and
    // the policy (which only allows `sa/client`) denies the resulting
    // request. We verify the diagnostic chain end-to-end.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [
            "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
        ],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://partner.local/ns/istio-system/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    // Baggage drop + peer-cert fallback + policy mismatch = Reject.
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected Reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.untrusted_assertor")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("untrusted_assertor")
    );
}

#[tokio::test]
async fn mesh_authz_trusted_assertor_honors_trust_domain_alias() {
    // A trusted assertor in an aliased trust domain may still assert a
    // baggage identity from the local trust domain. The trust-domain check
    // remains in force alongside the trusted-assertor gate.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "local_trust_domain": "cluster.local",
        "trust_domain_aliases": ["partner.local"],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://partner.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

#[tokio::test]
async fn mesh_authz_empty_trusted_hbone_assertors_drops_all_baggage() {
    // An operator-set empty list locks down baggage rewriting entirely — even
    // ztunnel peers see their baggage dropped, fall back to peer-cert
    // identity, and are subject to the implicit-deny floor when the policy
    // doesn't cover the peer SPIFFE id.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    // The baggage's `sa/client` would have been allowed if honored, so a
    // Reject proves the baggage was dropped.
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected Reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.untrusted_assertor")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("untrusted_assertor")
    );
}

#[tokio::test]
async fn mesh_authz_untrusted_assertor_without_baggage_is_silent() {
    // An untrusted-but-authenticated HBONE peer that does NOT send a baggage
    // source identity should not trip the diagnostic — there is nothing
    // observable to report. The peer cert identity authorises normally.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
    assert!(
        !ctx.metadata
            .contains_key("mesh_authz.ignored_baggage.untrusted_assertor")
    );
}

// ── Issue #4274: the trusted-assertor authorization relation ────────────────

/// Build an ALLOW policy for one exact SPIFFE id in the `prod` namespace.
fn allow_payments_policy() -> MeshPolicy {
    allow_spiffe_policy(
        "payments-policy",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
}

fn allow_spiffe_policy(name: &str, spiffe: &str) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector::default(),
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(spiffe.to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    }
}

fn hbone_baggage_context(peer: &str, baggage: &str) -> RequestContext {
    let mut ctx = request_context(Some(peer));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert("baggage", baggage.parse().expect("header value"));
    ctx.set_raw_headers(headers);
    ctx
}

/// THE bypass this issue closes. `ns/attacker/sa/waypoint` matches the default
/// bare service-account allow-list and shares the trust domain, so before the
/// assertion relation existed it could rewrite the authz principal to any
/// workload in the mesh — here the `prod` payments identity an ALLOW policy
/// admits. It must be refused, and refused as a DISTINCT reason from
/// "not an assertor at all".
#[tokio::test]
async fn mesh_authz_bare_service_account_assertor_cannot_cross_namespaces() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()]
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/attacker/sa/waypoint",
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments",
    );

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("cross-namespace assertion must be refused, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.assertion_out_of_scope")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
    assert!(
        !ctx.metadata
            .contains_key("mesh_authz.ignored_baggage.untrusted_assertor"),
        "an admitted assertor exceeding its grant is not an untrusted peer"
    );
    // Redaction: the forged identity is attacker-controlled and must never be
    // echoed back into metadata.
    for (key, value) in &ctx.metadata {
        assert!(
            !value.contains("ns/prod/sa/payments"),
            "metadata key {key} leaked the forged identity: {value}"
        );
    }
}

/// The same forged header, with the attacker's own service account: this is the
/// pre-existing `untrusted_assertor` path and must keep its own reason code.
#[tokio::test]
async fn mesh_authz_non_assertor_peer_still_reports_untrusted_assertor() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()]
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/attacker/sa/attacker",
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("untrusted_assertor")
    );
}

/// Positive control: the SAME default allow-list still honors a waypoint
/// asserting an identity in its OWN namespace, so the fix does not break
/// legitimate same-namespace ambient/waypoint behavior.
#[tokio::test]
async fn mesh_authz_bare_service_account_assertor_keeps_same_namespace_assertion() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/default/sa/waypoint",
        "source.principal=spiffe://cluster.local/ns/default/sa/client",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

/// An exact SPIFFE pin is not a blank cheque either: without an explicit
/// contract it grants only its own namespace.
#[tokio::test]
async fn mesh_authz_exact_spiffe_assertor_defaults_to_same_namespace() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()],
        "trusted_hbone_assertors": ["spiffe://cluster.local/ns/istio-system/sa/ztunnel"],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

/// The inventory form is exhaustive: a listed identity is honored, an unlisted
/// one in the same namespace is not.
#[tokio::test]
async fn mesh_authz_assertor_inventory_admits_only_listed_identities() {
    let config = json!({
        "mesh_policies": [allow_payments_policy()],
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
            "asserts": ["spiffe://cluster.local/ns/prod/sa/payments"],
        }],
    });
    let plugin = MeshAuthz::new(&config).expect("plugin config");

    let mut listed = hbone_baggage_context(
        "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments",
    );
    assert!(matches!(
        plugin.authorize(&mut listed).await,
        PluginResult::Continue
    ));
    assert!(!listed.metadata.contains_key("mesh_authz.ignored_baggage"));

    let mut unlisted = hbone_baggage_context(
        "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
        "source.principal=spiffe://cluster.local/ns/prod/sa/ledger",
    );
    assert!(matches!(
        plugin.authorize(&mut unlisted).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        unlisted
            .metadata
            .get("mesh_authz.ignored_baggage.assertion_out_of_scope")
            .map(String::as_str),
        Some("true")
    );
}

/// An empty inventory is the fail-closed shape an identity-backed NodeWaypoint
/// gets when the CP authorized it for no workload. It must authorize NOTHING —
/// not even the assertor's own namespace.
#[tokio::test]
async fn mesh_authz_empty_assertor_inventory_fails_closed() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/ns/default/sa/waypoint",
            "asserts": [],
        }],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/default/sa/waypoint",
        "source.principal=spiffe://cluster.local/ns/default/sa/client",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

/// The explicit per-entry `mesh_wide` contract is the sanctioned way to grant
/// cross-namespace assertion.
#[tokio::test]
async fn mesh_authz_mesh_wide_scope_entry_grants_cross_namespace_assertion() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()],
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
            "scope": "mesh_wide",
        }],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/istio-system/sa/ztunnel",
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

/// The trust-domain gate still runs FIRST for a matched assertor, so a
/// cross-trust-domain forgery keeps its own reason rather than being relabelled.
#[tokio::test]
async fn mesh_authz_trust_domain_gate_precedes_the_assertion_grant() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/attacker/sa/waypoint",
        "source.principal=spiffe://attacker.local/ns/prod/sa/payments",
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("trust_domain_mismatch")
    );
}

/// Telemetry attribution consumes the SAME relation. A forged cross-namespace
/// baggage must not reach metrics, the service graph, spans or access logs even
/// though `workload_metrics` never denies a request.
#[tokio::test]
async fn workload_metrics_bare_service_account_assertor_cannot_cross_namespaces() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/attacker/sa/waypoint"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/attacker/sa/waypoint"),
        "attribution must fall back to the peer cert, never the forged identity"
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("assertion_out_of_scope")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.namespace")
            .map(String::as_str),
        Some("attacker")
    );
}

/// Positive control on the telemetry side: same-namespace assertion still
/// attributes to the asserted workload.
#[tokio::test]
async fn workload_metrics_keeps_same_namespace_assertion() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/prod/sa/waypoint"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/prod/sa/payments")
    );
    assert!(!ctx.metadata.contains_key("mesh.ignored_baggage"));
}

/// An empty inventory fails closed for telemetry too.
#[tokio::test]
async fn workload_metrics_empty_assertor_inventory_fails_closed() {
    let plugin = WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/ns/prod/sa/waypoint",
            "asserts": [],
        }]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/prod/sa/waypoint"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/prod/sa/payments".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/prod/sa/waypoint")
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

const NODE_WAYPOINT_A: &str = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-a";
const NODE_WAYPOINT_B: &str = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-b";
const NODE_WAYPOINT_C: &str = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-c";
const ZTUNNEL_EXACT: &str = "spiffe://cluster.local/ns/istio-system/sa/ztunnel";
const PAYMENTS_ID: &str = "spiffe://cluster.local/ns/prod/sa/payments";
const LEDGER_ID: &str = "spiffe://cluster.local/ns/prod/sa/ledger";
const ISTIO_SIDECAR_ID: &str = "spiffe://cluster.local/ns/istio-system/sa/sidecar";

/// Duplicate exact-matcher entries union their inventories. Last-write-wins
/// would drop whichever grant was inserted first; both insertion orders must
/// honor both identities.
#[tokio::test]
async fn mesh_authz_duplicate_exact_assertor_entries_union_grants() {
    let orders = [
        json!([
            {"assertor": ZTUNNEL_EXACT, "asserts": [PAYMENTS_ID]},
            {"assertor": ZTUNNEL_EXACT, "asserts": [LEDGER_ID]},
        ]),
        json!([
            {"assertor": ZTUNNEL_EXACT, "asserts": [LEDGER_ID]},
            {"assertor": ZTUNNEL_EXACT, "asserts": [PAYMENTS_ID]},
        ]),
    ];
    for assertors in orders {
        let plugin = MeshAuthz::new(&json!({
            "mesh_policies": [
                allow_payments_policy(),
                allow_spiffe_policy("ledger-policy", LEDGER_ID),
            ],
            "trusted_hbone_assertors": assertors,
        }))
        .expect("plugin config");

        let mut payments =
            hbone_baggage_context(ZTUNNEL_EXACT, &format!("source.principal={PAYMENTS_ID}"));
        assert!(matches!(
            plugin.authorize(&mut payments).await,
            PluginResult::Continue
        ));
        assert!(!payments.metadata.contains_key("mesh_authz.ignored_baggage"));

        let mut ledger =
            hbone_baggage_context(ZTUNNEL_EXACT, &format!("source.principal={LEDGER_ID}"));
        assert!(matches!(
            plugin.authorize(&mut ledger).await,
            PluginResult::Continue
        ));
        assert!(!ledger.metadata.contains_key("mesh_authz.ignored_baggage"));

        let mut unlisted = hbone_baggage_context(
            ZTUNNEL_EXACT,
            "source.principal=spiffe://cluster.local/ns/prod/sa/other",
        );
        assert!(matches!(
            plugin.authorize(&mut unlisted).await,
            PluginResult::Reject { .. }
        ));
        assert_eq!(
            unlisted
                .metadata
                .get("mesh_authz.deny_policy")
                .map(String::as_str),
            Some("assertion_out_of_scope")
        );
    }
}

/// A peer matching both an exact inventory pin and a bare service-account
/// matcher receives the union: listed identities plus same-namespace.
#[tokio::test]
async fn mesh_authz_exact_and_service_account_assertor_entries_union_grants() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [
            allow_payments_policy(),
            allow_spiffe_policy("sidecar-policy", ISTIO_SIDECAR_ID),
        ],
        "trusted_hbone_assertors": [
            {
                "assertor": ZTUNNEL_EXACT,
                "asserts": [PAYMENTS_ID],
            },
            "ztunnel",
        ],
    }))
    .expect("plugin config");

    let mut listed =
        hbone_baggage_context(ZTUNNEL_EXACT, &format!("source.principal={PAYMENTS_ID}"));
    assert!(matches!(
        plugin.authorize(&mut listed).await,
        PluginResult::Continue
    ));
    assert!(!listed.metadata.contains_key("mesh_authz.ignored_baggage"));

    let mut same_ns = hbone_baggage_context(
        ZTUNNEL_EXACT,
        &format!("source.principal={ISTIO_SIDECAR_ID}"),
    );
    assert!(matches!(
        plugin.authorize(&mut same_ns).await,
        PluginResult::Continue
    ));
    assert!(!same_ns.metadata.contains_key("mesh_authz.ignored_baggage"));

    let mut other_ns =
        hbone_baggage_context(ZTUNNEL_EXACT, &format!("source.principal={LEDGER_ID}"));
    assert!(matches!(
        plugin.authorize(&mut other_ns).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        other_ns
            .metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

/// Empty inventory on the same exact matcher as a SameNamespace grant still
/// unions: empty does not wipe the other grant.
#[tokio::test]
async fn mesh_authz_duplicate_exact_empty_inventory_unions_with_same_namespace() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_spiffe_policy("sidecar-policy", ISTIO_SIDECAR_ID)],
        "trusted_hbone_assertors": [
            {"assertor": ZTUNNEL_EXACT, "asserts": []},
            {"assertor": ZTUNNEL_EXACT, "scope": "same_namespace"},
        ],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        ZTUNNEL_EXACT,
        &format!("source.principal={ISTIO_SIDECAR_ID}"),
    );

    assert!(matches!(
        plugin.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

/// Unrelated NodeWaypoint-shaped exact entries do not match a peer that is
/// not among them — fail closed as untrusted, not as out-of-scope on a
/// sibling's inventory.
#[tokio::test]
async fn mesh_authz_unrelated_exact_assertors_fail_closed_as_untrusted() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()],
        "trusted_hbone_assertors": [
            {"assertor": NODE_WAYPOINT_A, "asserts": [PAYMENTS_ID]},
            {"assertor": NODE_WAYPOINT_B, "asserts": [LEDGER_ID]},
            {"assertor": NODE_WAYPOINT_C, "asserts": []},
        ],
    }))
    .expect("plugin config");
    let mut ctx = hbone_baggage_context(
        "spiffe://cluster.local/ns/attacker/sa/waypoint",
        &format!("source.principal={PAYMENTS_ID}"),
    );

    assert!(matches!(
        plugin.authorize(&mut ctx).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("untrusted_assertor")
    );
}

/// An empty inventory on this node does not inherit a sibling node's grants.
#[tokio::test]
async fn mesh_authz_empty_inventory_does_not_inherit_sibling_node_grants() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_payments_policy()],
        "trusted_hbone_assertors": [
            {"assertor": NODE_WAYPOINT_A, "asserts": [PAYMENTS_ID]},
            {"assertor": NODE_WAYPOINT_B, "asserts": []},
        ],
    }))
    .expect("plugin config");
    let mut ctx =
        hbone_baggage_context(NODE_WAYPOINT_B, &format!("source.principal={PAYMENTS_ID}"));

    assert!(matches!(
        plugin.authorize(&mut ctx).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

#[tokio::test]
async fn workload_metrics_duplicate_exact_assertor_entries_union_grants() {
    let plugin = WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [
            {"assertor": ZTUNNEL_EXACT, "asserts": [PAYMENTS_ID]},
            {"assertor": ZTUNNEL_EXACT, "asserts": [LEDGER_ID]},
        ],
    }))
    .expect("plugin config");

    for asserted in [PAYMENTS_ID, LEDGER_ID] {
        let mut ctx = request_context(Some(ZTUNNEL_EXACT));
        ctx.metadata
            .insert("request_protocol".to_string(), "hbone".to_string());
        let mut headers = HashMap::from([(
            "baggage".to_string(),
            format!("source.principal={asserted}"),
        )]);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.metadata
                .get("mesh.source.principal")
                .map(String::as_str),
            Some(asserted)
        );
        assert!(!ctx.metadata.contains_key("mesh.ignored_baggage"));
    }

    let mut unlisted = request_context(Some(ZTUNNEL_EXACT));
    unlisted
        .metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/prod/sa/other".to_string(),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut unlisted, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        unlisted
            .metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some(ZTUNNEL_EXACT)
    );
    assert_eq!(
        unlisted
            .metadata
            .get("mesh.ignored_baggage")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

#[tokio::test]
async fn workload_metrics_exact_and_service_account_assertor_entries_union_grants() {
    let plugin = WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [
            {"assertor": ZTUNNEL_EXACT, "asserts": [PAYMENTS_ID]},
            "ztunnel",
        ],
    }))
    .expect("plugin config");

    let mut listed = request_context(Some(ZTUNNEL_EXACT));
    listed
        .metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        format!("source.principal={PAYMENTS_ID}"),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut listed, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        listed
            .metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some(PAYMENTS_ID)
    );
    assert!(!listed.metadata.contains_key("mesh.ignored_baggage"));

    let mut same_ns = request_context(Some(ZTUNNEL_EXACT));
    same_ns
        .metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        format!("source.principal={ISTIO_SIDECAR_ID}"),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut same_ns, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        same_ns
            .metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some(ISTIO_SIDECAR_ID)
    );
    assert!(!same_ns.metadata.contains_key("mesh.ignored_baggage"));

    let mut other_ns = request_context(Some(ZTUNNEL_EXACT));
    other_ns
        .metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        format!("source.principal={LEDGER_ID}"),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut other_ns, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        other_ns
            .metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some(ZTUNNEL_EXACT)
    );
    assert_eq!(
        other_ns
            .metadata
            .get("mesh.ignored_baggage")
            .map(String::as_str),
        Some("assertion_out_of_scope")
    );
}

#[tokio::test]
async fn workload_metrics_unrelated_exact_assertors_fail_closed_as_untrusted() {
    let plugin = WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [
            {"assertor": NODE_WAYPOINT_A, "asserts": [PAYMENTS_ID]},
            {"assertor": NODE_WAYPOINT_B, "asserts": []},
        ],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/attacker/sa/waypoint"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        format!("source.principal={PAYMENTS_ID}"),
    )]);

    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/attacker/sa/waypoint")
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("untrusted_assertor")
    );
}

#[test]
fn mesh_authz_rejects_assertor_entry_with_both_asserts_and_scope() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{
            "assertor": "waypoint",
            "asserts": ["spiffe://cluster.local/ns/prod/sa/payments"],
            "scope": "mesh_wide",
        }],
    })) {
        Ok(_) => panic!("ambiguous grant should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("must not set both"),
        "error should explain the conflict: {err}"
    );
}

#[test]
fn mesh_authz_rejects_mesh_wide_scope_for_bare_service_account_matcher() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{"assertor": "waypoint", "scope": "mesh_wide"}],
    })) {
        Ok(_) => panic!("namespace-blind matcher must not receive mesh-wide authority"),
        Err(err) => err,
    };
    assert!(
        err.contains("requires an exact `spiffe://` assertor"),
        "error should require an exact identity pin: {err}"
    );
}

#[test]
fn mesh_authz_rejects_unknown_assertor_scope() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{"assertor": "waypoint", "scope": "everything"}],
    })) {
        Ok(_) => panic!("unknown scope should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("everything"),
        "error should name the bad scope: {err}"
    );
}

#[test]
fn mesh_authz_rejects_trusted_hbone_assertor_object_misspelled_key() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{"assertor": "waypoint", "scpoe": "mesh_wide"}],
    })) {
        Ok(_) => panic!("misspelled object key should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("scpoe"),
        "error should name the unknown field: {err}"
    );
    assert!(
        err.contains("scope"),
        "error should suggest the intended field: {err}"
    );
}

#[test]
fn mesh_authz_rejects_trusted_hbone_assertor_object_with_extra_key() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{
            "assertor": "waypoint",
            "scope": "same_namespace",
            "extra": true,
        }],
    })) {
        Ok(_) => panic!("extra object key should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("extra"),
        "error should name the unknown field: {err}"
    );
    assert!(
        !err.contains("same_namespace"),
        "error should not treat the valid scope as the problem: {err}"
    );
}

#[test]
fn mesh_authz_rejects_assertor_entry_without_assertor_field() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{"asserts": []}],
    })) {
        Ok(_) => panic!("missing assertor should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("assertor"),
        "error should mention the missing field: {err}"
    );
}

#[test]
fn mesh_authz_rejects_non_spiffe_asserts_entry() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [{"assertor": "waypoint", "asserts": ["payments"]}],
    })) {
        Ok(_) => panic!("non-SPIFFE asserts entry should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("asserts"),
        "error should mention the field: {err}"
    );
}

#[test]
fn mesh_authz_rejects_trusted_hbone_assertors_non_string_entries() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": [42],
    })) {
        Ok(_) => panic!("plugin config should fail"),
        Err(err) => err,
    };
    assert!(
        err.contains("trusted_hbone_assertors"),
        "error should mention the field: {err}"
    );
}

#[test]
fn mesh_authz_rejects_trusted_hbone_assertors_invalid_uri_scheme() {
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        "trusted_hbone_assertors": ["https://cluster.local/ns/x/sa/y"],
    })) {
        Ok(_) => panic!("plugin config should fail"),
        Err(err) => err,
    };
    assert!(
        err.contains("trusted_hbone_assertors"),
        "error should mention the field: {err}"
    );
}

#[tokio::test]
async fn mesh_authz_ignores_hbone_baggage_without_authenticated_peer() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage")
            .map(String::as_str),
        Some("unauthenticated_hbone")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.unauthenticated")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("unauthenticated_baggage")
    );
}

#[tokio::test]
async fn mesh_authz_reads_split_hbone_baggage_headers() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.append(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    headers.append(
        "baggage",
        "destination.principal=spiffe://cluster.local/ns/default/sa/server"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);
    ctx.materialize_headers();

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_denies_percent_encoded_hbone_baggage_mismatch() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.append(
        "baggage",
        "destination.principal=spiffe://cluster.local/ns/default/sa/server"
            .parse()
            .expect("header value"),
    );
    headers.append(
        "baggage",
        "source.principal=spiffe%3A%2F%2Fcluster.local%2Fns%2Fdefault%2Fsa%2Fother"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);
    ctx.materialize_headers();

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 403);
            assert!(body.contains("Mesh authorization denied"));
        }
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
}

#[tokio::test]
async fn mesh_authz_normalizes_header_policy_keys_at_construction() {
    let mut policy = allow_client_policy(PolicyAction::Allow);
    policy.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([("X-Tenant".to_string(), "prod".to_string())]),
        ..RequestMatch::default()
    }];
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    headers.insert("x-tenant", "prod".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_collapses_conflicting_header_policy_keys() {
    // Spec change (PR #992 / commit 8cdba9d8): the previous behavior left
    // case-colliding policy header entries verbatim, which made them
    // unmatchable and effectively created a bypass for deny rules
    // expressed with mixed-case keys. Normalization now collapses every
    // header key to lowercase, so a policy carrying both `X-Tenant=prod`
    // and `x-tenant=dev` ends up with a single `x-tenant` entry. HashMap
    // iteration order is unspecified, so either value can survive the
    // collapse — what matters is that the policy is now deterministic for
    // any one process and that authorization evaluates against the
    // collapsed entry rather than against the ambiguous original pair.
    //
    // To keep this test stable, we use the SAME value on both colliding
    // keys so the collapse outcome is the same regardless of which entry
    // wins. The policy then unambiguously matches the request, and the
    // regression guard is that authz still evaluates header rules after
    // case-collapse rather than silently ignoring the rule pair.
    let mut policy = allow_client_policy(PolicyAction::Allow);
    policy.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([
            ("X-Tenant".to_string(), "prod".to_string()),
            ("x-tenant".to_string(), "prod".to_string()),
        ]),
        ..RequestMatch::default()
    }];
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    headers.insert("x-tenant", "prod".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "post-collapse policy must match a request whose header equals the surviving canonical value, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_ignores_raw_reserved_header_when_materialized_map_filtered() {
    let mut policy = allow_client_policy(PolicyAction::Allow);
    policy.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-consumer-username]".to_string(),
        values: vec!["admin".to_string()],
        not_values: Vec::new(),
    }];
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-consumer-username",
        "admin".parse().expect("header value"),
    );
    ctx.set_raw_headers(headers);
    ctx.materialize_headers();

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 403);
            assert!(body.contains("Mesh authorization denied"));
        }
        other => panic!("expected implicit deny for spoofed reserved header, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_ignores_raw_reserved_path_param_header() {
    let mut policy = allow_client_policy(PolicyAction::Allow);
    policy.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-path-param-user]".to_string(),
        values: vec!["admin".to_string()],
        not_values: Vec::new(),
    }];
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    headers.insert("x-path-param-user", "admin".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 403);
            assert!(body.contains("Mesh authorization denied"));
        }
        other => panic!("expected implicit deny for spoofed path-param header, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_skips_header_materialization_without_header_rules() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    headers.insert("x-unused", "still-raw".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.headers.is_empty());
}

#[tokio::test]
async fn mesh_authz_uses_materialized_host_backfilled_from_authority() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_host_policy("api.example.com")]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "api.example.com".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_strips_host_port_before_matching_policy() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_host_policy("api.example.com")]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "api.example.com:443".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_preserves_host_policy_authority_port() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_host_policy("api.example.com:8443")]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "host",
        "api.example.com:8443".parse().expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_rejects_non_matching_host_policy() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_host_policy("api.example.com")]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "other.example.com".parse().expect("header value"));
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
}

#[tokio::test]
async fn mesh_authz_matches_http_frontend_port_policy() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "port-policy",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{
                "to": [{"ports": [8443]}],
                "action": "allow"
            }]
        }]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.frontend_listen_port = Some(8443);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn workload_metrics_adds_identity_metadata_without_header_changes() {
    let plugin = WorkloadMetrics::new(&json!({
        "node_id": "node-a",
        "topology": "sidecar",
        "namespace": "default",
        "labels": {
            "app": "client",
            "service.istio.io/canonical-name": "client-svc"
        }
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "svc-proxy",
        "name": "payments",
        "namespace": "default",
        "hosts": ["payments.default.svc.cluster.local"],
        "backend_host": "127.0.0.1",
        "backend_port": 8080
    }))
    .expect("proxy fixture");
    ctx.matched_proxy = Some(Arc::new(proxy));
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(headers.is_empty());
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.namespace")
            .map(String::as_str),
        Some("default")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.destination.service")
            .map(String::as_str),
        Some("payments")
    );
    assert_eq!(
        ctx.metadata.get("mesh.topology").map(String::as_str),
        Some("sidecar")
    );
    assert_eq!(
        ctx.metadata.get("mesh.source.workload").map(String::as_str),
        Some("client-svc")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.request_protocol")
            .map(String::as_str),
        Some("http")
    );
}

#[tokio::test]
async fn workload_metrics_reads_hbone_baggage_source_identity() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/client".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("client")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
}

#[tokio::test]
async fn workload_metrics_marks_mtls_when_http_peer_cert_has_no_spiffe_id() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(None);
    ctx.tls_client_cert_der = Some(Arc::new(vec![0x30, 0x82, 0x01, 0x00]));
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
    assert!(!ctx.metadata.contains_key("mesh.source.principal"));
}

#[tokio::test]
async fn workload_metrics_reads_split_hbone_baggage_headers() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut raw_headers = http::HeaderMap::new();
    raw_headers.append(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    raw_headers.append(
        "baggage",
        "destination.principal=spiffe://cluster.local/ns/default/sa/server"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(raw_headers);
    ctx.materialize_headers();
    let mut headers = std::mem::take(&mut ctx.headers);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("client")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
}

#[tokio::test]
async fn workload_metrics_reads_forwarded_materialized_hbone_baggage() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut raw_headers = http::HeaderMap::new();
    raw_headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(raw_headers);
    ctx.materialize_headers();
    let mut headers = std::mem::take(&mut ctx.headers);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("client")
    );
}

#[tokio::test]
async fn workload_metrics_ignores_stale_materialized_hbone_baggage() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.headers.insert(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/client".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("ztunnel")
    );
}

#[tokio::test]
async fn workload_metrics_does_not_trust_hbone_baggage_without_authenticated_peer() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/client".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("none")
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("unauthenticated_hbone")
    );
    assert!(!ctx.metadata.contains_key("mesh.source.principal"));
    assert!(!ctx.metadata.contains_key("mesh.source.service_account"));
}

#[tokio::test]
async fn workload_metrics_uses_workload_hint_when_peer_identity_absent() {
    let plugin = WorkloadMetrics::new(&json!({
        "topology": "ambient",
        "namespace": "default",
        "workload_spiffe_id": "spiffe://cluster.local/ns/default/sa/api",
        "labels": {
            "app.kubernetes.io/name": "api"
        }
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc+proto".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/api")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.trust_domain")
            .map(String::as_str),
        Some("cluster.local")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.namespace")
            .map(String::as_str),
        Some("default")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("api")
    );
    assert_eq!(
        ctx.metadata.get("mesh.source.workload").map(String::as_str),
        Some("api")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.request_protocol")
            .map(String::as_str),
        Some("grpc")
    );
}

#[tokio::test]
async fn mesh_authz_drops_baggage_with_mismatched_trust_domain() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_ztunnel_policy()]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://attacker.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage")
            .map(String::as_str),
        Some("trust_domain_mismatch")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage.trust_domain_mismatch")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn mesh_authz_accepts_baggage_in_aliased_trust_domain() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)],
        // Without `local_trust_domain`, the aliases are the whole set.
        "trust_domain_aliases": ["cluster.local", "partner.local"]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://partner.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("mesh_authz.ignored_baggage"));
}

/// Trust-domain equivalence is a set: an assertor may cross trust domains only
/// between two members of it. Authorization and telemetry decide alike.
#[tokio::test]
async fn hbone_baggage_crosses_trust_domains_only_within_the_equivalence_set() {
    const LOCAL_AND_ALIASES: &str = "local_and_aliases";
    const ALIASES_ONLY: &str = "aliases_only";
    const NO_ALIASES: &str = "no_aliases";
    let gate = |shape: &str| match shape {
        LOCAL_AND_ALIASES => json!({
            "local_trust_domain": "a.example",
            "trust_domain_aliases": ["legacy.example"]
        }),
        ALIASES_ONLY => json!({"trust_domain_aliases": ["legacy.example", "a.example"]}),
        _ => json!({"local_trust_domain": "a.example"}),
    };

    for (shape, peer_domain, asserted_domain, honored) in [
        // The peer is in the set.
        (LOCAL_AND_ALIASES, "legacy.example", "a.example", true),
        (LOCAL_AND_ALIASES, "a.example", "legacy.example", true),
        (ALIASES_ONLY, "legacy.example", "a.example", true),
        (ALIASES_ONLY, "a.example", "legacy.example", true),
        // The peer is not: it speaks for its own trust domain only.
        (LOCAL_AND_ALIASES, "partner.example", "a.example", false),
        (
            LOCAL_AND_ALIASES,
            "partner.example",
            "legacy.example",
            false,
        ),
        (ALIASES_ONLY, "partner.example", "a.example", false),
        (
            LOCAL_AND_ALIASES,
            "partner.example",
            "partner.example",
            true,
        ),
        // The asserted identity is not.
        (LOCAL_AND_ALIASES, "a.example", "partner.example", false),
        // No aliases: every trust domain stands alone.
        (NO_ALIASES, "a.example", "a.example", true),
        (NO_ALIASES, "a.example", "legacy.example", false),
        (NO_ALIASES, "legacy.example", "a.example", false),
    ] {
        let case = format!("{shape}: {peer_domain} asserts {asserted_domain}");
        let peer = format!("spiffe://{peer_domain}/ns/prod/sa/waypoint");
        let asserted = format!("spiffe://{asserted_domain}/ns/prod/sa/client");

        let mut policy = allow_client_policy(PolicyAction::Allow);
        policy.rules[0].from = vec![PrincipalMatch {
            spiffe_id_pattern: Some(asserted.clone()),
            ..PrincipalMatch::default()
        }];
        let mut config = gate(shape);
        config["mesh_policies"] = json!([policy]);
        let authz = MeshAuthz::new(&config).expect("mesh_authz config");
        let mut ctx = request_context(Some(&peer));
        ctx.metadata
            .insert("request_protocol".to_string(), "hbone".to_string());
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "baggage",
            format!("source.principal={asserted}")
                .parse()
                .expect("header value"),
        );
        ctx.set_raw_headers(headers);
        let result = authz.authorize(&mut ctx).await;
        assert_eq!(
            matches!(result, PluginResult::Continue),
            honored,
            "{case}: {result:?}"
        );
        let mismatch = (!honored).then_some("trust_domain_mismatch");
        assert_eq!(
            ctx.metadata
                .get("mesh_authz.ignored_baggage")
                .map(String::as_str),
            mismatch,
            "{case}"
        );

        let expected_principal = if honored { &asserted } else { &peer };
        for metrics in [
            WorkloadMetrics::new(&gate(shape)).expect("workload_metrics config"),
            metrics_with_effective_gates(json!([gate(shape)])),
        ] {
            let (principal, reason) = metrics_baggage_outcome(&metrics, &peer, &asserted).await;
            assert_eq!(&principal, expected_principal, "{case}");
            assert_eq!(reason.as_deref(), mismatch, "{case}");
        }
    }
}

#[tokio::test]
async fn mesh_authz_hbone_alias_lookup_does_not_require_source_in_slice_workloads() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": {
            "node_id": "node-a",
            "namespace": "default",
            "version": "test",
            "workloads": [],
            "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
        },
        "local_trust_domain": "cluster.local",
        "trust_domain_aliases": ["partner.local"]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://partner.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://cluster.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !ctx.metadata.contains_key("mesh_authz.ignored_baggage"),
        "HBONE baggage trust-domain aliasing is independent of slice.workloads"
    );
}

#[tokio::test]
async fn mesh_authz_rejected_baggage_mismatch_records_deny_policy() {
    let plugin = MeshAuthz::new(&json!({
        // Policy only allows the baggage workload identity. After we drop
        // the cross-trust-domain baggage, the peer (ztunnel) identity
        // doesn't match, so this rejects.
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "baggage",
        "source.principal=spiffe://attacker.local/ns/default/sa/client"
            .parse()
            .expect("header value"),
    );
    ctx.set_raw_headers(headers);

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.ignored_baggage")
            .map(String::as_str),
        Some("trust_domain_mismatch")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("trust_domain_mismatch")
    );
}

#[tokio::test]
async fn mesh_authz_rejects_invalid_trust_domain_alias() {
    let result = MeshAuthz::new(&json!({
        "trust_domain_aliases": ["NotLowercase.Test"]
    }));
    let err = match result {
        Ok(_) => panic!("invalid alias should fail construction"),
        Err(e) => e,
    };
    assert!(err.contains("`trust_domain_aliases[0]`"), "{err}");
    assert!(err.contains("not a valid trust domain"), "{err}");
    assert!(!err.contains("NotLowercase.Test"), "{err}");
}

#[tokio::test]
async fn workload_metrics_drops_baggage_with_mismatched_trust_domain() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://attacker.local/ns/default/sa/client".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/ztunnel")
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("trust_domain_mismatch")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
}

/// A non-assertor peer (an ordinary workload, not ztunnel/waypoint) cannot
/// rewrite the telemetry source identity via forged HBONE baggage — even when
/// the baggage trust domain matches the peer's. The baggage is dropped and the
/// peer-cert identity is used, mirroring `mesh_authz`'s untrusted-assertor gate
/// so dashboards/graph/spans cannot be made to mis-attribute source identity.
#[tokio::test]
async fn workload_metrics_ignores_baggage_from_untrusted_assertor() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    // sa/client is NOT a default trusted assertor (ztunnel/waypoint).
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        // Same trust domain as the peer, so ONLY the assertor gate (not the
        // trust-domain check) can block this forged victim identity.
        "source.principal=spiffe://cluster.local/ns/victim/sa/other".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    // Attribution falls back to the peer cert identity, NOT the forged baggage.
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
    assert_eq!(
        ctx.metadata.get("mesh.ignored_baggage").map(String::as_str),
        Some("untrusted_assertor")
    );
}

/// A custom-configured assertor (matching the peer SA) honors the baggage,
/// confirming the gate is the shared `mesh_authz` allow-list and configurable —
/// not a hardcoded ztunnel/waypoint check.
#[tokio::test]
async fn workload_metrics_honors_baggage_from_configured_assertor() {
    let plugin = WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [{
            "assertor": "client",
            "asserts": ["spiffe://cluster.local/ns/web/sa/frontend"],
        }]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/web/sa/frontend".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/web/sa/frontend")
    );
    assert!(!ctx.metadata.contains_key("mesh.ignored_baggage"));
}

#[tokio::test]
async fn workload_metrics_sampling_zero_records_unsampled() {
    let plugin = WorkloadMetrics::new(&json!({
        "sampling_percentage": 0.0
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn workload_metrics_on_stream_connect_adds_source_identity_metadata() {
    let plugin = WorkloadMetrics::new(&json!({
        "node_id": "node-a",
        "topology": "sidecar",
        "labels": {
            "service.istio.io/canonical-name": "client-svc"
        }
    }))
    .expect("plugin config");
    let mut ctx = StreamConnectionContext::new(
        "127.0.0.1".to_string(),
        "127.0.0.1".to_string(),
        "tcp-proxy".to_string(),
        Some("payments-tcp".to_string()),
        15432,
        BackendScheme::Tcp,
        Arc::new(ConsumerIndex::new(&[])),
    );
    ctx.authenticated_identity = Some("spiffe://cluster.local/ns/default/sa/client".to_string());
    ctx.tls_client_cert_der = Some(Arc::new(vec![1, 2, 3]));

    let result = plugin.on_stream_connect(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let metadata = ctx.metadata.expect("stream metadata");
    assert_eq!(
        metadata.get("mesh.source.principal").map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
    assert_eq!(
        metadata.get("mesh.source.namespace").map(String::as_str),
        Some("default")
    );
    assert_eq!(
        metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("client")
    );
    // The authenticated peer, not this sidecar's own workload, is the source
    // of an undirected stream (issue #7830): its workload labels come from the
    // peer identity, never from the local `client-svc` canonical name.
    assert_eq!(
        metadata.get("mesh.source.workload").map(String::as_str),
        Some("client")
    );
    assert_eq!(
        metadata
            .get("mesh.connection_security_policy")
            .map(String::as_str),
        Some("mutual_tls")
    );
    assert_eq!(
        metadata.get("mesh.topology").map(String::as_str),
        Some("sidecar")
    );
}

#[tokio::test]
async fn workload_metrics_accepts_baggage_in_aliased_trust_domain() {
    let plugin = WorkloadMetrics::new(&json!({
        "local_trust_domain": "cluster.local",
        "trust_domain_aliases": ["partner.local"]
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://partner.local/ns/default/sa/ztunnel"));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/client".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/client")
    );
    assert!(!ctx.metadata.contains_key("mesh.ignored_baggage"));
}

#[test]
fn workload_metrics_rejects_trusted_hbone_assertor_object_unknown_key() {
    let err = match WorkloadMetrics::new(&json!({
        "trusted_hbone_assertors": [{"assertor": "waypoint", "scpoe": "mesh_wide"}],
    })) {
        Ok(_) => panic!("misspelled object key should fail construction"),
        Err(err) => err,
    };
    assert!(
        err.contains("scpoe"),
        "error should name the unknown field: {err}"
    );
    assert!(
        err.contains("workload_metrics:"),
        "error should be prefixed by the plugin: {err}"
    );
}

fn metrics_config_with_effective_gates(gates: serde_json::Value) -> serde_json::Value {
    let mut config = json!({});
    config[EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES_KEY] = gates;
    config
}

fn metrics_with_effective_gates(gates: serde_json::Value) -> WorkloadMetrics {
    WorkloadMetrics::new(&metrics_config_with_effective_gates(gates))
        .expect("effective gate config")
}

async fn metrics_baggage_outcome(
    plugin: &WorkloadMetrics,
    peer: &str,
    asserted: &str,
) -> (String, Option<String>) {
    let mut ctx = request_context(Some(peer));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        format!("source.principal={asserted}"),
    )]);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let principal = ctx
        .metadata
        .get("mesh.source.principal")
        .cloned()
        .expect("source principal");
    let reason = ctx.metadata.get("mesh.ignored_baggage").cloned();
    (principal, reason)
}

/// Capture-on: managed inventory is narrower than an operator mesh-wide
/// override. Telemetry must refuse what the managed gate refuses.
#[tokio::test]
async fn workload_metrics_conjunctive_gates_refuse_what_managed_refuses() {
    let plugin = metrics_with_effective_gates(json!([
        {
            "trusted_hbone_assertors": [{
                "assertor": "waypoint",
                "asserts": ["spiffe://cluster.local/ns/prod/sa/payments"]
            }]
        },
        {
            "trusted_hbone_assertors": [{
                "assertor": "spiffe://cluster.local/ns/prod/sa/waypoint",
                "scope": "mesh_wide"
            }]
        }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://cluster.local/ns/other/sa/victim",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("assertion_out_of_scope"));
}

/// Capture-on: operator `[]` is narrower than the managed default. Telemetry
/// must refuse what the operator gate refuses.
#[tokio::test]
async fn workload_metrics_conjunctive_gates_refuse_what_operator_empty_list_refuses() {
    let plugin = metrics_with_effective_gates(json!([
        {},
        { "trusted_hbone_assertors": [] }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("untrusted_assertor"));
}

/// Both enabled gates allow the same same-namespace assertion.
#[tokio::test]
async fn workload_metrics_conjunctive_gates_honor_when_every_gate_allows() {
    let plugin = metrics_with_effective_gates(json!([
        { "trusted_hbone_assertors": ["waypoint"] },
        {}
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/payments");
    assert!(reason.is_none());
}

/// A disabled operator is not an effective gate: a single managed/default
/// gate still honors same-namespace assertion.
#[tokio::test]
async fn workload_metrics_single_managed_gate_ignores_absent_disabled_operator() {
    let plugin = metrics_with_effective_gates(json!([{}]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/payments");
    assert!(reason.is_none());
}

/// Multiple enabled operator gates outside capture are conjunctive.
#[tokio::test]
async fn workload_metrics_multiple_operator_gates_are_conjunctive() {
    let plugin = metrics_with_effective_gates(json!([
        { "trusted_hbone_assertors": ["waypoint"] },
        { "trusted_hbone_assertors": ["ztunnel"] }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("untrusted_assertor"));
}

/// One gate's trust-domain aliases must not silently widen another gate.
#[tokio::test]
async fn workload_metrics_per_gate_trust_domain_aliases_do_not_widen_sibling() {
    let plugin = metrics_with_effective_gates(json!([
        { "trusted_hbone_assertors": ["waypoint"] },
        {
            "trusted_hbone_assertors": ["waypoint"],
            "local_trust_domain": "cluster.local",
            "trust_domain_aliases": ["partner.local"]
        }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/prod/sa/waypoint",
        "spiffe://partner.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/prod/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("trust_domain_mismatch"));
}

/// One gate's per-entry `scope: mesh_wide` must not silently widen a sibling
/// that still grants same-namespace only.
#[tokio::test]
async fn workload_metrics_per_gate_mesh_wide_scope_does_not_widen_sibling() {
    let plugin = metrics_with_effective_gates(json!([
        { "trusted_hbone_assertors": ["waypoint"] },
        {
            "trusted_hbone_assertors": [{
                "assertor": "spiffe://cluster.local/ns/attacker/sa/waypoint",
                "scope": "mesh_wide"
            }]
        }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/attacker/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/attacker/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("assertion_out_of_scope"));
}

/// Refusal precedence across gates is stable: untrusted_assertor wins over
/// assertion_out_of_scope; trust-domain mismatch stays distinct.
#[tokio::test]
async fn workload_metrics_conjunctive_refusal_precedence_is_stable() {
    let plugin = metrics_with_effective_gates(json!([
        { "trusted_hbone_assertors": [] },
        { "trusted_hbone_assertors": ["waypoint"] }
    ]));
    let (principal, reason) = metrics_baggage_outcome(
        &plugin,
        "spiffe://cluster.local/ns/attacker/sa/waypoint",
        "spiffe://cluster.local/ns/prod/sa/payments",
    )
    .await;
    assert_eq!(principal, "spiffe://cluster.local/ns/attacker/sa/waypoint");
    assert_eq!(reason.as_deref(), Some("untrusted_assertor"));
    assert_ne!(
        reason.as_deref(),
        Some("spiffe://cluster.local/ns/prod/sa/payments")
    );
}

#[test]
fn workload_metrics_rejects_malformed_effective_authz_gates() {
    let not_array = WorkloadMetrics::new(&metrics_config_with_effective_gates(json!({})));
    let err = not_array
        .err()
        .expect("non-array gates must fail construction");
    assert!(
        err.contains(EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES_KEY),
        "{err}"
    );

    let not_object =
        WorkloadMetrics::new(&metrics_config_with_effective_gates(json!(["waypoint"])));
    let err = not_object
        .err()
        .expect("non-object gate must fail construction");
    assert!(err.contains("must be an object"), "{err}");

    let unknown = WorkloadMetrics::new(&metrics_config_with_effective_gates(json!([{
        "trusted_hbone_assertors": [],
        "nope": true
    }])));
    let err = unknown
        .err()
        .expect("unknown gate key must fail construction");
    assert!(err.contains("nope"), "{err}");

    let empty = WorkloadMetrics::new(&metrics_config_with_effective_gates(json!([])));
    let err = empty.err().expect("empty gate list must fail construction");
    assert!(err.contains("at least one gate"), "{err}");
}

#[test]
fn workload_metrics_rejects_over_bound_effective_authz_gates() {
    let gates = vec![json!({}); MAX_EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES + 1];
    let err = WorkloadMetrics::new(&metrics_config_with_effective_gates(
        serde_json::Value::Array(gates),
    ))
    .err()
    .expect("over-bound gate list must fail construction");
    assert!(
        err.contains(&MAX_EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES.to_string()),
        "{err}"
    );
}

#[tokio::test]
async fn workload_metrics_rejects_invalid_trust_domain_alias() {
    let result = WorkloadMetrics::new(&json!({
        "trust_domain_aliases": ["Bad.Trust"]
    }));
    let err = match result {
        Ok(_) => panic!("invalid alias should fail construction"),
        Err(e) => e,
    };
    assert!(err.contains("`trust_domain_aliases[0]`"), "{err}");
    assert!(err.contains("not a valid trust domain"), "{err}");
    assert!(!err.contains("Bad.Trust"), "{err}");
}

// ── PolicyScope enforcement tests ────────────────────────────────────────────
//
// These tests pin the security-correctness contract that `mesh_authz`
// honors `PolicyScope`. Before this fix, every policy in `slice.mesh_policies`
// applied to every workload regardless of scope, which let a namespace-scoped
// DENY in namespace `A` reject traffic in namespace `B`, and a namespace- /
// workload-scoped ALLOW raise the implicit-deny floor for unrelated proxies.

fn policy_with_scope(name: &str, scope: PolicyScope, action: PolicyAction) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope,
        rules: vec![MeshRule {
            from: Vec::new(),
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action,
        }],
    }
}

fn capture_successful_mesh_constructor(construct: impl FnOnce()) -> Vec<serde_json::Value> {
    super::plugin_utils::install_interest_floor();
    let logs = super::plugin_utils::CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .with_writer(logs.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        construct();
    });
    logs.contents()
        .lines()
        .map(|line| serde_json::from_str(line).expect("captured structured event"))
        .collect()
}

#[test]
fn successful_mesh_wide_assertor_warnings_withhold_identity_and_keep_ordinals() {
    let identity = "spiffe://example.org/ns/private/sa/identity_marker_5594";
    let config = json!({"trusted_hbone_assertors": [
        {"assertor": "waypoint", "scope": "same_namespace"},
        {"assertor": identity, "scope": "mesh_wide"}
    ]});
    for (caller, gate) in [
        ("mesh_authz", None),
        ("workload_metrics", None),
        ("workload_metrics", Some(1)),
    ] {
        let events = capture_successful_mesh_constructor(|| {
            if caller == "mesh_authz" {
                assert!(MeshAuthz::new(&config).is_ok());
            } else {
                let config = if gate.is_some() {
                    json!({"_effective_mesh_authz_baggage_gates": [{}, config]})
                } else {
                    config.clone()
                };
                assert!(WorkloadMetrics::new(&config).is_ok());
            }
        });
        let warnings: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["field"] == "trusted_hbone_assertors")
            .collect();
        assert_eq!(warnings.len(), 1, "{events:?}");
        let fields = &warnings[0]["fields"];
        assert_eq!(fields["caller"], caller);
        assert_eq!(fields["assertor_index"], 1);
        if let Some(index) = gate {
            assert_eq!(fields["effective_gate_index"], index);
        }
        assert_eq!(fields["assertor"], "<redacted scalar>");
        let message = fields["message"].as_str().unwrap();
        for expected in ["SECURITY", "`scope` `mesh_wide`", "`asserts`"] {
            assert!(message.contains(expected), "{message}");
        }
        let captured = serde_json::to_string(&events).unwrap();
        assert!(!captured.contains("identity_marker_5594"), "{captured}");
        assert!(!captured.contains("example.org"), "{captured}");
    }
}

#[test]
fn successful_audit_selector_warning_withholds_policy_and_keeps_index() {
    let name = "'policy_marker_5594`\"\\\n";
    let events = capture_successful_mesh_constructor(|| {
        let config = json!({"mesh_policies": [
            policy_with_scope("ordinary", PolicyScope::MeshWide, PolicyAction::Audit),
            policy_with_scope(name, PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    namespace: None,
                    labels: HashMap::from([("app".into(), "private".into())]),
                },
            }, PolicyAction::Audit)
        ]});
        assert!(MeshAuthz::new(&config).is_ok());
    });
    let event = events
        .iter()
        .find(|event| event["fields"]["field"] == "mesh_policies")
        .expect("successful audit-only constructor must still warn");
    let fields = &event["fields"];
    assert_eq!(fields["policy_index"], 1);
    assert_eq!(fields["policy"], "<redacted scalar>");
    let message = fields["message"].as_str().unwrap();
    for expected in [
        "mesh_authz",
        "not enforced here",
        "`mesh_slice.labels`",
        "`FERRUM_MESH_WORKLOAD_LABELS`",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    let captured = serde_json::to_string(&events).unwrap();
    assert!(!captured.contains("policy_marker_5594"), "{captured}");
}

#[tokio::test]
async fn mesh_authz_mesh_wide_allow_applies_to_any_workload() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
        "namespace": "billing",
        "labels": {"app": "api"},
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_namespace_scoped_allow_does_not_affect_other_namespaces() {
    // Cross-namespace ALLOW must NOT raise `saw_allow` for an unrelated proxy.
    // Pre-fix: this returned Reject{implicit-deny}.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "ns-a-allow",
            PolicyScope::Namespace { namespace: "team-a".to_string() },
            PolicyAction::Allow,
        )],
        "namespace": "team-b",
        "labels": {},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-b/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "namespace-scoped ALLOW in team-a must not implicit-deny team-b traffic, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_namespace_scoped_allow_applies_in_matching_namespace() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "ns-a-allow",
            PolicyScope::Namespace { namespace: "team-a".to_string() },
            PolicyAction::Allow,
        )],
        "namespace": "team-a",
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-a/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    // Allow rule has no `from` — empty principals match anything → matched_allow.
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_namespace_scoped_deny_only_denies_in_matching_namespace() {
    // DENY in team-a must not deny team-b.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "ns-a-deny",
            PolicyScope::Namespace { namespace: "team-a".to_string() },
            PolicyAction::Deny,
        )],
        "namespace": "team-b",
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-b/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "namespace-scoped DENY in team-a must not deny team-b traffic, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_namespace_scoped_deny_denies_in_matching_namespace() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "ns-a-deny",
            PolicyScope::Namespace { namespace: "team-a".to_string() },
            PolicyAction::Deny,
        )],
        "namespace": "team-a",
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-a/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("ns-a-deny")
    );
}

#[tokio::test]
async fn mesh_authz_workload_selector_subset_match_applies() {
    let selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        namespace: None,
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "wl-allow",
            PolicyScope::WorkloadSelector { selector },
            PolicyAction::Allow,
        )],
        "labels": {"app": "api", "tier": "frontend"},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/api"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_workload_selector_missing_label_does_not_affect_unrelated_workloads() {
    // Selector requires `app=api`; this workload has `app=worker` → policy must
    // NOT apply, so the unrelated proxy continues as if the policy were absent.
    let selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        namespace: None,
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "wl-allow",
            PolicyScope::WorkloadSelector { selector },
            PolicyAction::Allow,
        )],
        "labels": {"app": "worker"},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/worker"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "WorkloadSelector ALLOW for app=api must not implicit-deny app=worker, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_workload_selector_empty_labels_matches_any_workload() {
    // Empty labels + no namespace applies to any workload. This test pins the
    // selector contract.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "wl-any-allow",
            PolicyScope::WorkloadSelector { selector: WorkloadSelector::default() },
            PolicyAction::Allow,
        )],
        "namespace": "anything",
        "labels": {"role": "backend"},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/anything/sa/anyone"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_workload_selector_namespace_and_labels_combined() {
    // Selector requires both namespace=team-a AND app=api. Proxy is namespace
    // team-a but app=worker → policy must NOT apply.
    let selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "api".to_string())]),
        namespace: Some("team-a".to_string()),
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "wl-team-a-api-allow",
            PolicyScope::WorkloadSelector { selector },
            PolicyAction::Allow,
        )],
        "namespace": "team-a",
        "labels": {"app": "worker"},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-a/sa/worker"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_workload_selector_namespace_mismatch_does_not_apply() {
    // Selector requires namespace=team-a (with empty labels = any workload in
    // team-a). Proxy is in team-b → policy must NOT apply.
    let selector = WorkloadSelector {
        labels: HashMap::new(),
        namespace: Some("team-a".to_string()),
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "wl-team-a-allow",
            PolicyScope::WorkloadSelector { selector },
            PolicyAction::Allow,
        )],
        "namespace": "team-b",
        "labels": {},
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-b/sa/anyone"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_cross_namespace_deny_and_in_namespace_allow_compose_correctly() {
    // The original bug surfaces here: a Namespace{team-a} DENY plus a
    // MeshWide ALLOW. Pre-fix: the team-a DENY would return Reject regardless
    // of which namespace the proxy lived in. Post-fix: in team-b only the
    // MeshWide ALLOW applies → Continue.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [
            policy_with_scope(
                "team-a-deny",
                PolicyScope::Namespace { namespace: "team-a".to_string() },
                PolicyAction::Deny,
            ),
            policy_with_scope(
                "mesh-wide-allow",
                PolicyScope::MeshWide,
                PolicyAction::Allow,
            ),
        ],
        "namespace": "team-b",
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-b/sa/client"));

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn mesh_authz_slice_embedded_identity_drives_scope_filter() {
    // mesh-mode injection passes a full `mesh_slice` whose `namespace` and
    // `labels` describe the proxy's own workload. The plugin must use those
    // when filtering policies — explicit namespace/labels override is not
    // required when the slice already carries the identity.
    use ferrum_edge::modes::mesh::slice::MeshSlice;

    let slice = MeshSlice {
        namespace: "team-b".to_string(),
        labels: [("app".to_string(), "worker".to_string())]
            .into_iter()
            .collect(),
        mesh_policies: vec![policy_with_scope(
            "team-a-deny",
            PolicyScope::Namespace {
                namespace: "team-a".to_string(),
            },
            PolicyAction::Deny,
        )],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({"mesh_slice": slice})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-b/sa/worker"));

    let result = plugin.authorize(&mut ctx).await;

    // Pre-fix: team-a-deny would deny team-b traffic. Post-fix: filtered out.
    assert!(matches!(result, PluginResult::Continue));
}

// ── requestPrincipals JWT enforcement (Phase C) ─────────────────────────────
//
// These tests pin the Istio-compatible `requestPrincipals` semantics:
//
// 1. `jwks_auth` sets `ctx.metadata["mesh.request_principal"]` = `{iss}/{sub}`.
// 2. `mesh_authz` passes that metadata value as `MeshAuthzRequest.request_principal`.
// 3. `MeshRule.request_principals` (from `from[].source.requestPrincipals`)
//    filters rules by glob-matching the request principal.
// 4. Empty `request_principals` means "any" (no filter).
// 5. Non-empty `request_principals` + no JWT (`None`) fails the match.

fn request_principal_policy(name: &str, action: PolicyAction, patterns: Vec<String>) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector::default(),
        },
        rules: vec![MeshRule {
            request_principals: patterns,
            action,
            ..MeshRule::default()
        }],
    }
}

#[tokio::test]
async fn mesh_authz_request_principals_allow_matching_jwt() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "require-jwt",
            PolicyAction::Allow,
            vec!["https://auth.example.com/user-123".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://auth.example.com/user-123".to_string(),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "matching request principal should be allowed, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_request_principals_deny_non_matching_jwt() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "require-jwt",
            PolicyAction::Allow,
            vec!["https://auth.example.com/admin-*".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://auth.example.com/user-123".to_string(),
    );

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("non-matching request principal should be denied, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
}

#[tokio::test]
async fn mesh_authz_request_principals_deny_missing_jwt() {
    // A rule requiring requestPrincipals must reject anonymous (no-JWT) requests.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "require-any-jwt",
            PolicyAction::Allow,
            vec!["*".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    // No mesh.request_principal metadata — anonymous request

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("missing JWT should trigger implicit deny, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_request_principals_wildcard_matches_any_jwt() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "require-any-jwt",
            PolicyAction::Allow,
            vec!["*".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://any-issuer.example.com/any-subject".to_string(),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "wildcard should match any JWT principal, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_empty_request_principals_allows_anonymous() {
    // An empty request_principals list means "no filter" — anonymous is fine.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "no-jwt-constraint",
            PolicyAction::Allow,
            vec![],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "empty request_principals should allow anonymous, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_request_principals_deny_rule_blocks_jwt() {
    // A DENY rule with requestPrincipals should block matching JWTs.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "deny-admin",
            PolicyAction::Deny,
            vec!["https://auth.example.com/admin-*".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://auth.example.com/admin-root".to_string(),
    );

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("deny rule should block matching JWT, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("deny-admin")
    );
}

#[tokio::test]
async fn mesh_authz_request_principals_deny_rule_skips_non_matching_jwt() {
    // A DENY rule with requestPrincipals should NOT block non-matching JWTs.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [request_principal_policy(
            "deny-admin",
            PolicyAction::Deny,
            vec!["https://auth.example.com/admin-*".to_string()],
        )]
    }))
    .expect("plugin config");
    let mut ctx = request_context(None);
    ctx.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://auth.example.com/user-123".to_string(),
    );

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "deny rule should not block non-matching JWT, got {result:?}"
    );
}

// GAP-2M.4 - per-pod policy scoping for node-waypoint topology.
//
// When `per_pod_policy_scoping: true`, MeshAuthz skips the construction-time
// slice-level scope filter (one listener serves many pods, so the slice's
// namespace/labels don't represent a single workload). Instead, the
// per-request filter consults the `PolicyScopeCache` set on `RequestContext`
// by the node-waypoint accept path. These tests cover:
//   1. Namespace-scoped policy applies only to pods in that namespace.
//   2. Workload-selector ALLOW gates implicit-deny by source-pod labels.
//   3. Missing scope + per_pod_policy_scoping=true fails closed (403) when
//      scoped policies exist, and falls through to mesh-wide-only when the
//      mesh has only mesh-wide policies, so scoped policies cannot leak.
//   4. Disabled path preserves the construction-time filter.

#[tokio::test]
async fn mesh_authz_per_pod_scoping_namespace_scope_filters_by_source_pod() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;
    use std::sync::Arc;

    let team_a_deny = policy_with_scope(
        "team-a-deny",
        PolicyScope::Namespace {
            namespace: "team-a".to_string(),
        },
        PolicyAction::Deny,
    );
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [team_a_deny],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    // Source pod in team-b: team-a's namespace-scoped DENY must not apply.
    let mut ctx_team_b = request_context(Some("spiffe://cluster.local/ns/team-b/sa/client"));
    ctx_team_b.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/team-b/sa/client").expect("spiffe"),
        "team-b",
        HashMap::new(),
    )));
    let result_b = plugin.authorize(&mut ctx_team_b).await;
    assert!(
        matches!(result_b, PluginResult::Continue),
        "team-b traffic must not be denied by a team-a-scoped DENY, got {result_b:?}"
    );

    // Source pod in team-a: team-a's namespace-scoped DENY must apply.
    let mut ctx_team_a = request_context(Some("spiffe://cluster.local/ns/team-a/sa/client"));
    ctx_team_a.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/team-a/sa/client").expect("spiffe"),
        "team-a",
        HashMap::new(),
    )));
    let result_a = plugin.authorize(&mut ctx_team_a).await;
    match result_a {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("team-a traffic must be denied, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_workload_selector_filter_blocks_implicit_deny_leak() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;
    use std::sync::Arc;

    // ALLOW scoped to (app=reviews) must not raise implicit-deny for
    // pods that don't match that selector.
    let selector_for_reviews = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
        namespace: None,
    };
    let allow_reviews = policy_with_scope(
        "reviews-allow",
        PolicyScope::WorkloadSelector {
            selector: selector_for_reviews,
        },
        PolicyAction::Allow,
    );
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_reviews],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    // Source pod is `app=billing`. The reviews-allow policy is filtered out
    // by the per-pod scope, so the authz engine sees an empty policy set
    // and falls through to allow.
    let mut ctx_billing = request_context(Some("spiffe://cluster.local/ns/default/sa/billing"));
    ctx_billing.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/billing").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "billing".to_string())]),
    )));
    let result = plugin.authorize(&mut ctx_billing).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "workload-selector ALLOW for app=reviews must not implicit-deny app=billing, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_service_egress_uses_destination_policy_scope() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let dst_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let dst_selector = WorkloadSelector {
        labels: HashMap::from([("app".to_string(), "dst".to_string())]),
        namespace: None,
    };
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: dst_selector,
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    let slice = MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: dst_spiffe.clone(),
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![Workload {
            spiffe_id: dst_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
            // The outbound materializer admits explicit WorkloadRef matches
            // whose legacy service metadata does not name the Service, as long
            // as no exact metadata match exists. Authz must use the same
            // destination workload selection or destination-scoped policies can
            // disappear on this materialized route.
            service_name: "legacy-dst".to_string(),
            service_namespace: None,
            addresses: vec!["10.0.0.20".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/untrusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/untrusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-outbound-default-dst-80",
            "namespace": "default",
            "hosts": ["dst.default.svc.cluster.local"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "__mesh-out-upstream-default-dst-80"
        }))
        .expect("proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!(
            "destination-scoped ALLOW must remain applicable and implicit-deny untrusted source, got {other:?}"
        ),
    }

    let mut trusted_ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted_ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    trusted_ctx.matched_proxy = ctx.matched_proxy.clone();

    let result = plugin.authorize(&mut trusted_ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed for the destination workload, got {result:?}"
    );
    assert_eq!(
        trusted_ctx
            .metadata
            .get("mesh_authz.node_waypoint_authorized_upstream_id")
            .map(String::as_str),
        Some("__mesh-out-upstream-default-dst-80")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_service_egress_requires_all_destination_scopes_to_allow() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    fn workload_allow_policy(name: &str, track: &str, source_principal: &str) -> MeshPolicy {
        MeshPolicy {
            name: name.to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([("track".to_string(), track.to_string())]),
                    namespace: None,
                },
            },
            rules: vec![MeshRule {
                from: vec![PrincipalMatch {
                    spiffe_id_pattern: Some(source_principal.to_string()),
                    namespace_pattern: None,
                    trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                    trust_domain_pattern: None,
                }],
                to: Vec::new(),
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }
    }

    let stable_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/stable").expect("spiffe");
    let canary_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/canary").expect("spiffe");
    let slice = MeshSlice {
        mesh_policies: vec![
            workload_allow_policy(
                "stable-allow-trusted",
                "stable",
                "spiffe://cluster.local/ns/default/sa/trusted",
            ),
            workload_allow_policy(
                "canary-allow-canary-client",
                "canary",
                "spiffe://cluster.local/ns/default/sa/canary-client",
            ),
        ],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![
                WorkloadRef {
                    spiffe_id: stable_spiffe.clone(),
                },
                WorkloadRef {
                    spiffe_id: canary_spiffe.clone(),
                },
            ],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![
            Workload {
                spiffe_id: stable_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "stable".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.20".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
            Workload {
                spiffe_id: canary_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "canary".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.21".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
        ],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-outbound-default-dst-80",
            "namespace": "default",
            "hosts": ["dst.default.svc.cluster.local"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "__mesh-out-upstream-default-dst-80"
        }))
        .expect("proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!(
            "source allowed for only one possible Service backend must be denied, got {other:?}"
        ),
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_direct_service_backend_uses_destination_scope() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let dst_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    let slice = MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: dst_spiffe.clone(),
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![Workload {
            spiffe_id: dst_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
            service_name: "dst".to_string(),
            service_namespace: None,
            addresses: vec!["10.0.0.20".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let direct_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "vs-direct-dst",
            "namespace": "default",
            "hosts": ["dst.default.svc.cluster.local"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "dst.default.svc.cluster.local",
            "backend_port": 80
        }))
        .expect("proxy"),
    );

    let mut untrusted = request_context(Some("spiffe://cluster.local/ns/default/sa/untrusted"));
    untrusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/untrusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    untrusted.matched_proxy = Some(Arc::clone(&direct_proxy));
    match plugin.authorize(&mut untrusted).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("direct service backend must evaluate destination policy, got {other:?}"),
    }

    let mut trusted = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    trusted.matched_proxy = Some(direct_proxy);
    let result = plugin.authorize(&mut trusted).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed for direct service backend, got {result:?}"
    );
    assert_eq!(
        trusted
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("dst.default.svc.cluster.local|80")
    );
    let aliases = trusted
        .metadata
        .get("mesh_authz.node_waypoint_authorized_backend_aliases")
        .expect("authorized backend aliases");
    assert!(
        aliases.split(',').any(|value| value == "dst|80"),
        "same-namespace short Service alias should be authorized for route overrides: {aliases}"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_does_not_authorize_backend_when_upstream_is_set() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let dst_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    let slice = MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: dst_spiffe.clone(),
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![Workload {
            spiffe_id: dst_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
            service_name: "dst".to_string(),
            service_namespace: None,
            addresses: vec!["10.0.0.20".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "custom-upstream-proxy",
            "namespace": "default",
            "hosts": ["example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "dst.default.svc.cluster.local",
            "backend_port": 80,
            "upstream_id": "custom-upstream"
        }))
        .expect("proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "custom upstream should not be evaluated under the backend host's Service scope, got {result:?}"
    );
    assert!(
        !ctx.metadata
            .contains_key("mesh_authz.node_waypoint_authorized_backend"),
        "backend authorization metadata must not be stamped when upstream_id controls dispatch"
    );
    assert!(
        !ctx.metadata
            .contains_key("mesh_authz.node_waypoint_authorized_upstream_id"),
        "unknown custom upstream must not be stamped as destination-authorized"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_short_service_backend_resolves_in_proxy_namespace() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let default_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let other_spiffe = SpiffeId::new("spiffe://cluster.local/ns/other/sa/dst").expect("spiffe");
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "default-dst".to_string())]),
                namespace: None,
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    let slice = MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![
            MeshService {
                name: "dst".to_string(),
                namespace: "default".to_string(),
                ports: vec![ServicePort {
                    port: 80,
                    protocol: AppProtocol::Http,
                    name: None,
                    target_port: None,
                }],
                workloads: vec![WorkloadRef {
                    spiffe_id: default_spiffe.clone(),
                }],
                protocol_overrides: HashMap::new(),
                cluster_ips: Vec::new(),
                uid: None,
                allow_path_parameters: false,
            },
            MeshService {
                name: "dst".to_string(),
                namespace: "other".to_string(),
                ports: vec![ServicePort {
                    port: 80,
                    protocol: AppProtocol::Http,
                    name: None,
                    target_port: None,
                }],
                workloads: vec![WorkloadRef {
                    spiffe_id: other_spiffe.clone(),
                }],
                protocol_overrides: HashMap::new(),
                cluster_ips: Vec::new(),
                uid: None,
                allow_path_parameters: false,
            },
        ],
        workloads: vec![
            Workload {
                spiffe_id: default_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), "default-dst".to_string())]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.20".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
            Workload {
                spiffe_id: other_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), "other-dst".to_string())]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.1.20".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "other".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
        ],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let short_backend_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "vs-direct-short-dst",
            "namespace": "default",
            "hosts": ["example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "dst",
            "backend_port": 80
        }))
        .expect("proxy"),
    );

    let mut untrusted = request_context(Some("spiffe://cluster.local/ns/default/sa/untrusted"));
    untrusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/untrusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    untrusted.matched_proxy = Some(Arc::clone(&short_backend_proxy));
    match plugin.authorize(&mut untrusted).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("short service backend must resolve to default/dst scope, got {other:?}"),
    }

    let mut trusted = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    trusted.matched_proxy = Some(short_backend_proxy);
    let result = plugin.authorize(&mut trusted).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed through namespace-relative short backend, got {result:?}"
    );
    assert_eq!(
        trusted
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("dst|80")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_direct_service_backend_uses_route_cluster_domain_alias() {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "cluster_domain": "cluster.local",
        "cluster_domains": ["cluster.local", "corp.example"],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let direct_service_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "gwapi-direct-service-custom-domain",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "dst.default.svc.corp.example",
            "backend_port": 80
        }))
        .expect("proxy"),
    );

    let mut trusted = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    trusted.matched_proxy = Some(direct_service_proxy);
    let result = plugin.authorize(&mut trusted).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed through K8s route-domain service alias, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_unknown_virtual_service_upstream_fails_closed() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "scoped-allow",
            PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                    namespace: None,
                },
            },
            PolicyAction::Allow,
        )],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "vs-split",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "istio-vs-upstream-default-api-0"
        }))
        .expect("proxy"),
    ));

    match plugin.authorize(&mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("unknown VS upstream with scoped policies must fail closed, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.destination_scope_missing")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_virtual_service_split_upstream_uses_route_targets() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let dst_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    let slice = MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: dst_spiffe.clone(),
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![Workload {
            spiffe_id: dst_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
            service_name: "dst".to_string(),
            service_namespace: None,
            addresses: vec!["10.0.0.20".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
        "node_waypoint_route_upstreams": [{
            "id": "istio-vs-upstream-default-api-0",
            "namespace": "default",
            "targets": [
                {"host": "dst", "port": 80}
            ]
        }]
    }))
    .expect("plugin config");
    let split_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "vs-split",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "istio-vs-upstream-default-api-0"
        }))
        .expect("proxy"),
    );

    let mut untrusted = request_context(Some("spiffe://cluster.local/ns/default/sa/untrusted"));
    untrusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/untrusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    untrusted.matched_proxy = Some(Arc::clone(&split_proxy));
    match plugin.authorize(&mut untrusted).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("VS split upstream must evaluate destination policy, got {other:?}"),
    }

    let mut trusted = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    trusted.matched_proxy = Some(split_proxy);
    let result = plugin.authorize(&mut trusted).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed through VS split upstream, got {result:?}"
    );
    assert_eq!(
        trusted
            .metadata
            .get("mesh_authz.node_waypoint_authorized_upstream_id")
            .map(String::as_str),
        Some("istio-vs-upstream-default-api-0")
    );
}

fn node_waypoint_endpoint_route_slice() -> MeshSlice {
    let dst_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/dst").expect("spiffe");
    let dst_allow_trusted = MeshPolicy {
        name: "dst-allow-trusted".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some("spiffe://cluster.local/ns/default/sa/trusted".to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    };
    MeshSlice {
        mesh_policies: vec![dst_allow_trusted],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: Some(ServiceTargetPort::Number(8080)),
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: dst_spiffe.clone(),
            }],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![Workload {
            spiffe_id: dst_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "dst".to_string())]),
                namespace: None,
            },
            service_name: "dst".to_string(),
            service_namespace: None,
            addresses: vec!["10.0.0.20".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }],
        ..MeshSlice::default()
    }
}

fn node_waypoint_route_proxy(upstream_id: &str) -> Arc<Proxy> {
    Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "vs-split",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": upstream_id
        }))
        .expect("proxy"),
    )
}

fn node_waypoint_scoped_context(source_sa: &str, upstream_id: &str) -> RequestContext {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let principal = format!("spiffe://cluster.local/ns/default/sa/{source_sa}");
    let mut ctx = request_context(Some(&principal));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new(&principal).expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(node_waypoint_route_proxy(upstream_id));
    ctx
}

#[tokio::test]
async fn mesh_authz_node_waypoint_route_upstream_uses_endpoint_service_metadata() {
    let upstream_id = "gwapi-route-upstream-default-api-0";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "node_waypoint_route_upstreams": [{
            "id": upstream_id,
            "namespace": "default",
            "targets": [{
                "host": "10.0.0.20",
                "port": 8080,
                "service_namespace": "default",
                "service_name": "dst",
                "service_port": 80
            }]
        }]
    }))
    .expect("plugin config");
    let mut ctx = node_waypoint_scoped_context("trusted", upstream_id);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed through endpoint-expanded route target, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.node_waypoint_authorized_upstream_id")
            .map(String::as_str),
        Some(upstream_id)
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_direct_endpoint_backend_uses_destination_scope() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let direct_endpoint_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "gwapi-direct-endpoint",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.0.20",
            "backend_port": 8080
        }))
        .expect("proxy"),
    );

    let mut untrusted = request_context(Some("spiffe://cluster.local/ns/default/sa/untrusted"));
    untrusted.node_waypoint_policy_scope = Some(Arc::new(
        ferrum_edge::modes::mesh::runtime::PolicyScopeCache::new(
            SpiffeId::new("spiffe://cluster.local/ns/default/sa/untrusted").expect("spiffe"),
            "default",
            HashMap::from([("app".to_string(), "src".to_string())]),
        ),
    ));
    untrusted.matched_proxy = Some(Arc::clone(&direct_endpoint_proxy));
    match plugin.authorize(&mut untrusted).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("direct endpoint backend must evaluate destination policy, got {other:?}"),
    }

    let mut trusted = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    trusted.node_waypoint_policy_scope = Some(Arc::new(
        ferrum_edge::modes::mesh::runtime::PolicyScopeCache::new(
            SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
            "default",
            HashMap::from([("app".to_string(), "src".to_string())]),
        ),
    ));
    trusted.matched_proxy = Some(direct_endpoint_proxy);
    let result = plugin.authorize(&mut trusted).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "trusted source should be allowed through direct endpoint backend, got {result:?}"
    );
    assert_eq!(
        trusted
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.0.0.20|8080")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_hbone_relay_uses_destination_scope_without_source_pod_scope() {
    let source_waypoint = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-source";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "trusted_hbone_assertors": [{
            "assertor": source_waypoint,
            "asserts": ["spiffe://cluster.local/ns/default/sa/trusted"],
        }],
    }))
    .expect("plugin config");
    let relay_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.0.20",
            "backend_port": 8080
        }))
        .expect("proxy"),
    );

    let mut ctx = request_context(Some(source_waypoint));
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.headers.insert(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/trusted".to_string(),
    );
    ctx.matched_proxy = Some(relay_proxy);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "authenticated NodeWaypoint relay should evaluate destination scope without a captured source pod scope, got {result:?}"
    );
    assert!(
        !ctx.metadata.contains_key("mesh_authz.scope_missing"),
        "destination-scoped HBONE relay must not be rejected as missing a source pod scope"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.0.0.20|8080")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_hbone_relay_without_trusted_baggage_fails_closed() {
    let source_waypoint = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-source";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "trusted_hbone_assertors": [{
            "assertor": source_waypoint,
            "asserts": ["spiffe://cluster.local/ns/default/sa/trusted"],
        }],
    }))
    .expect("plugin config");
    let relay_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.0.20",
            "backend_port": 8080
        }))
        .expect("proxy"),
    );

    for (name, peer, baggage) in [
        ("missing baggage", source_waypoint, None),
        (
            "untrusted assertor",
            "spiffe://cluster.local/ns/ferrum/sa/untrusted-waypoint",
            Some("source.principal=spiffe://cluster.local/ns/default/sa/trusted"),
        ),
    ] {
        let mut ctx = request_context(Some(peer));
        ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
        ctx.metadata
            .insert("request_protocol".to_string(), "hbone".to_string());
        if let Some(baggage) = baggage {
            ctx.headers
                .insert("baggage".to_string(), baggage.to_string());
        }
        ctx.matched_proxy = Some(Arc::clone(&relay_proxy));

        let result = plugin.authorize(&mut ctx).await;

        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 403,
                    ..
                }
            ),
            "{name} must fail closed instead of evaluating destination scope under the relay identity, got {result:?}"
        );
        assert_eq!(
            ctx.metadata
                .get("mesh_authz.deny_policy")
                .map(String::as_str),
            Some("scope_missing"),
            "{name} must keep the missing-source-scope fail-closed marker"
        );
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_source_side_hbone_still_requires_source_scope() {
    let source_waypoint = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-source";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "trusted_hbone_assertors": [{
            "assertor": source_waypoint,
            "asserts": ["spiffe://cluster.local/ns/default/sa/trusted"],
        }],
    }))
    .expect("plugin config");
    let direct_endpoint_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "gwapi-direct-endpoint",
            "namespace": "default",
            "hosts": ["api.example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.0.20",
            "backend_port": 8080
        }))
        .expect("proxy"),
    );

    let mut ctx = request_context(Some(source_waypoint));
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.headers.insert(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/default/sa/trusted".to_string(),
    );
    ctx.matched_proxy = Some(direct_endpoint_proxy);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "source-side HBONE-shaped traffic without a current source scope must fail closed, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("scope_missing")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_destination_scope_without_hbone_still_requires_source_scope() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let relay_proxy = Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-inbound-hbone-relay",
            "namespace": "",
            "hosts": [],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.0.0.20",
            "backend_port": 8080
        }))
        .expect("proxy"),
    );

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.matched_proxy = Some(relay_proxy);

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "non-HBONE missing-source-scope traffic must remain fail-closed, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("scope_missing")
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_route_upstream_with_mixed_unscoped_target_fails_closed() {
    let upstream_id = "gwapi-route-upstream-default-api-0";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "node_waypoint_route_upstreams": [{
            "id": upstream_id,
            "namespace": "default",
            "targets": [
                {
                    "host": "dst",
                    "port": 80
                },
                {
                    "host": "external.example.com",
                    "port": 443
                }
            ]
        }]
    }))
    .expect("plugin config");
    let mut ctx = node_waypoint_scoped_context("trusted", upstream_id);

    match plugin.authorize(&mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("mixed scoped/unscoped route upstream must fail closed, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_route_upstream_with_unmodeled_service_endpoint_fails_closed() {
    let upstream_id = "gwapi-route-upstream-default-api-0";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "node_waypoint_route_upstreams": [{
            "id": upstream_id,
            "namespace": "default",
            "targets": [{
                "host": "10.0.0.99",
                "port": 8080,
                "service_namespace": "default",
                "service_name": "dst",
                "service_port": 80
            }]
        }]
    }))
    .expect("plugin config");
    let mut ctx = node_waypoint_scoped_context("trusted", upstream_id);

    match plugin.authorize(&mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("route target with unmodeled endpoint must fail closed, got {other:?}"),
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_endpoint_route_without_service_metadata_fails_closed() {
    let upstream_id = "gwapi-route-upstream-default-api-0";
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": node_waypoint_endpoint_route_slice(),
        "per_pod_policy_scoping": true,
        "node_waypoint_route_upstreams": [{
            "id": upstream_id,
            "namespace": "default",
            "targets": [{
                "host": "10.0.0.20",
                "port": 8080
            }]
        }]
    }))
    .expect("plugin config");
    let mut ctx = node_waypoint_scoped_context("trusted", upstream_id);

    match plugin.authorize(&mut ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!(
            "endpoint-expanded route target without service metadata must fail closed, got {other:?}"
        ),
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_destination_scopes_follow_target_port_eligibility() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    fn workload_allow_policy(name: &str, track: &str, source_principal: &str) -> MeshPolicy {
        MeshPolicy {
            name: name.to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([("track".to_string(), track.to_string())]),
                    namespace: None,
                },
            },
            rules: vec![MeshRule {
                from: vec![PrincipalMatch {
                    spiffe_id_pattern: Some(source_principal.to_string()),
                    namespace_pattern: None,
                    trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                    trust_domain_pattern: None,
                }],
                to: Vec::new(),
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }
    }

    let stable_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/stable").expect("spiffe");
    let canary_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/canary").expect("spiffe");
    let slice = MeshSlice {
        mesh_policies: vec![
            workload_allow_policy(
                "stable-allow-trusted",
                "stable",
                "spiffe://cluster.local/ns/default/sa/trusted",
            ),
            workload_allow_policy(
                "canary-allow-canary-client",
                "canary",
                "spiffe://cluster.local/ns/default/sa/canary-client",
            ),
        ],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: Some(ServiceTargetPort::Name("http".to_string())),
            }],
            workloads: vec![
                WorkloadRef {
                    spiffe_id: stable_spiffe.clone(),
                },
                WorkloadRef {
                    spiffe_id: canary_spiffe.clone(),
                },
            ],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![
            Workload {
                spiffe_id: stable_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "stable".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.20".to_string()],
                ports: vec![WorkloadPort {
                    port: 8080,
                    protocol: AppProtocol::Http,
                    name: Some("http".to_string()),
                }],
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
            Workload {
                spiffe_id: canary_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "canary".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.21".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
        ],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-outbound-default-dst-80",
            "namespace": "default",
            "hosts": ["dst.default.svc.cluster.local"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "__mesh-out-upstream-default-dst-80"
        }))
        .expect("proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "workload without resolvable targetPort must not participate in destination authz, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_destination_scopes_skip_unroutable_workloads() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    fn workload_allow_policy(name: &str, track: &str, source_principal: &str) -> MeshPolicy {
        MeshPolicy {
            name: name.to_string(),
            namespace: "default".to_string(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([("track".to_string(), track.to_string())]),
                    namespace: None,
                },
            },
            rules: vec![MeshRule {
                from: vec![PrincipalMatch {
                    spiffe_id_pattern: Some(source_principal.to_string()),
                    namespace_pattern: None,
                    trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                    trust_domain_pattern: None,
                }],
                to: Vec::new(),
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }
    }

    let stable_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/stable").expect("spiffe");
    let pending_spiffe =
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/pending").expect("spiffe");
    let slice = MeshSlice {
        mesh_policies: vec![
            workload_allow_policy(
                "stable-allow-trusted",
                "stable",
                "spiffe://cluster.local/ns/default/sa/trusted",
            ),
            workload_allow_policy(
                "pending-allow-pending-client",
                "pending",
                "spiffe://cluster.local/ns/default/sa/pending-client",
            ),
        ],
        services: vec![MeshService {
            name: "dst".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: None,
                target_port: None,
            }],
            workloads: vec![
                WorkloadRef {
                    spiffe_id: stable_spiffe.clone(),
                },
                WorkloadRef {
                    spiffe_id: pending_spiffe.clone(),
                },
            ],
            protocol_overrides: HashMap::new(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        workloads: vec![
            Workload {
                spiffe_id: stable_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "stable".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: vec!["10.0.0.20".to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
            Workload {
                spiffe_id: pending_spiffe,
                selector: WorkloadSelector {
                    labels: HashMap::from([
                        ("app".to_string(), "dst".to_string()),
                        ("track".to_string(), "pending".to_string()),
                    ]),
                    namespace: None,
                },
                service_name: "dst".to_string(),
                service_namespace: None,
                addresses: Vec::new(),
                ports: Vec::new(),
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                namespace: "default".to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            },
        ],
        ..MeshSlice::default()
    };
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": slice,
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/trusted"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/trusted").expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "__mesh-outbound-default-dst-80",
            "namespace": "default",
            "hosts": ["dst.default.svc.cluster.local"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "",
            "backend_port": 0,
            "upstream_id": "__mesh-out-upstream-default-dst-80"
        }))
        .expect("proxy"),
    ));

    let result = plugin.authorize(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "workload with no addresses must not participate in destination authz, got {result:?}"
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_missing_scope_fails_closed_when_scoped_policies_present() {
    // Per-pod scoping is enabled, a namespace-scoped policy exists, and this
    // request has no per-pod scope. After the single-generation resolver, a
    // missing scope means the workload's hash left the live slice gate (the pod
    // was removed or re-keyed) — the scope is derived from the same slice that
    // vouches the identity, so it is not an enrollment race. A long-lived
    // HTTP/2/HBONE connection from a removed workload must therefore fail closed
    // for scoped authz rather than silently dropping to mesh-wide-only, matching
    // the stream path.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [
            policy_with_scope(
                "team-a-deny",
                PolicyScope::Namespace { namespace: "team-a".to_string() },
                PolicyAction::Deny,
            ),
            policy_with_scope(
                "mesh-wide-allow",
                PolicyScope::MeshWide,
                PolicyAction::Allow,
            ),
        ],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    // Intentionally do not set node_waypoint_policy_scope.

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "missing per-pod scope with scoped policies present must fail closed, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("scope_missing"),
        "fail-closed reject must stamp deny_policy=scope_missing"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.scope_missing")
            .map(String::as_str),
        Some("true"),
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_missing_scope_falls_through_when_only_mesh_wide() {
    // With ONLY mesh-wide policies the mesh is fully evaluable without a per-pod
    // scope, so a missing scope falls through to mesh-wide-only evaluation
    // (here: allow) rather than failing closed — matching the stream path.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    // Intentionally do not set node_waypoint_policy_scope.

    let result = plugin.authorize(&mut ctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "missing scope with only mesh-wide policies should evaluate mesh-wide, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("mesh_authz.scope_missing")
            .map(String::as_str),
        Some("true"),
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_missing_scope_sets_scope_missing_metadata() {
    // With only mesh-wide policies configured (as here) and the request
    // carrying no node_waypoint_policy_scope, the plugin evaluates mesh-wide
    // and must surface `mesh_authz.scope_missing` so operators can see the
    // fall-through in transaction logs. (With scoped policies present this same
    // missing-scope state fails closed instead — covered separately.)
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    // Intentionally do not set node_waypoint_policy_scope.

    let _ = plugin.authorize(&mut ctx).await;

    assert_eq!(
        ctx.metadata
            .get("mesh_authz.scope_missing")
            .map(String::as_str),
        Some("true"),
        "missing per-pod scope must surface mesh_authz.scope_missing metadata"
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_present_scope_does_not_set_scope_missing_metadata() {
    use ferrum_edge::identity::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;
    use std::sync::Arc;

    // With per_pod_policy_scoping on AND a populated scope cache, the
    // missing-scope flag must NOT be set — that flag is a race signal,
    // not a per-request always-on marker.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").expect("spiffe"),
        "default",
        HashMap::new(),
    )));

    let _ = plugin.authorize(&mut ctx).await;

    assert!(
        !ctx.metadata.contains_key("mesh_authz.scope_missing"),
        "populated per-pod scope must not set mesh_authz.scope_missing"
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_disabled_does_not_set_scope_missing_metadata() {
    // When per_pod_policy_scoping is off (sidecar/ambient/east-west/egress
    // topologies), the missing-scope flag must never appear, even when the
    // request happens to have no node_waypoint_policy_scope.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));

    let _ = plugin.authorize(&mut ctx).await;

    assert!(
        !ctx.metadata.contains_key("mesh_authz.scope_missing"),
        "disabled per_pod_policy_scoping must not surface scope_missing metadata"
    );
}

#[tokio::test]
async fn mesh_authz_per_pod_scoping_disabled_path_preserves_construction_filter() {
    // With `per_pod_policy_scoping` defaulting to false (or absent), the
    // construction-time filter still applies and a namespace-scoped DENY
    // outside the proxy's namespace is dropped at construction. The
    // request hot path therefore never sees it, and `node_waypoint_policy_scope`
    // on the context is a no-op. This locks in the existing behaviour for
    // sidecar / ambient / east-west / egress-gateway topologies.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "team-a-deny",
            PolicyScope::Namespace { namespace: "team-a".to_string() },
            PolicyAction::Deny,
        )],
        // Proxy is in team-b — team-a DENY filtered at construction time.
        "namespace": "team-b",
    }))
    .expect("plugin config");

    let mut ctx = request_context(Some("spiffe://cluster.local/ns/team-a/sa/client"));
    // Even if a scope cache was set, it should be ignored because the
    // construction-time filter has already removed the team-a policy.
    let result = plugin.authorize(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "construction filter must drop team-a policy from a team-b proxy, got {result:?}"
    );
}

// GAP-2M.4 (stream path) - on_stream_connect per-pod policy scoping.
//
// The `authorize` HTTP path is covered by the tests above. The stream path
// (`on_stream_connect`) has an identical per-pod scoping branch and must
// satisfy the same three guarantees:
//   a. Missing `node_waypoint_policy_scope` fails closed (Reject 403) when
//      scoped policies exist; a mesh-wide-only mesh falls through to mesh-wide
//      evaluation.
//   b. A MeshWide DENY fires and closes the stream connection.
//   c. `mesh_authz.scope_missing` is stamped on the stream context when
//      per_pod_policy_scoping is enabled and the scope is absent.

#[tokio::test]
async fn mesh_authz_on_stream_connect_rejects_when_scope_missing() {
    // (a) Missing per-pod scope must fail closed to prevent bypassing scoped
    // policies on node-waypoint stream traffic.
    let ns_deny = policy_with_scope(
        "team-a-deny",
        PolicyScope::Namespace {
            namespace: "team-a".to_string(),
        },
        PolicyAction::Deny,
    );
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [ns_deny],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = stream_context();
    // Intentionally do not set node_waypoint_policy_scope — scope is None.
    let result = plugin.on_stream_connect(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "missing scope with a scoped policy present must close the stream via Reject, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .as_ref()
            .and_then(|m| m.get("mesh_authz.deny_policy"))
            .map(String::as_str),
        Some("scope_missing"),
        "fail-closed reject must stamp deny_policy=scope_missing"
    );
}

#[tokio::test]
async fn mesh_authz_on_stream_connect_mesh_wide_deny_closes_connection() {
    // (b) A MeshWide DENY always applies regardless of per-pod scoping —
    // it is not gated on a pod scope cache and must close the stream.
    let mesh_wide_deny =
        policy_with_scope("mesh-wide-deny", PolicyScope::MeshWide, PolicyAction::Deny);
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [mesh_wide_deny],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = stream_context();
    // No scope set — only mesh-wide policies survive, and this one is DENY.
    let result = plugin.on_stream_connect(&mut ctx).await;

    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "MeshWide DENY must close the stream via Reject, got {result:?}"
    );
    let deny = ctx
        .metadata
        .as_ref()
        .and_then(|m| m.get("mesh_authz.deny_policy"))
        .map(String::as_str);
    assert_ne!(
        deny,
        Some("scope_missing"),
        "MeshWide DENY must be evaluated, not short-circuited"
    );
    assert_eq!(
        deny,
        Some("mesh-wide-deny"),
        "deny must come from the MeshWide policy"
    );
}

#[tokio::test]
async fn mesh_authz_on_stream_connect_scope_missing_metadata_stamped() {
    // (c) With only mesh-wide policies (as here), when per_pod_policy_scoping
    // is on and no scope cache is present, `mesh_authz.scope_missing` must
    // appear in the stream connection metadata so operators can observe the
    // mesh-wide fall-through in transaction logs.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [policy_with_scope(
            "mesh-wide-allow",
            PolicyScope::MeshWide,
            PolicyAction::Allow,
        )],
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut ctx = stream_context();
    // Intentionally do not set node_waypoint_policy_scope.
    let result = plugin.on_stream_connect(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "mesh-wide ALLOW with scope missing must NOT be rejected (no over-rejection), got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .as_ref()
            .and_then(|m| m.get("mesh_authz.scope_missing"))
            .map(String::as_str),
        Some("true"),
        "missing per-pod scope on stream must surface mesh_authz.scope_missing metadata"
    );
}

// NodeWaypoint capture-destination AuthorizationPolicy inventory.
//
// A captured connection is stamped with the DESTINATION pod's exact scope, and
// that pod can live outside the waypoint's subscription namespace, so its own
// policies ride `MeshSlice.node_waypoint_capture_mesh_policies` rather than the
// namespace-narrowed `mesh_policies`. `mesh_authz` must evaluate them under
// per-pod scoping, and only against the scopes they select.

fn payments_frontend_only_allow() -> MeshPolicy {
    MeshPolicy {
        name: "ledger-frontend-only".to_string(),
        namespace: "payments".to_string(),
        scope: PolicyScope::Namespace {
            namespace: "payments".to_string(),
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(
                    "spiffe://cluster.local/ns/payments/sa/frontend".to_string(),
                ),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Allow,
        }],
    }
}

fn captured_payments_stream(scope_namespace: &str) -> StreamConnectionContext {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let mut ctx = stream_context();
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new(format!(
            "spiffe://cluster.local/ns/{scope_namespace}/sa/ledger"
        ))
        .expect("spiffe"),
        scope_namespace,
        HashMap::from([("app".to_string(), "ledger".to_string())]),
    )));
    ctx
}

#[tokio::test]
async fn mesh_authz_node_waypoint_enforces_capture_destination_allow_floor() {
    // The destination's own ALLOW admits only `payments/frontend`; an
    // unauthenticated captured peer matches no ALLOW and is implicitly denied.
    let with_inventory = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            node_waypoint_capture_mesh_policies: vec![payments_frontend_only_allow()],
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    let mut captured = captured_payments_stream("payments");
    let result = with_inventory.on_stream_connect(&mut captured).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "the captured destination's ALLOW floor must refuse a non-matching peer, got {result:?}"
    );

    // The same policy must not leak onto a pod it does not select.
    let mut unrelated = captured_payments_stream("ferrum");
    assert!(
        matches!(
            with_inventory.on_stream_connect(&mut unrelated).await,
            PluginResult::Continue
        ),
        "a foreign destination policy must not apply to a pod in another namespace"
    );

    // Control: without the inventory the evaluator has no applicable policy and
    // admits — which is exactly why a slice carrying capture destinations
    // without completeness evidence is refused at slice conversion
    // (`MeshSlice::validate_node_waypoint_capture_inventory`) before any plugin
    // is built from it.
    let without_inventory = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut captured = captured_payments_stream("payments");
    assert!(matches!(
        without_inventory.on_stream_connect(&mut captured).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn mesh_authz_node_waypoint_source_scope_census_ignores_capture_destination_policies() {
    // A stream without a per-pod scope is SOURCE-attributed (outbound
    // capture): the transparent capture relay always stamps its destination
    // scope. Capture-inventory policies select capture DESTINATIONS, so they
    // must not turn an unattributed stream into a `scope_missing` refusal no
    // supplied scope could satisfy — the stream is judged mesh-wide-only
    // exactly as before the inventory existed. An ordinary scoped policy keeps
    // the fail-closed refusal. NodeWaypoint UDP/DTLS listener sessions are
    // judged by their DESTINATION instead (`mesh_authz_node_waypoint_udp_*`).
    let capture_only = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            node_waypoint_capture_mesh_policies: vec![payments_frontend_only_allow()],
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let with_ordinary_scoped = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            mesh_policies: vec![policy_with_scope(
                "ferrum-deny",
                PolicyScope::Namespace {
                    namespace: "ferrum".to_string(),
                },
                PolicyAction::Deny,
            )],
            node_waypoint_capture_mesh_policies: vec![payments_frontend_only_allow()],
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");

    for scheme in [BackendScheme::Udp, BackendScheme::Dtls, BackendScheme::Tcp] {
        let session = || {
            StreamConnectionContext::new(
                "10.244.1.7".to_string(),
                "10.244.1.7".to_string(),
                "echo-stream".to_string(),
                None,
                5353,
                scheme,
                Arc::new(ConsumerIndex::new(&[])),
            )
        };

        let mut ctx = session();
        let result = capture_only.on_stream_connect(&mut ctx).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{scheme:?}: capture-inventory policies must not refuse an unattributed session, \
             got {result:?}"
        );
        assert_eq!(
            ctx.metadata
                .as_ref()
                .and_then(|m| m.get("mesh_authz.scope_missing"))
                .map(String::as_str),
            Some("true"),
            "{scheme:?}: the missing scope is still recorded"
        );

        let mut ctx = session();
        let result = with_ordinary_scoped.on_stream_connect(&mut ctx).await;
        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 403,
                    ..
                }
            ),
            "{scheme:?}: an ordinary scoped policy keeps the fail-closed refusal, got {result:?}"
        );
        assert_eq!(
            ctx.metadata
                .as_ref()
                .and_then(|m| m.get("mesh_authz.deny_policy"))
                .map(String::as_str),
            Some("scope_missing")
        );
    }
}

#[tokio::test]
async fn mesh_authz_capture_inventory_is_inert_without_per_pod_scoping() {
    // Outside NodeWaypoint per-pod scoping the inventory is never evaluated; the
    // construction-time filter keeps judging the proxy's own identity.
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "payments".to_string(),
            node_waypoint_capture_mesh_policies: vec![payments_frontend_only_allow()],
            ..MeshSlice::default()
        },
    }))
    .expect("plugin config");
    let mut ctx = stream_context();
    assert!(matches!(
        plugin.on_stream_connect(&mut ctx).await,
        PluginResult::Continue
    ));
}

// NodeWaypoint UDP/DTLS listener sessions. The listener attributes each
// session to its SOURCE pod and stamps that pod's scope (for the principal),
// but namespace- and selector-scoped AuthorizationPolicies protect the
// DESTINATION: a session is judged against the policies of the Service
// workloads the listener relays to, as the TCP capture relay and the HTTP path
// judge theirs.

const NW_UDP_SOURCE: &str = "spiffe://cluster.local/ns/default/sa/src";
const NW_UDP_TRUSTED: &str = "spiffe://cluster.local/ns/default/sa/trusted";

fn nw_udp_selector_policy(name: &str, app: &str, from: &str, action: PolicyAction) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), app.to_string())]),
                namespace: Some("default".to_string()),
            },
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(from.to_string()),
                namespace_pattern: None,
                trust_domain: Some(TrustDomain::new("cluster.local").expect("trust domain")),
                trust_domain_pattern: None,
            }],
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action,
        }],
    }
}

/// A NodeWaypoint mesh_authz whose slice carries the UDP Service `default/dst`
/// (port 5353) backed by the workload `app=dst`.
fn nw_udp_plugin(policies: Vec<MeshPolicy>) -> MeshAuthz {
    nw_udp_plugin_with_capture_policies(policies, Vec::new())
}

/// [`nw_udp_plugin`] whose slice also carries `capture_policies` on the
/// NodeWaypoint capture inventory (the destinations' own namespaces).
fn nw_udp_plugin_with_capture_policies(
    policies: Vec<MeshPolicy>,
    capture_policies: Vec<MeshPolicy>,
) -> MeshAuthz {
    let dst = capture_destination("default", "dst", "10.244.3.11", &[5353]);
    // The destination index keeps only workloads on `FERRUM_K8S_NODE_NAME`'s
    // node when it is set; these fixtures carry no node, so build with every
    // `FERRUM_*` variable cleared.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "default".to_string(),
            mesh_policies: policies,
            services: vec![MeshService {
                name: "dst".to_string(),
                namespace: "default".to_string(),
                ports: vec![ServicePort {
                    port: 5353,
                    protocol: AppProtocol::Udp,
                    name: Some("dns".to_string()),
                    target_port: None,
                }],
                workloads: vec![WorkloadRef {
                    spiffe_id: dst.spiffe_id.clone(),
                }],
                protocol_overrides: HashMap::new(),
                cluster_ips: vec!["10.96.0.10".to_string()],
                uid: None,
                allow_path_parameters: false,
            }],
            workloads: vec![dst],
            node_waypoint_capture_mesh_policies: capture_policies,
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config")
}

/// A session on the NodeWaypoint UDP/DTLS listener of `default/<service>:5353`,
/// attributed to the source pod `app=src` with `principal`.
fn nw_udp_session(
    service: &str,
    principal: &str,
    scheme: BackendScheme,
) -> StreamConnectionContext {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let proxy_id = ferrum_edge::modes::mesh::node_waypoint_udp_proxy_id("default", service, 5353)
        .expect("admitted listener identity");
    let mut ctx = StreamConnectionContext::new(
        "10.244.3.12".to_string(),
        "10.244.3.12".to_string(),
        proxy_id,
        None,
        5353,
        scheme,
        Arc::new(ConsumerIndex::new(&[])),
    );
    ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new(principal).expect("spiffe"),
        "default",
        HashMap::from([("app".to_string(), "src".to_string())]),
    )));
    ctx.insert_metadata("peer_spiffe_id".to_string(), principal.to_string());
    ctx
}

fn is_stream_reject(result: &PluginResult) -> bool {
    matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    )
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_enforces_destination_selector_deny() {
    let plugin = nw_udp_plugin(vec![nw_udp_selector_policy(
        "deny-src-to-dst",
        "dst",
        NW_UDP_SOURCE,
        PolicyAction::Deny,
    )]);
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut denied = nw_udp_session("dst", NW_UDP_SOURCE, scheme);
        let result = plugin.on_stream_connect(&mut denied).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: a DENY selecting the destination workload must refuse the session, got {result:?}"
        );
        assert_eq!(
            denied
                .metadata
                .as_ref()
                .and_then(|m| m.get("mesh_authz.deny_policy"))
                .map(String::as_str),
            Some("deny-src-to-dst")
        );

        let mut other = nw_udp_session("dst", NW_UDP_TRUSTED, scheme);
        let result = plugin.on_stream_connect(&mut other).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{scheme:?}: a source the DENY does not name is admitted, got {result:?}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_enforces_destination_allow_floor() {
    let plugin = nw_udp_plugin(vec![nw_udp_selector_policy(
        "dst-allow-trusted",
        "dst",
        NW_UDP_TRUSTED,
        PolicyAction::Allow,
    )]);
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut untrusted = nw_udp_session("dst", NW_UDP_SOURCE, scheme);
        let result = plugin.on_stream_connect(&mut untrusted).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: the destination's ALLOW-list must implicitly deny a source it does not name, got {result:?}"
        );

        let mut trusted = nw_udp_session("dst", NW_UDP_TRUSTED, scheme);
        let result = plugin.on_stream_connect(&mut trusted).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{scheme:?}: the source the ALLOW names is admitted, got {result:?}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_ignores_a_policy_selecting_the_source() {
    // The policy protects the SOURCE workload's own inbound traffic; it does
    // not govern that workload's outbound session to another destination.
    let plugin = nw_udp_plugin(vec![nw_udp_selector_policy(
        "deny-src-self",
        "src",
        NW_UDP_SOURCE,
        PolicyAction::Deny,
    )]);
    let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
    let result = plugin.on_stream_connect(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a policy selecting only the source pod must not be judged as the destination's, got {result:?}"
    );
}

/// A NodeWaypoint mesh_authz whose `default/dst` Service exposes port 5353
/// over both TCP and UDP, the TCP port forwarding to the workload `app=dst-tcp`
/// and the UDP port to `app=dst-udp`, declared in `ports` order.
fn nw_udp_plugin_with_shared_tcp_port(udp_first: bool, policies: Vec<MeshPolicy>) -> MeshAuthz {
    let backend = |app: &str, address: &str, port_name: &str| {
        let mut workload = capture_destination("default", app, address, &[]);
        workload.service_name = "dst".to_string();
        workload.ports = vec![WorkloadPort {
            port: 9053,
            protocol: AppProtocol::Tcp,
            name: Some(port_name.to_string()),
        }];
        workload
    };
    let tcp_backend = backend("dst-tcp", "10.244.3.21", "tcp-dns");
    let udp_backend = backend("dst-udp", "10.244.3.22", "udp-dns");
    let service_port = |protocol: AppProtocol, target: &str| ServicePort {
        port: 5353,
        protocol,
        name: Some(target.to_string()),
        target_port: Some(ServiceTargetPort::Name(target.to_string())),
    };
    let mut ports = vec![
        service_port(AppProtocol::Tcp, "tcp-dns"),
        service_port(AppProtocol::Udp, "udp-dns"),
    ];
    if udp_first {
        ports.reverse();
    }
    // The destination index keeps only workloads on `FERRUM_K8S_NODE_NAME`'s
    // node when it is set; these fixtures carry no node, so build with every
    // `FERRUM_*` variable cleared.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "default".to_string(),
            mesh_policies: policies,
            services: vec![MeshService {
                name: "dst".to_string(),
                namespace: "default".to_string(),
                ports,
                workloads: vec![
                    WorkloadRef {
                        spiffe_id: tcp_backend.spiffe_id.clone(),
                    },
                    WorkloadRef {
                        spiffe_id: udp_backend.spiffe_id.clone(),
                    },
                ],
                protocol_overrides: HashMap::new(),
                cluster_ips: vec!["10.96.0.10".to_string()],
                uid: None,
                allow_path_parameters: false,
            }],
            workloads: vec![tcp_backend, udp_backend],
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config")
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_is_judged_by_the_udp_port_backends_only() {
    // A TCP port sharing the UDP port's number forwards elsewhere: the UDP
    // listener's sessions are judged by the UDP port's backends whatever the
    // declaration order.
    for udp_first in [false, true] {
        let udp_deny = nw_udp_plugin_with_shared_tcp_port(
            udp_first,
            vec![nw_udp_selector_policy(
                "deny-udp-backend",
                "dst-udp",
                NW_UDP_SOURCE,
                PolicyAction::Deny,
            )],
        );
        let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
        let result = udp_deny.on_stream_connect(&mut ctx).await;
        assert!(
            is_stream_reject(&result),
            "udp_first={udp_first}: a DENY selecting the UDP port's backend must refuse the session, got {result:?}"
        );

        let tcp_deny = nw_udp_plugin_with_shared_tcp_port(
            udp_first,
            vec![nw_udp_selector_policy(
                "deny-tcp-backend",
                "dst-tcp",
                NW_UDP_SOURCE,
                PolicyAction::Deny,
            )],
        );
        let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
        let result = tcp_deny.on_stream_connect(&mut ctx).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "udp_first={udp_first}: a DENY selecting only the TCP port's backend does not govern the UDP listener, got {result:?}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_without_destination_scope_fails_closed() {
    // `default/gone` is not in the slice, so its destination workloads cannot
    // be resolved: with any scoped policy loaded the session is refused rather
    // than judged by the source scope or mesh-wide only.
    let plugin = nw_udp_plugin(vec![nw_udp_selector_policy(
        "dst-allow-trusted",
        "dst",
        NW_UDP_TRUSTED,
        PolicyAction::Allow,
    )]);
    let mut ctx = nw_udp_session("gone", NW_UDP_TRUSTED, BackendScheme::Udp);
    let result = plugin.on_stream_connect(&mut ctx).await;
    assert!(
        is_stream_reject(&result),
        "an unresolved destination must fail closed while scoped policy exists, got {result:?}"
    );
    assert_eq!(
        ctx.metadata
            .as_ref()
            .and_then(|m| m.get("mesh_authz.deny_policy"))
            .map(String::as_str),
        Some("destination_scope_missing")
    );

    // Capture-inventory policies select capture destinations, which is
    // exactly what an unresolved UDP destination may be.
    let capture_only = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            node_waypoint_capture_mesh_policies: vec![payments_frontend_only_allow()],
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config");
    let mut ctx = nw_udp_session("gone", NW_UDP_TRUSTED, BackendScheme::Dtls);
    assert!(is_stream_reject(
        &capture_only.on_stream_connect(&mut ctx).await
    ));

    // A mesh with only mesh-wide policy is fully evaluable without a scope.
    let mesh_wide_only = nw_udp_plugin(vec![policy_with_scope(
        "mesh-wide-allow",
        PolicyScope::MeshWide,
        PolicyAction::Allow,
    )]);
    let mut ctx = nw_udp_session("gone", NW_UDP_TRUSTED, BackendScheme::Udp);
    assert!(matches!(
        mesh_wide_only.on_stream_connect(&mut ctx).await,
        PluginResult::Continue
    ));
}

/// A session on the NodeWaypoint UDP/DTLS listener of `default/dst:5353` whose
/// source could not be attributed to a pod: no scope and no principal.
fn nw_udp_unattributed_session(scheme: BackendScheme) -> StreamConnectionContext {
    let proxy_id = ferrum_edge::modes::mesh::node_waypoint_udp_proxy_id("default", "dst", 5353)
        .expect("admitted listener identity");
    StreamConnectionContext::new(
        "10.244.3.12".to_string(),
        "10.244.3.12".to_string(),
        proxy_id,
        None,
        5353,
        scheme,
        Arc::new(ConsumerIndex::new(&[])),
    )
}

fn stream_metadata<'a>(ctx: &'a StreamConnectionContext, key: &str) -> Option<&'a str> {
    ctx.metadata
        .as_ref()
        .and_then(|m| m.get(key))
        .map(String::as_str)
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_unattributed_session_counts_capture_inventory_policies() {
    // The destination's DENY rides only the capture inventory. A sender whose
    // pod cannot be attributed carries no principal for that DENY to match, so
    // the session is refused as `scope_missing` rather than judged with no
    // principal.
    let plugin = nw_udp_plugin_with_capture_policies(
        Vec::new(),
        vec![nw_udp_selector_policy(
            "capture-deny-src",
            "dst",
            NW_UDP_SOURCE,
            PolicyAction::Deny,
        )],
    );
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut unattributed = nw_udp_unattributed_session(scheme);
        let result = plugin.on_stream_connect(&mut unattributed).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: an unattributed sender must be refused while a capture-inventory scoped policy is loaded, got {result:?}"
        );
        assert_eq!(
            stream_metadata(&unattributed, "mesh_authz.deny_policy"),
            Some("scope_missing")
        );

        // Attributed sessions are judged by the destination's policy.
        let mut denied = nw_udp_session("dst", NW_UDP_SOURCE, scheme);
        let result = plugin.on_stream_connect(&mut denied).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: the capture-inventory DENY selecting the destination refuses the source it names, got {result:?}"
        );
        assert_eq!(
            stream_metadata(&denied, "mesh_authz.deny_policy"),
            Some("capture-deny-src")
        );
        let mut trusted = nw_udp_session("dst", NW_UDP_TRUSTED, scheme);
        assert!(matches!(
            plugin.on_stream_connect(&mut trusted).await,
            PluginResult::Continue
        ));
    }

    // With only mesh-wide policy loaded the unattributed session stays
    // evaluable and is admitted.
    let mesh_wide_only = nw_udp_plugin(vec![policy_with_scope(
        "mesh-wide-allow",
        PolicyScope::MeshWide,
        PolicyAction::Allow,
    )]);
    let mut unattributed = nw_udp_unattributed_session(BackendScheme::Udp);
    assert!(matches!(
        mesh_wide_only.on_stream_connect(&mut unattributed).await,
        PluginResult::Continue
    ));
}

/// A NodeWaypoint mesh_authz whose UDP Service `default/dst` (port 5353) is
/// backed by two workloads on this node, `app=dst-a` and `app=dst-b`.
fn nw_udp_two_backend_plugin(policies: Vec<MeshPolicy>) -> MeshAuthz {
    let backend = |app: &str, address: &str| {
        let mut workload = capture_destination("default", app, address, &[5353]);
        workload.service_name = "dst".to_string();
        workload
    };
    let dst_a = backend("dst-a", "10.244.3.31");
    let dst_b = backend("dst-b", "10.244.3.32");
    // The destination index keeps only workloads on `FERRUM_K8S_NODE_NAME`'s
    // node when it is set; these fixtures carry no node, so build with every
    // `FERRUM_*` variable cleared.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "default".to_string(),
            mesh_policies: policies,
            services: vec![MeshService {
                name: "dst".to_string(),
                namespace: "default".to_string(),
                ports: vec![ServicePort {
                    port: 5353,
                    protocol: AppProtocol::Udp,
                    name: Some("dns".to_string()),
                    target_port: None,
                }],
                workloads: vec![
                    WorkloadRef {
                        spiffe_id: dst_a.spiffe_id.clone(),
                    },
                    WorkloadRef {
                        spiffe_id: dst_b.spiffe_id.clone(),
                    },
                ],
                protocol_overrides: HashMap::new(),
                cluster_ips: vec!["10.96.0.10".to_string()],
                uid: None,
                allow_path_parameters: false,
            }],
            workloads: vec![dst_a, dst_b],
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config")
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_must_be_allowed_by_every_same_node_backend() {
    // The backend a datagram reaches is chosen after admission, so a source
    // must be allowed by the ALLOW-list of every backend the listener can relay
    // to: `dst-a` allows both sources, `dst-b` only the trusted one.
    let plugin = nw_udp_two_backend_plugin(vec![
        nw_udp_selector_policy(
            "dst-a-allow-src",
            "dst-a",
            NW_UDP_SOURCE,
            PolicyAction::Allow,
        ),
        nw_udp_selector_policy(
            "dst-a-allow-trusted",
            "dst-a",
            NW_UDP_TRUSTED,
            PolicyAction::Allow,
        ),
        nw_udp_selector_policy(
            "dst-b-allow-trusted",
            "dst-b",
            NW_UDP_TRUSTED,
            PolicyAction::Allow,
        ),
    ]);
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut allowed_by_one = nw_udp_session("dst", NW_UDP_SOURCE, scheme);
        let result = plugin.on_stream_connect(&mut allowed_by_one).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: a source only one backend allows must be refused, got {result:?}"
        );

        let mut allowed_by_both = nw_udp_session("dst", NW_UDP_TRUSTED, scheme);
        let result = plugin.on_stream_connect(&mut allowed_by_both).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{scheme:?}: a source every backend allows is admitted, got {result:?}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_session_applies_destination_audit_and_custom() {
    // AUDIT selecting the destination records the policy and never refuses.
    let audit = nw_udp_plugin(vec![nw_udp_selector_policy(
        "audit-dst",
        "dst",
        NW_UDP_SOURCE,
        PolicyAction::Audit,
    )]);
    let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
    let result = audit.on_stream_connect(&mut ctx).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "an AUDIT policy never refuses, got {result:?}"
    );
    assert_eq!(
        stream_metadata(&ctx, "mesh_authz.audit_policy"),
        Some("audit-dst")
    );

    // AUDIT selecting only the source is not the destination's policy.
    let audit_source = nw_udp_plugin(vec![nw_udp_selector_policy(
        "audit-src",
        "src",
        NW_UDP_SOURCE,
        PolicyAction::Audit,
    )]);
    let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
    assert!(matches!(
        audit_source.on_stream_connect(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(stream_metadata(&ctx, "mesh_authz.audit_policy"), None);

    // A session carries no HTTP request, so a CUSTOM delegation selecting the
    // destination cannot be checked and closes the session.
    let custom = nw_udp_plugin(vec![nw_udp_selector_policy(
        "delegate-dst",
        "dst",
        NW_UDP_SOURCE,
        PolicyAction::Custom {
            provider: "ext-authz".to_string(),
        },
    )]);
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, scheme);
        let result = custom.on_stream_connect(&mut ctx).await;
        assert!(
            is_stream_reject(&result),
            "{scheme:?}: a CUSTOM delegation selecting the destination must close the session, got {result:?}"
        );
        assert_eq!(
            stream_metadata(&ctx, "mesh_authz.deny_policy"),
            Some("custom:delegate-dst")
        );
    }

    // A CUSTOM delegation selecting only the source does not apply.
    let custom_source = nw_udp_plugin(vec![nw_udp_selector_policy(
        "delegate-src",
        "src",
        NW_UDP_SOURCE,
        PolicyAction::Custom {
            provider: "ext-authz".to_string(),
        },
    )]);
    let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
    assert!(matches!(
        custom_source.on_stream_connect(&mut ctx).await,
        PluginResult::Continue
    ));
}

/// A NodeWaypoint mesh_authz whose `default/dst` Service declares port 5353
/// twice, once as UDP and once as TCP, with `protocol_overrides` turning the
/// port into UDP: both entries yield the same listener id. The two entries
/// forward to different named target ports, served by `app=dst-a` and
/// `app=dst-b`. The listener materializer refuses this shape (both entries
/// claim one `(ClusterIP, port)`); the authorization index must still not let
/// declaration order decide which entry's scopes count.
fn nw_udp_plugin_with_duplicate_udp_port(udp_first: bool, policies: Vec<MeshPolicy>) -> MeshAuthz {
    let backend = |app: &str, address: &str, port_name: &str| {
        let mut workload = capture_destination("default", app, address, &[]);
        workload.service_name = "dst".to_string();
        workload.ports = vec![WorkloadPort {
            port: 9053,
            protocol: AppProtocol::Udp,
            name: Some(port_name.to_string()),
        }];
        workload
    };
    let dst_a = backend("dst-a", "10.244.3.41", "dns-a");
    let dst_b = backend("dst-b", "10.244.3.42", "dns-b");
    let service_port = |protocol: AppProtocol, target: &str| ServicePort {
        port: 5353,
        protocol,
        name: Some(target.to_string()),
        target_port: Some(ServiceTargetPort::Name(target.to_string())),
    };
    let mut ports = vec![
        service_port(AppProtocol::Udp, "dns-a"),
        service_port(AppProtocol::Tcp, "dns-b"),
    ];
    if !udp_first {
        ports.reverse();
    }
    // The destination index keeps only workloads on `FERRUM_K8S_NODE_NAME`'s
    // node when it is set; these fixtures carry no node, so build with every
    // `FERRUM_*` variable cleared.
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "default".to_string(),
            mesh_policies: policies,
            services: vec![MeshService {
                name: "dst".to_string(),
                namespace: "default".to_string(),
                ports,
                workloads: vec![
                    WorkloadRef {
                        spiffe_id: dst_a.spiffe_id.clone(),
                    },
                    WorkloadRef {
                        spiffe_id: dst_b.spiffe_id.clone(),
                    },
                ],
                protocol_overrides: HashMap::from([(5353, AppProtocol::Udp)]),
                cluster_ips: vec!["10.96.0.10".to_string()],
                uid: None,
                allow_path_parameters: false,
            }],
            workloads: vec![dst_a, dst_b],
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
    }))
    .expect("plugin config")
}

#[tokio::test]
async fn mesh_authz_node_waypoint_udp_listener_unites_scopes_of_port_entries_sharing_its_id() {
    // Both port entries become UDP and yield the same listener id. The index
    // unites their scopes: a DENY on either backend refuses the session
    // whatever the declaration order, so no entry's scopes replace another's.
    for udp_first in [true, false] {
        for app in ["dst-a", "dst-b"] {
            let plugin = nw_udp_plugin_with_duplicate_udp_port(
                udp_first,
                vec![nw_udp_selector_policy(
                    "deny-src",
                    app,
                    NW_UDP_SOURCE,
                    PolicyAction::Deny,
                )],
            );
            let mut ctx = nw_udp_session("dst", NW_UDP_SOURCE, BackendScheme::Udp);
            let result = plugin.on_stream_connect(&mut ctx).await;
            assert!(
                is_stream_reject(&result),
                "udp_first={udp_first}: a DENY selecting backend {app} must refuse the session, got {result:?}"
            );
            let mut other = nw_udp_session("dst", NW_UDP_TRUSTED, BackendScheme::Udp);
            assert!(matches!(
                plugin.on_stream_connect(&mut other).await,
                PluginResult::Continue
            ));
        }
    }
}

// NodeWaypoint inbound HBONE relay to a capture destination in another
// namespace. The relay carries no source-pod scope; with an honored source
// assertion the destination's own scope comes from the capture-destination
// inventory, so the destination's AuthorizationPolicy (delivered on the capture
// inventory) is evaluated instead of refusing every relay `scope_missing`.

const CAPTURE_RELAY_PEER: &str = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-b";
const CAPTURE_FRONTEND: &str = "spiffe://cluster.local/ns/payments/sa/frontend";
const CAPTURE_OTHER: &str = "spiffe://cluster.local/ns/payments/sa/other";

fn capture_destination(namespace: &str, app: &str, address: &str, ports: &[u16]) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(format!("spiffe://cluster.local/ns/{namespace}/sa/{app}"))
            .expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), app.to_string())]),
            namespace: Some(namespace.to_string()),
        },
        service_name: app.to_string(),
        service_namespace: None,
        addresses: vec![address.to_string()],
        ports: ports
            .iter()
            .map(|port| WorkloadPort {
                port: *port,
                protocol: AppProtocol::Tcp,
                name: None,
            })
            .collect(),
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: namespace.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some(app.to_string()),
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn capture_relay_plugin(destinations: Vec<Workload>, policies: Vec<MeshPolicy>) -> MeshAuthz {
    MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            node_waypoint_capture_destinations: destinations,
            node_waypoint_capture_mesh_policies: policies,
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
        "trusted_hbone_assertors": [{
            "assertor": CAPTURE_RELAY_PEER,
            "asserts": [CAPTURE_FRONTEND, CAPTURE_OTHER],
        }],
    }))
    .expect("plugin config")
}

fn capture_relay_request(peer: &str, asserted: &str, host: &str, port: u16) -> RequestContext {
    hbone_relay_request_context(
        peer,
        Some(&format!("source.principal={asserted}")),
        host,
        port,
    )
}

fn namespace_deny(namespace: &str, name: &str) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: namespace.to_string(),
        scope: PolicyScope::Namespace {
            namespace: namespace.to_string(),
        },
        rules: vec![MeshRule {
            from: Vec::new(),
            to: Vec::new(),
            when: Vec::new(),
            request_principals: Vec::new(),
            not_request_principals: Vec::new(),
            source_negation: Default::default(),
            never_matches: false,
            action: PolicyAction::Deny,
        }],
    }
}

fn deny_policy(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("mesh_authz.deny_policy")
        .map(String::as_str)
}

#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_evaluates_capture_destination_allow() {
    let plugin = capture_relay_plugin(
        vec![capture_destination(
            "payments",
            "ledger",
            "10.244.1.7",
            &[8080],
        )],
        vec![payments_frontend_only_allow()],
    );

    // The destination's ALLOW admits the asserted frontend, and the decision is
    // bound to the exact relayed backend.
    let mut allowed =
        capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut allowed).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a source the destination's ALLOW names must be relayed, got {result:?}"
    );
    assert_eq!(
        allowed
            .metadata
            .get("mesh_authz.node_waypoint_authorized_backend")
            .map(String::as_str),
        Some("10.244.1.7|8080")
    );
    assert!(!allowed.metadata.contains_key("mesh_authz.scope_missing"));

    // A source that ALLOW does not name is refused by the destination policy
    // itself (implicit deny), not by a missing scope.
    let mut refused = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_OTHER, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut refused).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "a source outside the destination ALLOW must be refused, got {result:?}"
    );
    assert_ne!(deny_policy(&refused), Some("scope_missing"));
    assert_ne!(deny_policy(&refused), Some("destination_scope_missing"));
}

#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_enforces_capture_destination_deny() {
    let plugin = capture_relay_plugin(
        vec![capture_destination(
            "payments",
            "ledger",
            "10.244.1.7",
            &[8080],
        )],
        vec![namespace_deny("payments", "payments-deny")],
    );
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "the destination's own DENY must refuse the relay, got {result:?}"
    );
    assert_eq!(deny_policy(&ctx), Some("payments-deny"));
}

/// A relayed request's HTTP-only fields are left to the source only when the
/// slice's NodeWaypoint inventory lists the relaying peer as fronting the
/// asserted identity. An operator `asserts` entry alone trusts the
/// identity, and the relay is still judged as a Layer-4 session.
#[tokio::test]
async fn mesh_authz_relay_http_fields_need_a_node_waypoint_inventory_entry() {
    let method_rule = |name: &str, action: PolicyAction, method: &str| {
        let mut policy = namespace_deny("payments", name);
        policy.rules[0].action = action;
        policy.rules[0].to = vec![RequestMatch {
            methods: vec![method.to_string()],
            ..RequestMatch::default()
        }];
        policy
    };
    let deny_delete = method_rule("deny-delete", PolicyAction::Deny, "DELETE");
    let allow_get = method_rule("allow-get", PolicyAction::Allow, "GET");
    let inventory = |peer: &str, fronted: &str| json!([{"spiffe_id": peer, "asserts": [fronted]}]);

    for (why, node_waypoint_assertors, enforced_upstream) in [
        ("no inventory", json!([]), false),
        (
            "an inventory entry for another peer",
            inventory(CAPTURE_OTHER, CAPTURE_FRONTEND),
            false,
        ),
        (
            "an inventory entry that fronts another identity",
            inventory(CAPTURE_RELAY_PEER, CAPTURE_OTHER),
            false,
        ),
        (
            "an inventory entry that fronts the asserted identity",
            inventory(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND),
            true,
        ),
    ] {
        for policies in [
            vec![payments_frontend_only_allow(), deny_delete.clone()],
            vec![allow_get.clone()],
        ] {
            let policy_name = policies[policies.len() - 1].name.clone();
            let mut slice = serde_json::to_value(MeshSlice {
                namespace: "ferrum".to_string(),
                node_waypoint_capture_destinations: vec![capture_destination(
                    "payments",
                    "ledger",
                    "10.244.1.7",
                    &[8080],
                )],
                node_waypoint_capture_mesh_policies: policies,
                node_waypoint_capture_mesh_policies_resolved: true,
                ..MeshSlice::default()
            })
            .expect("slice serializes");
            slice["node_waypoint_assertors"] = node_waypoint_assertors.clone();
            let plugin = MeshAuthz::new(&json!({
                "mesh_slice": slice,
                "per_pod_policy_scoping": true,
                "trusted_hbone_assertors": [{
                    "assertor": CAPTURE_RELAY_PEER,
                    "asserts": [CAPTURE_FRONTEND],
                }],
            }))
            .expect("plugin config");
            let mut ctx =
                capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
            ctx.mark_hbone_connect_relay();
            let result = plugin.authorize(&mut ctx).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                enforced_upstream,
                "{why}, {policy_name}: got {result:?}"
            );
            assert_eq!(
                ctx.metadata.contains_key("mesh_authz.upstream_enforced_l7"),
                enforced_upstream,
                "{why}, {policy_name}"
            );
            assert!(
                !ctx.metadata.contains_key("mesh_authz.ignored_baggage"),
                "{why}, {policy_name}: the asserted identity stays trusted"
            );
        }
    }
}

#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_capture_scope_fails_closed() {
    let refuse = |result: PluginResult, ctx: &RequestContext, why: &str| {
        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 403,
                    ..
                }
            ),
            "{why}: expected a 403, got {result:?}"
        );
        assert_eq!(deny_policy(ctx), Some("scope_missing"), "{why}");
    };

    // A port the destination does not declare resolves no scope.
    let plugin = capture_relay_plugin(
        vec![capture_destination(
            "payments",
            "ledger",
            "10.244.1.7",
            &[8080],
        )],
        vec![payments_frontend_only_allow()],
    );
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 9090);
    let result = plugin.authorize(&mut ctx).await;
    refuse(result, &ctx, "undeclared destination port");

    // Without an honored source assertion the destination scope is not used.
    let mut ctx = capture_relay_request(
        "spiffe://cluster.local/ns/ferrum/sa/untrusted",
        CAPTURE_FRONTEND,
        "10.244.1.7",
        8080,
    );
    let result = plugin.authorize(&mut ctx).await;
    refuse(result, &ctx, "unhonored source assertion");

    // Only the synthesized inbound relay uses the capture inventory: any other
    // proxy keeps the ordinary index and the ordinary census, so the capture
    // destination's scope is never stamped for it.
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let mut proxy = (**ctx.matched_proxy.as_ref().expect("relay proxy")).clone();
    proxy.id = "some-operator-route".to_string();
    ctx.matched_proxy = Some(Arc::new(proxy));
    let _ = plugin.authorize(&mut ctx).await;
    assert!(
        !ctx.metadata
            .contains_key("mesh_authz.node_waypoint_authorized_backend"),
        "a non-relay proxy must not be bound to a capture destination's scope"
    );

    // Two records claiming the address with divergent scopes are ambiguous.
    let ambiguous = capture_relay_plugin(
        vec![
            capture_destination("payments", "ledger", "10.244.1.7", &[8080]),
            capture_destination("payments", "reports", "10.244.1.7", &[8080]),
        ],
        vec![payments_frontend_only_allow()],
    );
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = ambiguous.authorize(&mut ctx).await;
    refuse(result, &ctx, "ambiguous capture destination");
}

#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_capture_scope_follows_withdrawal() {
    // Generation 1: ledger is enrolled and its ALLOW admits the frontend.
    let generation_one = capture_relay_plugin(
        vec![capture_destination(
            "payments",
            "ledger",
            "10.244.1.7",
            &[8080],
        )],
        vec![payments_frontend_only_allow()],
    );
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    assert!(matches!(
        generation_one.authorize(&mut ctx).await,
        PluginResult::Continue
    ));

    // Generation 2: ledger left the node; another destination with a scoped
    // policy remains. A relay to the withdrawn address no longer resolves a
    // destination scope and fails closed; the remaining one is judged by its
    // own namespace's policy.
    let generation_two = capture_relay_plugin(
        vec![capture_destination(
            "secrets",
            "vault",
            "10.244.1.9",
            &[8200],
        )],
        vec![namespace_deny("secrets", "secrets-deny")],
    );
    let mut withdrawn =
        capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = generation_two.authorize(&mut withdrawn).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&withdrawn), Some("scope_missing"));

    let mut remaining =
        capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.9", 8200);
    let result = generation_two.authorize(&mut remaining).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&remaining), Some("secrets-deny"));
}

/// An ordinary (subscription-namespace) Service record that claims the same
/// address/port as a capture destination must never decide the relay's scope:
/// the relay guard admitted the capture destination, so its scope is
/// authoritative, an unresolvable capture lookup fails closed instead of
/// falling back, and only an address the capture inventory does not name keeps
/// the ordinary index.
#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_capture_scope_is_authoritative() {
    let old_app = capture_destination("ferrum", "old-app", "10.244.1.7", &[8080]);
    let local_app = capture_destination("ferrum", "local-app", "10.244.1.50", &[8080]);
    let service = |workload: &Workload| MeshService {
        name: workload.service_name.clone(),
        namespace: workload.namespace.clone(),
        ports: vec![ServicePort {
            port: 8080,
            protocol: AppProtocol::Tcp,
            name: None,
            target_port: None,
        }],
        workloads: vec![WorkloadRef {
            spiffe_id: workload.spiffe_id.clone(),
        }],
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    };
    let plugin_for = |capture: Vec<Workload>| {
        MeshAuthz::new(&json!({
            "mesh_slice": MeshSlice {
                namespace: "ferrum".to_string(),
                services: vec![service(&old_app), service(&local_app)],
                workloads: vec![old_app.clone(), local_app.clone()],
                mesh_policies: vec![namespace_deny("ferrum", "ferrum-deny")],
                node_waypoint_capture_destinations: capture,
                node_waypoint_capture_mesh_policies: vec![namespace_deny(
                    "payments",
                    "payments-deny",
                )],
                node_waypoint_capture_mesh_policies_resolved: true,
                ..MeshSlice::default()
            },
            "per_pod_policy_scoping": true,
            "trusted_hbone_assertors": [{
                "assertor": CAPTURE_RELAY_PEER,
                "asserts": [CAPTURE_FRONTEND],
            }],
        }))
        .expect("plugin config")
    };

    // The capture owner's DENY applies even though the ordinary index also
    // names the address (under a `ferrum` scope whose own DENY would yield a
    // different verdict).
    let plugin = plugin_for(vec![capture_destination(
        "payments",
        "ledger",
        "10.244.1.7",
        &[8080],
    )]);
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("payments-deny"));

    // An equivalent IPv4-mapped spelling of the capture record is the same
    // address and stays authoritative.
    let plugin = plugin_for(vec![capture_destination(
        "payments",
        "ledger",
        "::ffff:10.244.1.7",
        &[8080],
    )]);
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("payments-deny"));

    // Divergent capture owners fail closed; the ordinary record is not a
    // fallback.
    let plugin = plugin_for(vec![
        capture_destination("payments", "ledger", "10.244.1.7", &[8080]),
        capture_destination("payments", "reports", "10.244.1.7", &[8080]),
    ]);
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("scope_missing"));

    // A captured address on a port the capture record does not declare fails
    // closed too, even though the ordinary record declares it.
    let plugin = plugin_for(vec![capture_destination(
        "payments",
        "ledger",
        "10.244.1.7",
        &[9090],
    )]);
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("scope_missing"));

    // An address the capture inventory does not name keeps the ordinary
    // service-derived scope.
    let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.50", 8080);
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("ferrum-deny"));
}

/// The relay ownership guard also admits capture destinations declared by
/// hostname (matched ASCII-case-insensitively). Such a destination is scoped
/// from the capture inventory too: an ordinary record declaring the same name
/// never decides its scope.
#[tokio::test]
async fn mesh_authz_node_waypoint_inbound_relay_capture_scope_covers_hostnames() {
    let old_app = capture_destination("ferrum", "old-app", "ledger.internal", &[8080]);
    let plugin = MeshAuthz::new(&json!({
        "mesh_slice": MeshSlice {
            namespace: "ferrum".to_string(),
            services: vec![MeshService {
                name: "old-app".to_string(),
                namespace: "ferrum".to_string(),
                ports: vec![ServicePort {
                    port: 8080,
                    protocol: AppProtocol::Tcp,
                    name: None,
                    target_port: None,
                }],
                workloads: vec![WorkloadRef {
                    spiffe_id: old_app.spiffe_id.clone(),
                }],
                protocol_overrides: HashMap::new(),
                cluster_ips: Vec::new(),
                uid: None,
                allow_path_parameters: false,
            }],
            workloads: vec![old_app],
            mesh_policies: vec![namespace_deny("ferrum", "ferrum-deny")],
            node_waypoint_capture_destinations: vec![capture_destination(
                "payments",
                "ledger",
                "Ledger.Internal",
                &[8080],
            )],
            node_waypoint_capture_mesh_policies: vec![namespace_deny("payments", "payments-deny")],
            node_waypoint_capture_mesh_policies_resolved: true,
            ..MeshSlice::default()
        },
        "per_pod_policy_scoping": true,
        "trusted_hbone_assertors": [{
            "assertor": CAPTURE_RELAY_PEER,
            "asserts": [CAPTURE_FRONTEND],
        }],
    }))
    .expect("plugin config");

    for host in ["ledger.internal", "LEDGER.internal"] {
        let mut ctx = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, host, 8080);
        let result = plugin.authorize(&mut ctx).await;
        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 403,
                    ..
                }
            ),
            "{host}: expected the capture destination's DENY, got {result:?}"
        );
        assert_eq!(deny_policy(&ctx), Some("payments-deny"), "{host}");
    }

    // An undeclared port on the capture-declared name fails closed.
    let mut ctx = capture_relay_request(
        CAPTURE_RELAY_PEER,
        CAPTURE_FRONTEND,
        "ledger.internal",
        9090,
    );
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(deny_policy(&ctx), Some("scope_missing"));
}

#[tokio::test]
async fn workload_metrics_inbound_listener_stamps_mesh_direction_inbound() {
    // GAP-3F: the mesh inbound listener stamps `ctx.mesh_direction = Inbound`
    // before the plugin chain runs, and `workload_metrics` then surfaces it
    // as `mesh.direction = "inbound"` in transaction metadata so the log
    // path can decide CLIENT vs SERVER span kind.
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("mesh.direction").map(String::as_str),
        Some("inbound")
    );
}

#[tokio::test]
async fn workload_metrics_outbound_listener_stamps_mesh_direction_outbound() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("mesh.direction").map(String::as_str),
        Some("outbound")
    );
}

fn workload_metrics_tracing_plugin() -> WorkloadMetrics {
    WorkloadMetrics::new(&json!({
        "sampling_percentage": 100.0
    }))
    .expect("tracing workload metrics config")
}

fn trace_header_remover(header: &str) -> RequestTransformer {
    RequestTransformer::new(&json!({
        "rules": [{
            "operation": "remove",
            "target": "header",
            "key": header
        }]
    }))
    .expect("trace header removal config")
}

fn trace_header_replacer(header: &str, value: &str) -> RequestTransformer {
    RequestTransformer::new(&json!({
        "rules": [{
            "operation": "update",
            "target": "header",
            "key": header,
            "value": value
        }]
    }))
    .expect("trace header replacement config")
}

fn trace_header_adder(header: &str, value: &str) -> RequestTransformer {
    RequestTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": header,
            "value": value
        }]
    }))
    .expect("trace header addition config")
}

fn inbound_trace_headers() -> HashMap<String, String> {
    HashMap::from([
        (
            "traceparent".to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        ),
        ("tracestate".to_string(), "vendor=value".to_string()),
    ])
}

/// A not-sampled decision still carries a context toward the backend: a
/// `traceparent` with flags `00` naming the request's trace, and the matching
/// `x-b3-sampled: 0` when the backend request carries B3 (issue #7779).
fn assert_forwards_not_sampled_decision(ctx: &RequestContext, headers: &HashMap<String, String>) {
    let trace_id = ctx
        .metadata
        .get("trace_id")
        .expect("a not-sampled decision keeps a trace context");
    let traceparent = headers
        .get("traceparent")
        .expect("the not-sampled decision is forwarded");
    assert!(traceparent.starts_with(&format!("00-{trace_id}-")));
    assert!(traceparent.ends_with("-00"));
    assert_eq!(headers.get("x-b3-sampled").map(String::as_str), Some("0"));
}

fn assert_no_http_trace_metadata(ctx: &RequestContext) {
    for key in [
        "trace_id",
        "span_id",
        "parent_span_id",
        "trace_sampled",
        "traceparent",
        "tracestate",
    ] {
        assert!(
            !ctx.metadata.contains_key(key),
            "accepted transformed request retained stale {key}: {:?}",
            ctx.metadata
        );
    }
}

#[tokio::test]
async fn workload_metrics_propagates_valid_traceparent_replacement_as_authoritative() {
    let metrics = workload_metrics_tracing_plugin();
    let original_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let replacement_trace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let replacement_parent_span_id = "bbbbbbbbbbbbbbbb";
    let replacement_traceparent =
        format!("00-{replacement_trace_id}-{replacement_parent_span_id}-00");
    let transformer = trace_header_replacer("TraceParent", &replacement_traceparent);
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("trace_id").map(String::as_str),
        Some(original_trace_id)
    );
    assert_eq!(
        ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("true")
    );

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let transformed_traceparent = headers
        .remove("traceparent")
        .expect("transformer replaced traceparent");
    headers.insert("TraceParent".to_string(), transformed_traceparent);
    headers
        .remove("tracestate")
        .expect("inbound tracestate retained");
    headers.insert("TraceState".to_string(), "replacement=value".to_string());

    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let propagated = headers
        .get("traceparent")
        .expect("replacement traceparent propagated");
    assert!(propagated.starts_with(&format!("00-{replacement_trace_id}-")));
    assert!(propagated.ends_with("-00"));
    assert!(!propagated.contains(original_trace_id));
    assert_eq!(
        headers
            .keys()
            .filter(|name| name.eq_ignore_ascii_case("traceparent"))
            .count(),
        1
    );
    assert_eq!(
        headers.get("tracestate").map(String::as_str),
        Some("replacement=value")
    );
    assert!(!headers.contains_key("TraceState"));
    assert_eq!(
        ctx.metadata.get("trace_id").map(String::as_str),
        Some(replacement_trace_id)
    );
    assert_eq!(
        ctx.metadata.get("parent_span_id").map(String::as_str),
        Some(replacement_parent_span_id)
    );
    assert_ne!(
        ctx.metadata.get("span_id").map(String::as_str),
        Some(replacement_parent_span_id)
    );
    assert_eq!(
        ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        ctx.metadata.get("traceparent").map(String::as_str),
        Some(propagated.as_str())
    );
}

#[tokio::test]
async fn workload_metrics_propagates_valid_traceparent_added_by_transformer() {
    let metrics = workload_metrics_tracing_plugin();
    let replacement_trace_id = "cccccccccccccccccccccccccccccccc";
    let replacement_parent_span_id = "dddddddddddddddd";
    let replacement_traceparent =
        format!("00-{replacement_trace_id}-{replacement_parent_span_id}-00");
    let transformer = trace_header_adder("TraceParent", &replacement_traceparent);
    let mut ctx = request_context(None);

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    let local_trace_id = ctx
        .metadata
        .get("trace_id")
        .cloned()
        .expect("locally sampled trace ID");
    assert_ne!(local_trace_id, replacement_trace_id);

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let propagated = headers
        .get("traceparent")
        .expect("transformer-added traceparent propagated");
    assert!(propagated.starts_with(&format!("00-{replacement_trace_id}-")));
    assert!(propagated.ends_with("-00"));
    assert!(!propagated.contains(&local_trace_id));
    assert_eq!(
        ctx.metadata.get("trace_id").map(String::as_str),
        Some(replacement_trace_id)
    );
    assert_eq!(
        ctx.metadata.get("parent_span_id").map(String::as_str),
        Some(replacement_parent_span_id)
    );
    assert_eq!(
        ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn workload_metrics_does_not_restore_b3_context_removed_by_transformer() {
    let metrics = workload_metrics_tracing_plugin();
    let transformer = RequestTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "X-B3-TraceId"},
            {"operation": "remove", "target": "header", "key": "X-B3-SpanId"},
            {"operation": "remove", "target": "header", "key": "X-B3-Sampled"}
        ]
    }))
    .expect("B3 removal config");
    let original_trace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut ctx = request_context(None);
    ctx.headers = HashMap::from([
        ("x-b3-traceid".to_string(), original_trace_id.to_string()),
        ("x-b3-spanid".to_string(), "bbbbbbbbbbbbbbbb".to_string()),
        ("x-b3-sampled".to_string(), "1".to_string()),
    ]);

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("trace_id").map(String::as_str),
        Some(original_trace_id)
    );
    assert!(ctx.metadata.contains_key("traceparent"));

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("traceparent")
                && !name.eq_ignore_ascii_case("b3")
                && !name.to_ascii_lowercase().starts_with("x-b3-"))
    );
    assert!(!ctx.metadata.contains_key("traceparent"));
    assert_no_http_trace_metadata(&ctx);

    let mut response_headers = HashMap::new();
    let result = metrics
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!response_headers.contains_key("traceparent"));
}

#[tokio::test]
async fn workload_metrics_propagates_final_valid_b3_replacement() {
    let metrics = workload_metrics_tracing_plugin();
    let replacement_trace_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let replacement_parent_span_id = "ffffffffffffffff";
    let transformer = RequestTransformer::new(&json!({
        "rules": [
            {
                "operation": "update",
                "target": "header",
                "key": "X-B3-TraceId",
                "value": replacement_trace_id
            },
            {
                "operation": "update",
                "target": "header",
                "key": "X-B3-SpanId",
                "value": replacement_parent_span_id
            },
            {
                "operation": "update",
                "target": "header",
                "key": "X-B3-Sampled",
                "value": "0"
            }
        ]
    }))
    .expect("B3 replacement config");
    let original_trace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut ctx = request_context(None);
    ctx.headers = HashMap::from([
        ("x-b3-traceid".to_string(), original_trace_id.to_string()),
        ("x-b3-spanid".to_string(), "bbbbbbbbbbbbbbbb".to_string()),
        ("x-b3-sampled".to_string(), "1".to_string()),
    ]);

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    for (lower, mixed) in [
        ("x-b3-traceid", "X-B3-TraceId"),
        ("x-b3-spanid", "X-B3-SpanId"),
        ("x-b3-sampled", "X-B3-Sampled"),
    ] {
        let value = headers.remove(lower).expect("transformed B3 header");
        headers.insert(mixed.to_string(), value);
    }
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let propagated = headers
        .get("traceparent")
        .expect("replacement B3 context propagated as W3C");
    assert!(propagated.starts_with(&format!("00-{replacement_trace_id}-")));
    assert!(propagated.ends_with("-00"));
    assert!(!propagated.contains(original_trace_id));
    assert_eq!(
        ctx.metadata.get("parent_span_id").map(String::as_str),
        Some(replacement_parent_span_id)
    );
    assert_eq!(
        ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn workload_metrics_sampling_only_b3_uses_final_transformed_headers() {
    let metrics = workload_metrics_tracing_plugin();

    let mut removed_ctx = request_context(None);
    removed_ctx
        .headers
        .insert("b3".to_string(), "1".to_string());
    let result = metrics.on_request_received(&mut removed_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        removed_ctx
            .metadata
            .get("trace_sampled")
            .map(String::as_str),
        Some("true")
    );
    let remover = trace_header_remover("b3");
    let mut removed_headers = removed_ctx.headers.clone();
    let result = remover
        .before_proxy(&mut removed_ctx, &mut removed_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics
        .before_proxy(&mut removed_ctx, &mut removed_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_no_http_trace_metadata(&removed_ctx);
    assert!(!removed_headers.contains_key("traceparent"));

    let mut flipped_ctx = request_context(None);
    flipped_ctx
        .headers
        .insert("x-b3-sampled".to_string(), "1".to_string());
    let result = metrics.on_request_received(&mut flipped_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    let flipper = trace_header_replacer("x-b3-sampled", "0");
    let mut flipped_headers = flipped_ctx.headers.clone();
    let result = flipper
        .before_proxy(&mut flipped_ctx, &mut flipped_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics
        .before_proxy(&mut flipped_ctx, &mut flipped_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        flipped_ctx
            .metadata
            .get("trace_sampled")
            .map(String::as_str),
        Some("false")
    );
    // The final not-sampled decision is forwarded, not dropped (issue #7779).
    assert_forwards_not_sampled_decision(&flipped_ctx, &flipped_headers);

    let mut added_ctx = request_context(None);
    let result = metrics.on_request_received(&mut added_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        added_ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("true")
    );
    let adder = trace_header_adder("x-b3-sampled", "0");
    let mut added_headers = added_ctx.headers.clone();
    let result = adder.before_proxy(&mut added_ctx, &mut added_headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics
        .before_proxy(&mut added_ctx, &mut added_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        added_ctx.metadata.get("trace_sampled").map(String::as_str),
        Some("false")
    );
    assert_forwards_not_sampled_decision(&added_ctx, &added_headers);
}

#[tokio::test]
async fn workload_metrics_rebuilds_custom_header_tags_from_final_headers() {
    let metrics = WorkloadMetrics::new(&json!({
        "custom_tags": {"fallback": "literal"},
        "custom_header_tags": {
            "tenant": "x-tenant",
            "fallback": "x-fallback"
        },
        "safe_tag_sources": ["x-tenant", "x-fallback"]
    }))
    .expect("custom header tag config");
    let remover = RequestTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "X-Tenant"},
            {"operation": "remove", "target": "header", "key": "X-Fallback"}
        ]
    }))
    .expect("custom header removal config");
    let mut ctx = request_context(None);
    ctx.headers = HashMap::from([
        ("x-tenant".to_string(), "early-tenant".to_string()),
        ("x-fallback".to_string(), "early-header".to_string()),
    ]);

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("tenant").map(String::as_str),
        Some("early-tenant")
    );
    assert_eq!(
        ctx.metadata.get("fallback").map(String::as_str),
        Some("early-header")
    );
    let mut headers = ctx.headers.clone();
    let result = remover.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("tenant"));
    assert_eq!(
        ctx.metadata.get("fallback").map(String::as_str),
        Some("literal"),
        "a removed header falls back to the configured literal tag"
    );

    let oversized = "x".repeat(1025);
    let oversized_transformer = trace_header_replacer("X-Tenant", &oversized);
    let mut oversized_ctx = request_context(None);
    oversized_ctx
        .headers
        .insert("x-tenant".to_string(), "early-tenant".to_string());
    let result = metrics.on_request_received(&mut oversized_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    let mut oversized_headers = oversized_ctx.headers.clone();
    let result = oversized_transformer
        .before_proxy(&mut oversized_ctx, &mut oversized_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics
        .before_proxy(&mut oversized_ctx, &mut oversized_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!oversized_ctx.metadata.contains_key("tenant"));
}

#[tokio::test]
async fn workload_metrics_does_not_restore_traceparent_removed_by_transformer() {
    let metrics = workload_metrics_tracing_plugin();
    let transformer = trace_header_remover("traceparent");
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();
    assert!(
        transformer.priority() < metrics.priority(),
        "request_transformer must finalize request headers before workload_metrics"
    );

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("trace_id"));
    assert!(ctx.metadata.contains_key("traceparent"));

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!headers.contains_key("traceparent"));
    let tracestate = headers
        .remove("tracestate")
        .expect("transformer leaves inbound tracestate");
    headers.insert("TraceState".to_string(), tracestate);

    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("traceparent")
                && !name.eq_ignore_ascii_case("tracestate"))
    );
    assert!(!ctx.metadata.contains_key("traceparent"));
    assert!(!ctx.metadata.contains_key("tracestate"));
    assert_no_http_trace_metadata(&ctx);

    let mut response_headers = HashMap::new();
    let result = metrics
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!response_headers.contains_key("traceparent"));
}

#[tokio::test]
async fn workload_metrics_drops_added_tracestate_with_malformed_final_parent() {
    let metrics = workload_metrics_tracing_plugin();
    let transformer = RequestTransformer::new(&json!({
        "rules": [
            {
                "operation": "update",
                "target": "header",
                "key": "TraceParent",
                "value": "malformed"
            },
            {
                "operation": "add",
                "target": "header",
                "key": "TraceState",
                "value": "added=value"
            }
        ]
    }))
    .expect("malformed W3C replacement config");
    let mut ctx = request_context(None);
    ctx.headers.insert(
        "TraceParent".to_string(),
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
    );

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("trace_id"));

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let malformed = headers
        .remove("traceparent")
        .expect("transformer replaced traceparent");
    headers.insert("TraceParent".to_string(), malformed);
    let added_tracestate = headers
        .remove("tracestate")
        .expect("transformer added tracestate");
    headers.insert("TraceState".to_string(), added_tracestate);

    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("traceparent")
                && !name.eq_ignore_ascii_case("tracestate"))
    );
    assert!(!ctx.metadata.contains_key("traceparent"));
    assert!(!ctx.metadata.contains_key("tracestate"));
    assert_no_http_trace_metadata(&ctx);
}

#[tokio::test]
async fn workload_metrics_final_b3_context_does_not_retain_captured_tracestate() {
    let metrics = workload_metrics_tracing_plugin();
    let b3_trace_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let b3_parent_span_id = "ffffffffffffffff";
    let transformer = RequestTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "TraceParent"},
            {
                "operation": "add",
                "target": "header",
                "key": "X-B3-TraceId",
                "value": b3_trace_id
            },
            {
                "operation": "add",
                "target": "header",
                "key": "X-B3-SpanId",
                "value": b3_parent_span_id
            },
            {
                "operation": "add",
                "target": "header",
                "key": "X-B3-Sampled",
                "value": "1"
            }
        ]
    }))
    .expect("final B3 context config");
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("tracestate"))
    );
    assert!(!ctx.metadata.contains_key("tracestate"));
    assert!(
        headers
            .get("traceparent")
            .expect("final B3 context propagates as W3C")
            .starts_with(&format!("00-{b3_trace_id}-"))
    );
    assert_eq!(
        ctx.metadata.get("trace_id").map(String::as_str),
        Some(b3_trace_id)
    );
}

#[tokio::test]
async fn workload_metrics_does_not_restore_tracestate_removed_by_transformer() {
    let metrics = workload_metrics_tracing_plugin();
    let transformer = trace_header_remover("tracestate");
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();
    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!headers.contains_key("tracestate"));

    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(headers.contains_key("traceparent"));
    assert!(!headers.contains_key("tracestate"));
    assert!(!ctx.metadata.contains_key("tracestate"));
}

#[tokio::test]
async fn workload_metrics_keeps_unchanged_valid_trace_headers() {
    let metrics = workload_metrics_tracing_plugin();
    let transformer = trace_header_remover("x-private");
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();
    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let propagated = headers
        .get("traceparent")
        .expect("valid traceparent propagated");
    assert!(propagated.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    assert!(propagated.ends_with("-01"));
    assert_ne!(
        propagated,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    );
    assert_eq!(
        headers.get("tracestate").map(String::as_str),
        Some("vendor=value")
    );
}

#[tokio::test]
async fn workload_metrics_keeps_early_trace_context_for_reject_observability() {
    let metrics = workload_metrics_tracing_plugin();
    let mut ctx = request_context(None);
    ctx.headers = inbound_trace_headers();
    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    // Authorization rejects before `before_proxy`, so the early context must
    // remain available to the rejection response and transaction summary.
    let mut response_headers = HashMap::new();
    let result = metrics
        .after_proxy(&mut ctx, 403, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(response_headers.contains_key("traceparent"));
    assert!(ctx.metadata.contains_key("trace_id"));
    assert!(ctx.metadata.contains_key("span_id"));
}

#[tokio::test]
async fn workload_metrics_rebuilds_source_identity_after_baggage_transform() {
    let metrics = WorkloadMetrics::new(&json!({
        "namespace": "payments",
        "workload_spiffe_id": "spiffe://cluster.local/ns/payments/sa/checkout",
        "labels": {"app": "checkout"},
        "trusted_hbone_assertors": [{
            "assertor": "spiffe://cluster.local/assertor",
            "asserts": ["spiffe://cluster.local/ns/storefront/sa/frontend"],
        }]
    }))
    .expect("workload metrics config");
    let transformer = trace_header_remover("baggage");
    let mut ctx = request_context(Some("spiffe://cluster.local/assertor"));
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.headers.insert(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/storefront/sa/frontend".to_string(),
    );

    let result = metrics.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.namespace")
            .map(String::as_str),
        Some("storefront")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.service_account")
            .map(String::as_str),
        Some("frontend")
    );

    let mut headers = ctx.headers.clone();
    let result = transformer.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    let result = metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/assertor")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.trust_domain")
            .map(String::as_str),
        Some("cluster.local")
    );
    assert!(!ctx.metadata.contains_key("mesh.source.namespace"));
    assert!(!ctx.metadata.contains_key("mesh.source.service_account"));
    assert_eq!(
        ctx.metadata.get("mesh.source.workload").map(String::as_str),
        Some("unknown")
    );
}

#[tokio::test]
async fn workload_metrics_node_waypoint_http_outbound_uses_asserted_pod_before_baggage() {
    let plugin = WorkloadMetrics::new(&json!({
        "topology": "node_waypoint",
        "namespace": "istio-system",
        "workload_spiffe_id": "spiffe://cluster.local/ns/istio-system/sa/waypoint",
        "labels": {
            "service.istio.io/canonical-name": "node-waypoint"
        },
        "trusted_hbone_assertors": [
            "spiffe://cluster.local/ns/storefront/sa/frontend"
        ]
    }))
    .expect("plugin config");
    let proxy: Proxy = serde_json::from_value(json!({
        "id": "reviews-proxy",
        "name": "reviews",
        "namespace": "default",
        "hosts": ["reviews.default.svc.cluster.local"],
        "backend_host": "127.0.0.1",
        "backend_port": 8080
    }))
    .expect("proxy fixture");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/storefront/sa/frontend"));
    ctx.node_waypoint_pod_uid = Some([7; 16]);
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    ctx.matched_proxy = Some(Arc::new(proxy));
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    let mut headers = HashMap::from([(
        "baggage".to_string(),
        "source.principal=spiffe://cluster.local/ns/attacker/sa/spoofed".to_string(),
    )]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/storefront/sa/frontend")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.source.namespace")
            .map(String::as_str),
        Some("storefront")
    );
    assert_eq!(
        ctx.metadata.get("mesh.source.workload").map(String::as_str),
        Some("frontend")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.destination.workload")
            .map(String::as_str),
        Some("reviews")
    );
}

#[tokio::test]
async fn workload_metrics_non_waypoint_outbound_keeps_local_source_semantics() {
    let plugin = WorkloadMetrics::new(&json!({
        "namespace": "default",
        "workload_spiffe_id": "spiffe://cluster.local/ns/default/sa/local-client",
        "labels": {"app": "local-client"}
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/remote/sa/transport-peer"));
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/local-client")
    );
    assert_eq!(
        ctx.metadata.get("mesh.source.workload").map(String::as_str),
        Some("local-client")
    );
}

#[tokio::test]
async fn workload_metrics_node_waypoint_inbound_keeps_peer_as_source() {
    let plugin = WorkloadMetrics::new(&json!({
        "namespace": "default",
        "workload_spiffe_id": "spiffe://cluster.local/ns/default/sa/reviews",
        "labels": {"app": "reviews"}
    }))
    .expect("plugin config");
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/storefront/sa/frontend"));
    ctx.node_waypoint_pod_uid = Some([8; 16]);
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("mesh.source.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/storefront/sa/frontend")
    );
    assert_eq!(
        ctx.metadata
            .get("mesh.destination.principal")
            .map(String::as_str),
        Some("spiffe://cluster.local/ns/default/sa/reviews")
    );
}

#[tokio::test]
async fn workload_metrics_unstamped_request_does_not_emit_direction_metadata() {
    // Non-mesh listeners (file / db / cp / dp) leave `mesh_direction = None`.
    // The plugin must not invent a value, since downstream consumers rely on
    // "absent" as the signal that no mesh listener stamped this request.
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = request_context(None);
    let mut headers = HashMap::new();

    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert!(!ctx.metadata.contains_key("mesh.direction"));
}

#[tokio::test]
async fn workload_metrics_stream_inbound_listener_stamps_mesh_direction() {
    let plugin = WorkloadMetrics::new(&json!({})).expect("plugin config");
    let mut ctx = StreamConnectionContext::new(
        "127.0.0.1".to_string(),
        "127.0.0.1".to_string(),
        "tcp-proxy".to_string(),
        None,
        15432,
        BackendScheme::Tcp,
        Arc::new(ConsumerIndex::new(&[])),
    );
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);

    let result = plugin.on_stream_connect(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let metadata = ctx.metadata.expect("stream metadata");
    assert_eq!(
        metadata.get("mesh.direction").map(String::as_str),
        Some("inbound")
    );
}

#[tokio::test]
async fn workload_metrics_direction_emit_back_compat_default_is_server_only() {
    // When `direction_emit` is absent, the plugin must default to the
    // pre-GAP-3F server_only behaviour so existing deployments keep emitting
    // exactly the spans they did before.
    let plugin = WorkloadMetrics::new(&json!({})).expect("default plugin config");
    let mut ctx = request_context(None);
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    let mut headers = HashMap::new();
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;

    // The metadata stamp still records the listener-provided direction so the
    // outbound direction is observable in logs even on a server_only plugin.
    assert_eq!(
        ctx.metadata.get("mesh.direction").map(String::as_str),
        Some("outbound")
    );
}

#[tokio::test]
async fn workload_metrics_direction_emit_rejects_garbage_value() {
    // direction_emit accepts only known booleans; a wrong shape must be a
    // hard config error rather than silently defaulting to server_only.
    let result = WorkloadMetrics::new(&json!({
        "direction_emit": "client"
    }));
    let err = match result {
        Ok(_) => panic!("string direction_emit must be rejected"),
        Err(e) => e,
    };
    assert!(
        err.contains("direction_emit"),
        "config error must mention the field: {err}"
    );
}

// ── PROXY protocol stream IP split (source.ip vs remote.ip) ──────────────────

/// When inbound PROXY protocol is enabled the stream path produces two
/// distinct IP values: `direct_client_ip` (socket peer, the load balancer)
/// and `client_ip` (forwarded origin from the PROXY header).
///
/// `build_stream_condition_attributes` must map them to different `when:`
/// keys so policies can distinguish between them — mirroring the HTTP-path
/// split where `source.ip` = socket peer and `remote.ip` = XFF-resolved.
///
/// This test exercises the full `on_stream_connect` codepath with a
/// policy that gates on `source.ip` (should see the direct socket peer)
/// and a second policy that gates on `remote.ip` (should see the
/// forwarded/resolved address).
#[tokio::test]
async fn mesh_authz_stream_source_ip_uses_direct_socket_peer_not_forwarded() {
    // Policy: DENY if source.ip (socket peer) == "10.0.0.1"
    // This should trigger when direct_client_ip = "10.0.0.1", regardless of
    // the forwarded client_ip.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "deny-lb-peer",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{
                "when": [{"key": "source.ip", "values": ["10.0.0.1/32"]}],
                "action": "deny"
            }]
        }]
    }))
    .expect("plugin config");

    // direct_client_ip = LB socket peer; client_ip = forwarded origin from PROXY header.
    let mut ctx_peer_matches = stream_context();
    ctx_peer_matches.direct_client_ip = "10.0.0.1".to_string(); // socket peer = LB
    ctx_peer_matches.client_ip = "192.168.100.5".to_string(); // forwarded = real client

    // The DENY should fire because source.ip (direct socket peer) matches.
    assert!(
        matches!(
            plugin.on_stream_connect(&mut ctx_peer_matches).await,
            PluginResult::Reject { .. }
        ),
        "source.ip when-condition must match the direct socket peer (direct_client_ip)"
    );

    // When the socket peer is different (10.0.0.2) and the forwarded origin
    // happens to be 10.0.0.1, source.ip should NOT match — source.ip is the
    // socket peer, not the forwarded address.
    let mut ctx_forwarded_matches = stream_context();
    ctx_forwarded_matches.direct_client_ip = "10.0.0.2".to_string(); // different peer
    ctx_forwarded_matches.client_ip = "10.0.0.1".to_string(); // forwarded = PROXY header value

    // The DENY must NOT fire because source.ip sees the socket peer (10.0.0.2),
    // not the forwarded address.
    assert!(
        matches!(
            plugin.on_stream_connect(&mut ctx_forwarded_matches).await,
            PluginResult::Continue
        ),
        "source.ip when-condition must NOT match the forwarded client_ip"
    );
}

#[tokio::test]
async fn mesh_authz_stream_remote_ip_uses_forwarded_address_not_socket_peer() {
    // Policy: DENY if remote.ip (forwarded/resolved) == "192.168.100.5"
    // This should trigger when client_ip = "192.168.100.5", regardless of
    // the socket peer in direct_client_ip.
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "deny-forwarded-origin",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{
                "when": [{"key": "remote.ip", "values": ["192.168.100.5/32"]}],
                "action": "deny"
            }]
        }]
    }))
    .expect("plugin config");

    // client_ip = resolved forwarded address (PROXY header); direct = LB peer.
    let mut ctx_forwarded_matches = stream_context();
    ctx_forwarded_matches.direct_client_ip = "10.0.0.1".to_string(); // socket peer = LB
    ctx_forwarded_matches.client_ip = "192.168.100.5".to_string(); // forwarded origin

    // The DENY fires because remote.ip (forwarded address) matches.
    assert!(
        matches!(
            plugin.on_stream_connect(&mut ctx_forwarded_matches).await,
            PluginResult::Reject { .. }
        ),
        "remote.ip when-condition must match the forwarded/resolved client_ip"
    );

    // When the socket peer is 192.168.100.5 but the forwarded address is
    // different, remote.ip should NOT match.
    let mut ctx_peer_matches = stream_context();
    ctx_peer_matches.direct_client_ip = "192.168.100.5".to_string(); // socket peer matches
    ctx_peer_matches.client_ip = "172.16.0.99".to_string(); // forwarded = different

    // The DENY must NOT fire because remote.ip sees the forwarded address
    // (172.16.0.99), not the socket peer.
    assert!(
        matches!(
            plugin.on_stream_connect(&mut ctx_peer_matches).await,
            PluginResult::Continue
        ),
        "remote.ip when-condition must NOT match the direct socket peer (direct_client_ip)"
    );
}

// ── Outbound capture leg is not judged (issue #4158) ──────────────────────
//
// Istio `AuthorizationPolicy` is a DESTINATION-side contract: a policy without
// `targetRefs` authorizes traffic arriving AT the workloads it selects, and an
// Envoy sidecar carries no RBAC filter on its outbound listeners. Ferrum
// injects `__mesh_authz` as a GLOBAL plugin, so the same inbound policy set
// also ran on the Sidecar/Ambient plaintext outbound capture listener — where
// the peer is the co-located application over loopback and no source principal
// can ever exist. Because the implicit-deny floor is raised by policy
// PRESENCE, one namespace-scoped ALLOW took a whole namespace's egress offline.
//
// `mesh_authz_skips_outbound_capture_leg` gates three call sites — `authorize`,
// `on_stream_connect`, and `should_buffer_request_body`. The tests below pin
// each one on BOTH legs, so the gate can be neither widened into the inbound
// path nor narrowed back out of the outbound one, and pin the NodeWaypoint
// (`per_pod_policy_scoping`) carve-out that keeps enforcing on the source side
// because its branch resolves DESTINATION workload scopes.

/// The Sidecar/Ambient plaintext outbound capture port.
const OUTBOUND_CAPTURE_PORT: u16 = 15001;

/// A generation whose CUSTOM provider inspects the request body, so
/// `should_buffer_request_body` has a rule to speak for. Mirrors the injected
/// shape: the provider rides the slice and the policy delegates `/admin/*`.
fn body_inspecting_mesh_authz(per_pod_policy_scoping: bool) -> MeshAuthz {
    MeshAuthz::new_with_http_client(
        &json!({
            "mesh_slice": {
                "node_id": "node-a",
                "namespace": "default",
                "version": "test",
                "mesh_policies": [{
                    "name": "delegate-admin",
                    "namespace": "default",
                    "scope": {"kind": "mesh_wide"},
                    "rules": [{
                        "to": [{"paths": ["/admin/*"]}],
                        "action": {"custom": {"provider": "sample-ext-authz"}}
                    }]
                }],
                "ext_authz_providers": [{
                    "name": "sample-ext-authz",
                    "service": "127.0.0.1",
                    "port": 9000,
                    "timeout_ms": 500,
                    "status_on_error": 403,
                    "include_request_body_in_check": {"max_request_bytes": 64}
                }]
            },
            "per_pod_policy_scoping": per_pod_policy_scoping
        }),
        Some(PluginHttpClient::default()),
    )
    .expect("body-inspecting mesh_authz generation builds")
}

/// A request the body-inspecting CUSTOM rule can reach, on the leg `direction`
/// names.
fn admin_request_context(direction: Option<MeshTrafficDirection>) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/admin/reports".to_string(),
    );
    ctx.headers
        .insert("host".to_string(), "api.example.com".to_string());
    ctx.mesh_direction = direction;
    ctx
}

/// A raw-TCP connection accepted by the plaintext outbound capture listener.
fn outbound_capture_stream_context() -> StreamConnectionContext {
    let mut ctx = StreamConnectionContext::new(
        "127.0.0.1".to_string(),
        "127.0.0.1".to_string(),
        "__mesh-outbound-capture".to_string(),
        Some("mesh raw-tcp egress".to_string()),
        OUTBOUND_CAPTURE_PORT,
        BackendScheme::Tcp,
        Arc::new(ConsumerIndex::new(&[])),
    );
    ctx.mesh_direction = Some(MeshTrafficDirection::Outbound);
    ctx
}

/// A mesh-wide DENY keyed on the connection SNI, used as the L4 control.
fn deny_admin_sni_config(per_pod_policy_scoping: bool) -> serde_json::Value {
    json!({
        "mesh_policies": [{
            "name": "deny-admin-sni",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{
                "when": [{
                    "key": "connection.sni",
                    "values": ["admin.mesh.internal"]
                }],
                "action": "deny"
            }]
        }],
        "per_pod_policy_scoping": per_pod_policy_scoping
    })
}

#[test]
fn mesh_authz_does_not_buffer_a_request_body_on_the_outbound_capture_leg() {
    // A request `authorize` will not judge cannot reach a CUSTOM check, so it
    // must not buffer its body — nor inherit the shared `maxRequestBytes`
    // ceiling, which the proxy enforces as a 413 BEFORE `authorize` runs and
    // would otherwise cap egress bodies for a check that never executes.
    let plugin = body_inspecting_mesh_authz(false);

    let outbound = admin_request_context(Some(MeshTrafficDirection::Outbound));
    assert!(
        !plugin.should_buffer_request_body(&outbound),
        "the outbound capture leg must not prebuffer for a check that never runs"
    );

    // Controls. The gate is about the LEG, not about disabling body
    // inspection: the same request still buffers wherever it is judged.
    let inbound = admin_request_context(Some(MeshTrafficDirection::Inbound));
    assert!(
        plugin.should_buffer_request_body(&inbound),
        "the inbound leg still reaches the CUSTOM check and must prebuffer"
    );
    let unstamped = admin_request_context(None);
    assert!(
        plugin.should_buffer_request_body(&unstamped),
        "a non-mesh listener carries no direction stamp and keeps buffering"
    );
}

#[test]
fn mesh_authz_node_waypoint_still_buffers_on_its_source_side_leg() {
    // NodeWaypoint is the deliberate exception. One proxy serves every enrolled
    // pod on the node and its in-netns capture backend IS stamped `Outbound`,
    // but that branch resolves the DESTINATION Service's backing-workload
    // scopes — so a CUSTOM rule genuinely can run there and its body must
    // still be prebuffered.
    let plugin = body_inspecting_mesh_authz(true);

    let outbound = admin_request_context(Some(MeshTrafficDirection::Outbound));
    assert!(
        plugin.should_buffer_request_body(&outbound),
        "per_pod_policy_scoping keeps destination-scoped enforcement on this leg"
    );
}

/// A body-inspecting CUSTOM policy that only the NodeWaypoint capture
/// inventory carries must not prebuffer (or `413` at its `maxRequestBytes`) a
/// request to a workload it cannot select: the prebuffer runs before
/// `authorize`, so it applies the same destination/source scope selection.
/// A request to the captured destination still gets the buffer and ceiling.
#[test]
fn mesh_authz_capture_only_custom_body_rule_buffers_only_selected_requests() {
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;

    let delegate: MeshPolicy = serde_json::from_value(json!({
        "name": "payments-delegate",
        "namespace": "payments",
        "scope": {"kind": "namespace", "namespace": "payments"},
        "rules": [{"action": {"custom": {"provider": "payments-authz"}}}]
    }))
    .expect("policy");
    let provider = serde_json::from_value(json!({
        "name": "payments-authz",
        "service": "127.0.0.1",
        "port": 9000,
        "timeout_ms": 500,
        "status_on_error": 403,
        "include_request_body_in_check": {"max_request_bytes": 1024}
    }))
    .expect("provider");
    let plugin = MeshAuthz::new_with_http_client(
        &json!({
            "mesh_slice": MeshSlice {
                node_id: "node-a".to_string(),
                namespace: "ferrum".to_string(),
                version: "test".to_string(),
                ext_authz_providers: vec![provider],
                node_waypoint_capture_destinations: vec![capture_destination(
                    "payments",
                    "ledger",
                    "10.244.1.7",
                    &[8080],
                )],
                node_waypoint_capture_mesh_policies: vec![delegate],
                node_waypoint_capture_mesh_policies_resolved: true,
                ..MeshSlice::default()
            },
            "per_pod_policy_scoping": true,
            "trusted_hbone_assertors": [{
                "assertor": CAPTURE_RELAY_PEER,
                "asserts": [CAPTURE_FRONTEND],
            }],
        }),
        Some(PluginHttpClient::default()),
    )
    .expect("body-inspecting mesh_authz generation builds");
    let ferrum_pod = || {
        Some(Arc::new(PolicyScopeCache::new(
            SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/client").expect("spiffe"),
            "ferrum",
            HashMap::from([("app".to_string(), "client".to_string())]),
        )))
    };

    // An enrolled `ferrum` pod uploading to an unrelated `ferrum` Service.
    let mut unrelated = admin_request_context(Some(MeshTrafficDirection::Outbound));
    unrelated.node_waypoint_policy_scope = ferrum_pod();
    unrelated.matched_proxy = Some(Arc::new(
        serde_json::from_value::<Proxy>(json!({
            "id": "upload",
            "namespace": "ferrum",
            "hosts": ["upload.ferrum"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "10.244.1.50",
            "backend_port": 8080
        }))
        .expect("proxy"),
    ));
    assert!(
        !plugin.should_buffer_request_body(&unrelated),
        "a foreign capture-only CUSTOM rule must not buffer an unrelated workload's request"
    );

    // No scope evidence at all: only a mesh-wide policy could apply.
    let unscoped = admin_request_context(Some(MeshTrafficDirection::Inbound));
    assert!(!plugin.should_buffer_request_body(&unscoped));

    // The captured destination, reached through the synthesized inbound relay,
    // still requests the buffer and the provider's ceiling.
    let relayed = capture_relay_request(CAPTURE_RELAY_PEER, CAPTURE_FRONTEND, "10.244.1.7", 8080);
    assert!(
        plugin.should_buffer_request_body(&relayed),
        "a request the capture policy selects must still be prebuffered"
    );
    assert_eq!(plugin.request_body_buffer_limit(), Some(1024));

    // A source pod the policy selects (namespace `payments`) also buffers.
    let mut payments_source = admin_request_context(Some(MeshTrafficDirection::Outbound));
    payments_source.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/payments/sa/ledger").expect("spiffe"),
        "payments",
        HashMap::from([("app".to_string(), "ledger".to_string())]),
    )));
    assert!(plugin.should_buffer_request_body(&payments_source));
}

#[tokio::test]
async fn mesh_authz_authorize_skips_the_outbound_capture_leg_and_still_enforces_inbound() {
    let plugin = MeshAuthz::new(&json!({
        "mesh_policies": [allow_client_policy(PolicyAction::Allow)]
    }))
    .expect("plugin config");

    // The issue #4158 reproduction: on the capture leg the peer is the local
    // application over plaintext loopback, so a `from.principals` ALLOW can
    // never match — and `saw_allow` is raised by the policy's presence.
    let mut outbound = request_context(None);
    outbound.mesh_direction = Some(MeshTrafficDirection::Outbound);
    let result = plugin.authorize(&mut outbound).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "an inbound ALLOW must not implicit-deny egress, got {result:?}"
    );
    assert!(
        !outbound.metadata.contains_key("mesh_authz.deny_policy"),
        "the skipped leg must not write an authorization decision"
    );

    // Controls: the implicit-deny floor still stands on the leg that is judged,
    // and the admitted principal still gets through it.
    let mut denied = request_context(Some("spiffe://cluster.local/ns/default/sa/other"));
    denied.mesh_direction = Some(MeshTrafficDirection::Inbound);
    assert!(
        matches!(
            plugin.authorize(&mut denied).await,
            PluginResult::Reject { .. }
        ),
        "inbound implicit-deny must still refuse an unadmitted peer"
    );
    assert_eq!(
        denied
            .metadata
            .get("mesh_authz.deny_policy")
            .map(String::as_str),
        Some("implicit-deny")
    );
    let mut admitted = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    admitted.mesh_direction = Some(MeshTrafficDirection::Inbound);
    assert!(matches!(
        plugin.authorize(&mut admitted).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn mesh_authz_stream_connect_skips_the_outbound_capture_leg_and_still_enforces_inbound() {
    // The L4 path is gated by the same shared predicate so the two legs cannot
    // drift. No stream listener that runs this chain stamps `Outbound` today —
    // captured raw-TCP egress is relayed over HBONE outside the plugin chain —
    // so this pins the contract and stops a future outbound stream listener
    // from reintroducing the implicit-deny floor on egress.
    let plugin = MeshAuthz::new(&deny_admin_sni_config(false)).expect("plugin config");

    let mut inbound = stream_context();
    inbound.mesh_direction = Some(MeshTrafficDirection::Inbound);
    inbound.sni_hostname = Some("admin.mesh.internal".to_string());
    assert!(
        matches!(
            plugin.on_stream_connect(&mut inbound).await,
            PluginResult::Reject { .. }
        ),
        "the inbound leg must still enforce the destination-side DENY"
    );

    let mut outbound = outbound_capture_stream_context();
    outbound.sni_hostname = Some("admin.mesh.internal".to_string());
    assert!(
        matches!(
            plugin.on_stream_connect(&mut outbound).await,
            PluginResult::Continue
        ),
        "an inbound DENY must not be applied to a captured outbound stream"
    );
    assert!(
        outbound.metadata.is_none(),
        "the skipped leg is gated before the metadata clone and allocates nothing"
    );
}

#[tokio::test]
async fn mesh_authz_node_waypoint_stream_still_enforces_on_its_source_side_leg() {
    // The L4 half of the NodeWaypoint carve-out, alongside
    // `mesh_authz_node_waypoint_source_side_hbone_still_requires_source_scope`
    // on the HTTP path: one listener serves every enrolled pod, so an
    // `Outbound` stamp there must not stand the authorizer down.
    let plugin = MeshAuthz::new(&deny_admin_sni_config(true)).expect("plugin config");

    let mut outbound = outbound_capture_stream_context();
    outbound.sni_hostname = Some("admin.mesh.internal".to_string());
    assert!(
        matches!(
            plugin.on_stream_connect(&mut outbound).await,
            PluginResult::Reject { .. }
        ),
        "per_pod_policy_scoping is exempt from the outbound-capture gate"
    );
}

// ---------------------------------------------------------------------------
// Issue #4525: the four `src/plugins/mesh/` plugin roots are closed key sets.
// ---------------------------------------------------------------------------

#[test]
fn mesh_authz_rejects_a_misspelled_policy_key_instead_of_allowing_everything() {
    // `policies` / `mesh_policy` are the natural misspellings of
    // `mesh_policies`. Before #4525 either built an instance carrying ZERO
    // policies: `saw_allow` never became true, the implicit-deny branch was
    // unreachable, and every request was ALLOWED.
    for typo in ["policies", "mesh_policy"] {
        let error = MeshAuthz::new(&json!({ typo: [allow_client_policy(PolicyAction::Allow)] }))
            .err()
            .unwrap_or_else(|| {
                panic!(
                    "mesh_authz must reject '{typo}' rather than build an allow-everything instance"
                )
            });
        assert!(error.contains("mesh_authz:"), "{error}");
        assert!(error.contains(typo), "{error}");
    }
}

#[test]
fn mesh_authz_rejects_a_misspelled_trusted_hbone_assertors_key() {
    // `trusted_hbone_assertors: []` is the baggage-rewrite LOCKDOWN; an
    // absent or misspelled key restores the built-in assertor defaults, so
    // the typo silently undoes the operator's intent.
    let error = MeshAuthz::new(&json!({ "trusted_hbone_asserters": [] }))
        .err()
        .expect("misspelled assertor key must fail construction");
    assert!(error.contains("trusted_hbone_asserters"), "{error}");
}

#[test]
fn mesh_authz_accepts_every_allowlisted_key() {
    use ferrum_edge::plugins::mesh::authz::MESH_AUTHZ_CONFIG_KEYS;

    // A config exercising every allowlisted key at once: an over-narrow
    // allowlist fails here rather than failing mesh slice apply in production.
    let config = json!({
        "mesh_slice": MeshSlice::default(),
        "mesh_policies": [],
        "namespace": "default",
        "labels": { "app": "reviews" },
        "per_pod_policy_scoping": false,
        "ambient_udp_source_scoping": false,
        "local_trust_domain": "cluster.local",
        "trust_domain_aliases": ["old.cluster.local"],
        "trusted_hbone_assertors": [],
        "cluster_domain": "cluster.local",
        "cluster_domains": ["cluster.local"],
        "node_waypoint_route_upstreams": [],
        "node_waypoint_route_branches": [],
        "node_waypoint_route_destination_workloads": [],
        "node_waypoint_route_destination_policies": [],
    });
    let configured: std::collections::BTreeSet<&str> = config
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let allowed: std::collections::BTreeSet<&str> =
        MESH_AUTHZ_CONFIG_KEYS.iter().copied().collect();
    assert_eq!(
        configured, allowed,
        "this test must exercise the whole mesh_authz allowlist"
    );
    assert!(MeshAuthz::new(&config).is_ok());
}

#[test]
fn workload_metrics_rejects_a_misspelled_trusted_hbone_assertors_key() {
    let error = WorkloadMetrics::new(&json!({ "trusted_hbone_asserters": [] }))
        .err()
        .expect("misspelled assertor key must fail construction");
    assert!(error.contains("workload_metrics:"), "{error}");
    assert!(error.contains("trusted_hbone_asserters"), "{error}");
}

#[test]
fn workload_metrics_accepts_every_allowlisted_key() {
    use ferrum_edge::plugins::mesh::workload_metrics::WORKLOAD_METRICS_CONFIG_KEYS;

    // Includes the internal injection field, the GAP-3F direction gate, and
    // the OTel exporter tuning keys that `trace_exporters_from_providers`
    // reads off this same root object — the three groups an allowlist
    // derived only from this file's `config.get` calls would miss.
    let config = json!({
        "node_id": "node-a",
        "topology": "sidecar",
        "namespace": "default",
        "workload_spiffe_id": "spiffe://cluster.local/ns/default/sa/reviews",
        "labels": { "app": "reviews" },
        "local_trust_domain": "cluster.local",
        "trust_domain_aliases": ["old.cluster.local"],
        "trusted_hbone_assertors": [],
        EFFECTIVE_MESH_AUTHZ_BAGGAGE_GATES_KEY: [{ "trusted_hbone_assertors": [] }],
        "sampling_percentage": 50.0,
        "custom_tags": { "team": "payments" },
        "custom_header_tags": { "ua": "user-agent" },
        "custom_env_tags": {},
        "safe_tag_sources": ["user-agent"],
        "metrics": {},
        "tracing_provider": serde_json::Value::Null,
        "tracing_providers": [],
        "direction_emit": { "server": true, "client": true },
        "span_reporting_disabled": false,
        "service_name": "reviews",
        "deployment_environment": "staging",
        "batch_size": 128,
        "flush_interval_ms": 1000,
        "buffer_capacity": 1024,
        "buffer_max_bytes": 1048576,
        "max_retries": 2,
        "retry_delay_ms": 250,
        "allow_plaintext": false,
    });
    let configured: std::collections::BTreeSet<&str> = config
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let allowed: std::collections::BTreeSet<&str> =
        WORKLOAD_METRICS_CONFIG_KEYS.iter().copied().collect();
    assert_eq!(
        configured, allowed,
        "this test must exercise the whole workload_metrics allowlist"
    );
    let plugin = WorkloadMetrics::new(&config);
    assert!(plugin.is_ok(), "{:?}", plugin.err());
}

#[test]
fn mesh_outbound_registry_rejects_a_misspelled_registry_key() {
    let error = create_plugin(
        "mesh_outbound_registry",
        &json!({
            "registry": ["reviews.default.svc.cluster.local"],
            "regsitry": [],
        }),
    )
    .err()
    .expect("misspelled registry key must fail construction");
    assert!(error.contains("mesh_outbound_registry:"), "{error}");
    assert!(error.contains("unknown field"), "{error}");
    assert!(error.contains("`registry`"), "{error}");
    assert!(!error.contains("regsitry"), "{error}");
}

#[test]
fn mesh_outbound_registry_accepts_every_documented_key() {
    // Mirrors the `OutboundRegistryConfig` serde fields; the injected shape
    // in `inject_mesh_outbound_registry_plugin` writes these four and leaves
    // `wildcard_match` at its `one_label` default.
    let plugin = create_plugin(
        "mesh_outbound_registry",
        &json!({
            "registry": ["reviews.default.svc.cluster.local"],
            "reject_status": 404,
            "outbound_listen_ports": [15001],
            "namespace": "default",
        }),
    );
    assert!(plugin.is_ok(), "{:?}", plugin.err());

    let reference = include_str!("../../../docs/plugins.md")
        .split_once("### `mesh_outbound_registry`")
        .unwrap()
        .1
        .split("\n### ")
        .next()
        .unwrap();
    let documented: std::collections::BTreeSet<_> = reference
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|line| line.split_once('`').map(|(key, _)| key))
        .collect();
    assert_eq!(
        documented,
        std::collections::BTreeSet::from([
            "namespace",
            "outbound_listen_ports",
            "registry",
            "reject_status",
            "wildcard_match",
        ])
    );
}

#[test]
fn mesh_outbound_registry_admission_matches_openapi() {
    let spec: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).unwrap();
    let validators = ["MeshOutboundRegistryConfig", "PluginConfig"].map(|component| {
        let schema = json!({
            "$ref": format!("#/components/schemas/{component}"),
            "components": spec["components"].clone(),
        });
        jsonschema::draft202012::options().build(&schema).unwrap()
    });
    let check = |config: serde_json::Value, admitted: bool| {
        let error =
            ferrum_edge::plugins::validate_plugin_config("mesh_outbound_registry", &config).err();
        assert_eq!(error.is_none(), admitted, "{config}: {error:?}");
        assert_eq!(validators[0].is_valid(&config), admitted, "{config}");
        let wrapped = json!({
            "plugin_name": "mesh_outbound_registry",
            "scope": "global",
            "enabled": true,
            "config": config,
        });
        assert_eq!(validators[1].is_valid(&wrapped), admitted, "{wrapped}");
        error
    };

    for (entry, admitted) in [
        ("", true),
        (" \t\n", true),
        ("\u{0085}\u{2003}", true),
        ("reviews.default.svc.cluster.local", true),
        (" Reviews.SVC... ", true),
        ("\u{0085}reviews.svc\u{2003}", true),
        ("reviews.svc:1", true),
        ("reviews.svc:65535", true),
        ("reviews.svc:0000443", true),
        ("reviews.svc:*", true),
        ("*.example.com", true),
        ("*.Example.Com.:443", true),
        ("*.example.com:*", true),
        ("127.0.0.1", true),
        ("127.0.0.1:443", true),
        ("xn--bcher-kva.example", true),
        ("::", true),
        ("::1", true),
        ("2001:0DB8:0:0:0:0:0:1", true),
        ("2001:db8::1:*", true),
        ("[2001:DB8::1]", true),
        ("[2001:db8::1]:000443", true),
        ("[2001:db8::1]:*", true),
        ("::ffff:192.0.2.1", true),
        ("[::ffff:192.0.2.1]:443", true),
        ("1:2:3:4:5:6:192.0.2.1", true),
        ("https://known.test/path", false),
        ("known.test/path", false),
        ("known.test?query", false),
        ("known.test#fragment", false),
        ("user@known.test", false),
        ("known.test:65536", false),
        ("known.test:0", false),
        ("known.test:-1", false),
        ("known.test:+443", false),
        ("known.test:http", false),
        ("known.test:", false),
        (":443", false),
        ("known.test :443", false),
        ("known. test", false),
        ("known.\t test", false),
        ("known.\u{2003}test", false),
        ("known.test\0", false),
        ("bücher.example", false),
        ("known..test", false),
        ("-known.test", false),
        ("known-.test", false),
        ("_known.test", false),
        (".", false),
        ("*", false),
        ("*.", false),
        ("*known.test", false),
        ("known.*.test", false),
        ("*.*.test", false),
        ("[not-an-ip]:443", false),
        ("[127.0.0.1]:443", false),
        ("[2001:db8::1", false),
        ("2001:db8::1]", false),
        ("[::1]extra:443", false),
        ("[::1]:65536", false),
        ("[::1]:0", false),
        ("[::1]:+443", false),
        ("[::1]:", false),
        ("[::1].", false),
        ("[::1%eth0]:443", false),
        ("1:2:3:4:5:6:7:8:9", false),
        ("1:2:3:4:5:6:7::8", false),
        ("2001:db8::1::2", false),
        ("2001:db8:::1", false),
        ("::ffff:192.0.2.256", false),
        ("::ffff:192.0.02.1", false),
        ("1:2:3:4:5:6::192.0.2.1", false),
    ] {
        let error = check(json!({"registry": ["valid.example", entry]}), admitted);
        if let Some(error) = error {
            assert!(
                error.contains("mesh_outbound_registry: `registry[1]`:"),
                "{error}"
            );
        }
    }
    // Exercise every compression position, including the IPv4-tail forms,
    // against the published authority patterns and the standard IP parser.
    for left in 0..=8 {
        for right in 0..=8 {
            let prefix = vec!["abcd"; left].join(":");
            let suffix = vec!["abcd"; right].join(":");
            let entry = format!("{prefix}::{suffix}");
            let _ = check(json!({"registry": [entry]}), left + right < 8);
            let entry = format!("[{prefix}::{suffix}]:443");
            let _ = check(json!({"registry": [entry]}), left + right < 8);
            let entry = format!("{prefix}::{}192.0.2.1", "abcd:".repeat(right));
            let _ = check(json!({"registry": [entry]}), left + right < 6);
        }
    }
    for (port, admitted) in [
        (-1, false),
        (0, false),
        (1, true),
        (65535, true),
        (65536, false),
    ] {
        let _ = check(json!({"outbound_listen_ports": [port]}), admitted);
    }
    for (status, admitted) in [
        (399, false),
        (400, true),
        (502, true),
        (599, true),
        (600, false),
    ] {
        let _ = check(json!({"reject_status": status}), admitted);
    }
    for (mode, admitted) in [
        (json!("one_label"), true),
        (json!("dns_suffix"), true),
        (json!("suffix"), false),
        (json!("DNS_SUFFIX"), false),
        (json!(1), false),
        (json!(null), false),
    ] {
        let _ = check(json!({"wildcard_match": mode}), admitted);
    }
    let _ = check(json!({}), true);
    let _ = check(json!({"registry": []}), true);
}

#[tokio::test]
async fn mesh_outbound_registry_preserves_normalized_destination_matches() {
    for (entry, authority) in [
        (" Reviews.SVC... ", "REVIEWS.svc"),
        ("reviews.svc.:0000443", "REVIEWS.SVC:443"),
        ("*.Example.Com.:0443", "API.EXAMPLE.COM:443"),
        ("reviews.svc:*", "REVIEWS.SVC:65535"),
        ("xn--bcher-kva.example", "XN--BCHER-KVA.EXAMPLE"),
        ("2001:0DB8:0:0:0:0:0:1", "[2001:db8::1]"),
        ("[2001:DB8::1]:0443", "[2001:db8:0:0:0:0:0:1]:443"),
        ("2001:db8::1:*", "[2001:DB8::1]:443"),
        ("[::ffff:192.0.2.1]:443", "[::ffff:c000:201]:443"),
    ] {
        let plugin = create_plugin("mesh_outbound_registry", &json!({"registry": [entry]}))
            .unwrap()
            .unwrap();
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        ctx.headers.insert("host".into(), authority.into());
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
    }
}

#[tokio::test]
async fn mesh_outbound_registry_empty_effective_registry_denies_destinations() {
    for config in [
        json!({}),
        json!({"registry": []}),
        json!({"registry": ["", " \t"]}),
    ] {
        let plugin = create_plugin("mesh_outbound_registry", &config)
            .unwrap()
            .unwrap();
        for host in ["known.test", "known.test:443", "[::1]:443"] {
            let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
            ctx.headers.insert("host".into(), host.into());
            assert!(matches!(
                plugin.on_request_received(&mut ctx).await,
                PluginResult::Reject {
                    status_code: 502,
                    ..
                }
            ));
        }
    }
}

#[test]
fn mesh_outbound_registry_invalid_slice_keeps_stream_and_route_miss_enforcement() {
    use ferrum_edge::modes::mesh::outbound_enforcement::{Decision, MeshOutboundEnforcement};

    let slice = MeshSlice {
        namespace: "default".into(),
        services: vec![MeshService {
            name: "invalid/service".into(),
            namespace: "default".into(),
            cluster_ips: Vec::new(),
            ports: Vec::new(),
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        ..MeshSlice::default()
    };
    let enforcement = MeshOutboundEnforcement::from_slice(
        &slice,
        "cluster.local",
        "default".into(),
        vec![15001],
        404,
    )
    .expect("an invalid registry must keep the gate installed");
    assert_eq!(
        enforcement.check_destination(15001, "known.test", 443),
        Decision::Deny
    );
    assert_eq!(
        enforcement.check_destination(15006, "known.test", 443),
        Decision::Skip
    );
    assert_eq!(
        enforcement.http_route_miss_reject_status(15001, Some("known.test"), Some(443)),
        Some(404)
    );
}

async fn mesh_outbound_registry_decision(plugin: &dyn Plugin, authority: &str) -> Result<(), u16> {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
    ctx.headers.insert("host".into(), authority.into());
    match plugin.on_request_received(&mut ctx).await {
        PluginResult::Continue => Ok(()),
        PluginResult::Reject { status_code, .. } => Err(status_code),
        other => panic!("{authority}: unexpected plugin result {other:?}"),
    }
}

#[tokio::test]
async fn mesh_outbound_registry_dns_suffix_wildcards_match_any_depth() {
    let bare = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["*.example.com"], "wildcard_match": "dns_suffix"}),
    )
    .unwrap()
    .unwrap();
    for authority in [
        "api.example.com",
        "tenant.region.example.com",
        "A.B.C.Example.Com.",
    ] {
        assert_eq!(
            mesh_outbound_registry_decision(bare.as_ref(), authority).await,
            Ok(()),
            "{authority}"
        );
    }
    for authority in [
        "example.com",
        "badexample.com",
        "a.badexample.com",
        "a.b.example.org",
        "a.b.example.com:443",
        "a..example.com",
    ] {
        assert_eq!(
            mesh_outbound_registry_decision(bare.as_ref(), authority).await,
            Err(502),
            "{authority}"
        );
    }

    let ported = create_plugin(
        "mesh_outbound_registry",
        &json!({
            "registry": ["*.example.com:443", "*.internal.example:*"],
            "wildcard_match": "dns_suffix",
        }),
    )
    .unwrap()
    .unwrap();
    for (authority, admitted) in [
        ("a.b.example.com:443", true),
        ("a.b.example.com:80", false),
        ("a.b.example.com", false),
        ("example.com:443", false),
        ("x.y.internal.example:8443", true),
        ("x.y.internal.example", false),
        ("internal.example:8443", false),
    ] {
        assert_eq!(
            mesh_outbound_registry_decision(ported.as_ref(), authority)
                .await
                .is_ok(),
            admitted,
            "{authority}"
        );
    }

    // The default (and every mesh-injected instance) keeps one-label
    // semantics, shared with Sidecar egress scope and the stream lane.
    for config in [
        json!({"registry": ["*.example.com"]}),
        json!({"registry": ["*.example.com"], "wildcard_match": "one_label"}),
    ] {
        let plugin = create_plugin("mesh_outbound_registry", &config)
            .unwrap()
            .unwrap();
        assert_eq!(
            mesh_outbound_registry_decision(plugin.as_ref(), "api.example.com").await,
            Ok(())
        );
        assert_eq!(
            mesh_outbound_registry_decision(plugin.as_ref(), "a.b.example.com").await,
            Err(502),
            "{config}"
        );
    }

    let error = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["*.example.com"], "wildcard_match": "suffix"}),
    )
    .err()
    .expect("an unknown wildcard_match value must fail construction");
    assert!(error.contains("mesh_outbound_registry:"), "{error}");
    assert!(error.contains("wildcard_match"), "{error}");
}

#[tokio::test]
async fn mesh_outbound_registry_wildcard_probe_ignores_explicit_port_suffix() {
    // A populated `host_ports` set appends `:port` to the shared scratch
    // buffer; the later wildcard probe must still see the bare host.
    for mode in ["one_label", "dns_suffix"] {
        let plugin = create_plugin(
            "mesh_outbound_registry",
            &json!({
                "registry": ["other.example.com:443", "*.example.com:443"],
                "wildcard_match": mode,
            }),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            mesh_outbound_registry_decision(plugin.as_ref(), "api.example.com:443").await,
            Ok(()),
            "{mode}"
        );
        assert_eq!(
            mesh_outbound_registry_decision(plugin.as_ref(), "other.example.com:443").await,
            Ok(()),
            "{mode}"
        );
    }
}

#[tokio::test]
async fn mesh_outbound_registry_request_ports_use_registry_grammar() {
    use ferrum_edge::_test_support::mesh_outbound_registry_split_host_header_for_test as split;

    assert_eq!(split("reviews.svc:0"), ("reviews.svc:0", None));
    assert_eq!(split("reviews.svc:+8443"), ("reviews.svc:+8443", None));
    assert_eq!(split("reviews.svc:"), ("reviews.svc:", None));
    assert_eq!(split("reviews.svc:08443"), ("reviews.svc", Some(8443)));
    assert_eq!(split("[::1]:0"), ("[::1]:0", None));
    assert_eq!(split("[::1]:+443"), ("[::1]:+443", None));
    assert_eq!(split("[::1]:0443"), ("[::1]", Some(443)));

    let any_port = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["reviews.svc:*", "[::1]:*"]}),
    )
    .unwrap()
    .unwrap();
    for authority in ["reviews.svc:0", "reviews.svc:+8443", "[::1]:0"] {
        assert_eq!(
            mesh_outbound_registry_decision(any_port.as_ref(), authority).await,
            Err(502),
            "{authority}"
        );
    }
    assert_eq!(
        mesh_outbound_registry_decision(any_port.as_ref(), "reviews.svc:8443").await,
        Ok(())
    );

    let exact = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["reviews.svc:8443"]}),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        mesh_outbound_registry_decision(exact.as_ref(), "reviews.svc:+8443").await,
        Err(502)
    );
    assert_eq!(
        mesh_outbound_registry_decision(exact.as_ref(), "reviews.svc:08443").await,
        Ok(())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn mesh_outbound_registry_logs_denied_destination() {
    let plugin = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["known.test"]}),
    )
    .unwrap()
    .unwrap();
    const LINE: &str = "Mesh REGISTRY_ONLY: rejecting HTTP egress to unadmitted destination";
    // The limiter is process-wide; a parallel test's denial can claim the
    // window between the reset and this denial, so retry a bounded number of
    // times rather than racing once.
    let mut logged = String::new();
    for _ in 0..50 {
        let (logs, guard) = super::plugin_utils::capture_logs();
        ferrum_edge::_test_support::mesh_outbound_registry_reset_http_deny_warn_for_test();
        let mut ctx = RequestContext::new("192.0.2.10".into(), "GET".into(), "/".into());
        ctx.frontend_listen_port = Some(15001);
        ctx.headers
            .insert("host".into(), "Missing-Entry.Example:8443".into());
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Reject {
                status_code: 502,
                ..
            }
        ));
        drop(guard);
        logged = logs.contents();
        if logged.contains(LINE) {
            break;
        }
    }
    assert!(logged.contains(LINE), "the denial must be logged: {logged}");
    for field in [
        r#"host="Missing-Entry.Example""#,
        "port=Some(8443)",
        "listen_port=Some(15001)",
        "client=192.0.2.10",
        r#"source="plugin""#,
    ] {
        assert!(logged.contains(field), "expected {field} in: {logged}");
    }
}

#[tokio::test]
async fn mesh_outbound_registry_dns_suffix_bounds_overlong_authorities() {
    let plugin = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": ["*.allowed.example"], "wildcard_match": "dns_suffix"}),
    )
    .unwrap()
    .unwrap();

    // A many-label authority far beyond the DNS name limit is not a DNS name:
    // it must be refused without walking every label, even though it ends in
    // a registered suffix.
    let overlong = format!("{}allowed.example", "a.".repeat(8_000));
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), &overlong).await,
        Err(502)
    );
    let overlong_miss = format!("{}other.test", "a.".repeat(8_000));
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), &overlong_miss).await,
        Err(502)
    );
    // Multi-label names straddling the 253-byte DNS name limit.
    let at_limit = format!("{}allowed.example", "a.".repeat(119));
    assert_eq!(at_limit.len(), 253);
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), &at_limit).await,
        Ok(())
    );
    let just_over = format!("b{at_limit}");
    assert_eq!(just_over.len(), 254);
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), &just_over).await,
        Err(502)
    );
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), "tenant.region.allowed.example").await,
        Ok(())
    );
    assert_eq!(
        mesh_outbound_registry_decision(plugin.as_ref(), "x.y.z.allowed.example.:443").await,
        Err(502),
        "bare wildcard entries still require a port-less authority"
    );
}

#[test]
fn mesh_outbound_registry_port_zero_never_matches_split_authorities() {
    use ferrum_edge::modes::mesh::outbound_enforcement::{Decision, MeshOutboundEnforcement};
    use ferrum_edge::plugins::mesh::outbound_registry::OutboundRegistry;

    let namespace = "pr6859-port-zero";
    for mode in ["one_label", "dns_suffix"] {
        let registry = OutboundRegistry::new(&json!({
            "registry": ["reviews.svc:*", "[::1]:*", "*.example.com:*"],
            "wildcard_match": mode,
        }))
        .unwrap();
        let enforcement = MeshOutboundEnforcement::from_registry_with_reject_status(
            namespace,
            vec![15001],
            registry,
            404,
        );
        // The route-miss gate receives an authority the proxy already split,
        // so port 0 must be refused by the shared lookup itself.
        for host in ["reviews.svc", "[::1]", "api.example.com"] {
            assert_eq!(
                enforcement.http_route_miss_reject_status(15001, Some(host), Some(0)),
                Some(404),
                "{mode}: {host}:0"
            );
            assert_eq!(
                enforcement.http_route_miss_reject_status(15001, Some(host), Some(8443)),
                None,
                "{mode}: {host}:8443"
            );
            assert_eq!(
                enforcement.check_destination(15001, host, 0),
                Decision::Deny,
                "{mode}: {host}:0"
            );
        }
    }
    let rendered = ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
    assert!(
        rendered.contains(&format!(
            "ferrum_mesh_outbound_registry_decisions_total{{mesh_namespace=\"{namespace}\",host=\"<denied>\",decision=\"deny\""
        )),
        "route-miss port-0 denials must be counted"
    );
}

#[test]
fn mesh_outbound_registry_deny_warning_fields_and_rate_limit() {
    use ferrum_edge::_test_support::{
        atomic_log_rate_limiter_with_window_for_test,
        mesh_outbound_registry_warn_http_deny_with_for_test as warn_deny,
    };

    // A caller-owned limiter and clock: no other test can claim this window.
    let limiter = atomic_log_rate_limiter_with_window_for_test(1_000);
    let (logs, guard) = super::plugin_utils::capture_logs();
    warn_deny(
        &limiter,
        10,
        Some("Evil\nforged=1.example"),
        Some(8443),
        Some(15001),
        "192.0.2.10",
    );
    warn_deny(
        &limiter,
        500,
        Some("suppressed.example"),
        None,
        None,
        "192.0.2.11",
    );
    warn_deny(&limiter, 1_010, None, None, Some(15001), "192.0.2.12");
    let long_host = "h".repeat(4_096);
    warn_deny(
        &limiter,
        2_010,
        Some(long_host.as_str()),
        None,
        None,
        "192.0.2.13",
    );
    drop(guard);
    let logs = logs.contents();

    let lines: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("rejecting HTTP egress to unadmitted destination"))
        .collect();
    assert_eq!(lines.len(), 3, "{logs}");
    for field in [
        r#"host="<redacted scalar>""#,
        "port=Some(8443)",
        "listen_port=Some(15001)",
        "client=192.0.2.10",
        r#"source="plugin""#,
        "suppressed_since_last=0",
    ] {
        assert!(
            lines[0].contains(field),
            "expected {field} in: {}",
            lines[0]
        );
    }
    assert!(!logs.contains("suppressed.example"), "{logs}");
    assert!(!logs.contains("forged"), "{logs}");
    assert!(lines[1].contains(r#"host="<missing>""#), "{}", lines[1]);
    assert!(lines[1].contains("suppressed_since_last=1"), "{}", lines[1]);
    assert!(
        lines[2].contains(&format!("host=\"{}\"", "h".repeat(256))),
        "{}",
        lines[2]
    );
    assert!(!lines[2].contains(&"h".repeat(257)), "{}", lines[2]);
}

#[test]
fn mesh_outbound_registry_deny_warning_withholds_non_authority_hosts() {
    use ferrum_edge::_test_support::{
        atomic_log_rate_limiter_with_window_for_test,
        mesh_outbound_registry_warn_http_deny_with_for_test as warn_deny,
    };

    // A zero-length window admits every line so each host is observed.
    let limiter = atomic_log_rate_limiter_with_window_for_test(0);
    let (logs, guard) = super::plugin_utils::capture_logs();
    for host in [
        "client:launchsecret@api.example.com",
        "https://client:launchsecret@api.example.com/path",
        "api.example.com:0",
        "api%2eexample.com",
        "[::1]launchsecret",
        "Bücher.example",
    ] {
        warn_deny(&limiter, 10, Some(host), None, None, "192.0.2.10");
    }
    for host in ["Api.Example.com", "[2001:DB8::1]", "svc_internal.local"] {
        warn_deny(&limiter, 10, Some(host), None, None, "192.0.2.10");
    }
    drop(guard);
    let logs = logs.contents();

    let lines: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("rejecting HTTP egress to unadmitted destination"))
        .collect();
    assert_eq!(lines.len(), 9, "{logs}");
    for line in &lines[..6] {
        assert!(line.contains(r#"host="<redacted scalar>""#), "{line}");
    }
    for withheld in ["launchsecret", "https://", "%2e", ":0", "Bücher"] {
        assert!(!logs.contains(withheld), "{withheld} leaked into: {logs}");
    }
    for echoed in [
        r#"host="Api.Example.com""#,
        r#"host="[2001:DB8::1]""#,
        r#"host="svc_internal.local""#,
    ] {
        assert!(logs.contains(echoed), "expected {echoed} in: {logs}");
    }
}

#[test]
fn mesh_known_destinations_drop_entries_outside_registry_grammar() {
    use ferrum_edge::modes::mesh::config::ServiceEntry;
    use ferrum_edge::modes::mesh::outbound_enforcement::{Decision, MeshOutboundEnforcement};

    let service_entry: ServiceEntry = serde_json::from_value(json!({
        "name": "bad-hosts",
        "namespace": "default",
        "hosts": ["*", "foo.*.example.com", "my_service.internal", "api.example.com"],
    }))
    .unwrap();
    let zero_port_entry: ServiceEntry = serde_json::from_value(json!({
        "name": "bad-port",
        "namespace": "default",
        "hosts": ["port0.example"],
        "ports": [{"port": 0}],
    }))
    .unwrap();
    // A pasted URL with userinfo credentials and a hostile resource identity:
    // neither the credential nor the raw rejected value may reach the log.
    let credential_entry: ServiceEntry = serde_json::from_value(json!({
        "name": "partner:launchsecret",
        "namespace": "default",
        "hosts": ["https://client:launchsecret@api.example.com"],
    }))
    .unwrap();
    let slice = MeshSlice {
        namespace: "default".into(),
        services: vec![MeshService {
            name: "reviews".into(),
            namespace: "default".into(),
            cluster_ips: Vec::new(),
            ports: Vec::new(),
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }],
        service_entries: vec![service_entry, zero_port_entry, credential_entry],
        ..MeshSlice::default()
    };

    let (logs, guard) = super::plugin_utils::capture_logs();
    let entries = slice.build_known_destinations("cluster.local");
    drop(guard);
    let logs = logs.contents();

    for kept in [
        "reviews",
        "reviews.default.svc.cluster.local:*",
        "api.example.com",
        "api.example.com:*",
        "port0.example",
    ] {
        assert!(
            entries.iter().any(|entry| entry == kept),
            "{kept}: {entries:?}"
        );
    }
    for dropped in [
        "*",
        "foo.*.example.com",
        "my_service.internal",
        "port0.example:",
    ] {
        assert!(
            !entries.iter().any(|entry| entry.starts_with(dropped)),
            "{dropped}: {entries:?}"
        );
    }
    for field in [
        "skipping destination outside the outbound registry grammar",
        r#"resource_kind="ServiceEntry""#,
        "resource=service_entries[0].hosts[0]",
        "resource_namespace=default",
        "resource_name=bad-hosts",
        "resource=service_entries[1].hosts[0]",
        "resource_name=bad-port",
        "resource=service_entries[2].hosts[0]",
        "resource_name=<redacted scalar>",
        "expected an ASCII hostname",
    ] {
        assert!(logs.contains(field), "expected {field} in: {logs}");
    }
    // The rejected values themselves are never echoed.
    for withheld in [
        "launchsecret",
        "https://",
        "client:",
        "foo.*.example.com",
        "port0.example",
        r#"entry="#,
    ] {
        assert!(!logs.contains(withheld), "{withheld} leaked into: {logs}");
    }
    // One warning per resource per build: the three bad hosts of
    // `bad-hosts` report its first offending member once.
    let warnings = |name: &str| {
        let resource = format!("resource_name={name} ");
        logs.lines()
            .filter(|line| {
                line.contains("skipping destination outside the outbound registry grammar")
                    && line.contains(&resource)
            })
            .count()
    };
    assert_eq!(warnings("bad-hosts"), 1, "{logs}");
    assert_eq!(warnings("bad-port"), 1, "{logs}");
    assert_eq!(warnings("<redacted scalar>"), 1, "{logs}");
    assert!(!logs.contains("my_service.internal"), "{logs}");

    // The HTTP lane builds exactly this registry; it must construct instead
    // of rejecting the whole mesh config.
    let plugin = create_plugin(
        "mesh_outbound_registry",
        &json!({"registry": entries, "outbound_listen_ports": [15001]}),
    );
    assert!(plugin.is_ok(), "{:?}", plugin.err());

    // The stream lane narrows identically instead of degrading to deny-all.
    let enforcement = MeshOutboundEnforcement::from_slice(
        &slice,
        "cluster.local",
        "default".into(),
        vec![15001],
        502,
    )
    .expect("enforcement installed");
    assert_eq!(
        enforcement.check_destination(15001, "api.example.com", 443),
        Decision::Admit
    );
    assert_eq!(
        enforcement.check_destination(15001, "reviews.default.svc.cluster.local", 9080),
        Decision::Admit
    );
    assert_eq!(
        enforcement.check_destination(15001, "my_service.internal", 443),
        Decision::Deny
    );
}

#[test]
fn mesh_bpf_metrics_rejects_a_misspelled_prefix_key() {
    let error = create_plugin("__mesh_bpf_metrics", &json!({ "prefx": "x" }))
        .err()
        .expect("misspelled prefix key must fail construction");
    assert!(error.contains("__mesh_bpf_metrics:"), "{error}");
    assert!(error.contains("prefx"), "{error}");
}

#[test]
fn mesh_bpf_metrics_accepts_its_documented_key() {
    let plugin = create_plugin(
        "__mesh_bpf_metrics",
        &json!({ "prefix": "ferrum_mesh_bpf" }),
    );
    assert!(plugin.is_ok(), "{:?}", plugin.err());
}

#[tokio::test]
async fn mesh_host_port_policy_uses_one_decimal_identity() {
    for hostname in ["svc", "[2001:db8::1]"] {
        for pattern_port in ["8080", "08080", "0008080", "*"] {
            for negative in [false, true] {
                let field = if negative { "not_hosts" } else { "hosts" };
                let plugin = MeshAuthz::new(&json!({"mesh_policies": [{
                    "name": "host-port", "namespace": "default",
                    "scope": {"kind": "mesh_wide"},
                    "rules": [{"action": "deny", "to": [{
                        (field): [format!("{hostname}:{pattern_port}")]
                    }]}]
                }]}))
                .unwrap();
                for request_port in ["8080", "08080", "0008080", "8081"] {
                    let mut ctx = RequestContext::new(
                        "127.0.0.1".to_string(),
                        "GET".to_string(),
                        "/".to_string(),
                    );
                    ctx.headers
                        .insert("host".into(), format!("{hostname}:{request_port}"));
                    let result = plugin.authorize(&mut ctx).await;
                    let matched = request_port != "8081" || pattern_port == "*";
                    let denied = if negative { !matched } else { matched };
                    assert_eq!(
                        matches!(
                            result,
                            PluginResult::Reject {
                                status_code: 403,
                                ..
                            }
                        ),
                        denied,
                        "{hostname}:{pattern_port} vs {request_port}, negative={negative}: {result:?}"
                    );
                }
            }
        }
    }
}

// ── Strict configuration admission (advisory GHSA-9x95-2xx8-xr37) ──────────
//
// Every case here is a MISSPELLING or a wrong-typed value that used to be
// silently discarded. In an authorization grammar a discarded member is a
// discarded RESTRICTION, so each of these widened the effective policy with no
// diagnostic anywhere. They fail construction now, which fails the whole plugin
// generation and keeps the previous valid one serving.

#[test]
fn mesh_authz_rejects_a_non_object_config_root() {
    for root in [json!(7), json!("mesh_policies"), json!([]), json!(true)] {
        let err = match MeshAuthz::new(&root) {
            Ok(_) => panic!("a non-object mesh_authz config root must fail closed: {root}"),
            Err(err) => err,
        };
        assert!(
            err.contains("must be a JSON object"),
            "error should name the root shape: {err}"
        );
    }
}

#[test]
fn mesh_authz_accepts_an_absent_config_as_a_policy_free_instance() {
    // `PluginConfig.config` is `#[serde(default)]`, so an omitted `config:`
    // block arrives as `null` for every plugin. That is absence, not a
    // malformed policy document, and must keep working.
    MeshAuthz::new(&json!(null)).expect("an absent config builds a policy-free instance");
    MeshAuthz::new(&json!({})).expect("an explicit empty config is a supported scaffold");
}

#[test]
fn mesh_authz_rejects_wrong_typed_scoping_flags() {
    for key in ["per_pod_policy_scoping", "ambient_udp_source_scoping"] {
        for value in [json!("true"), json!(1), json!({}), json!([])] {
            let config = json!({ (key): value.clone() });
            let err = match MeshAuthz::new(&config) {
                Ok(_) => panic!("{key} = {value} must fail closed, not read as false"),
                Err(err) => err,
            };
            assert!(err.contains(key), "error should name the field: {err}");
            assert!(
                err.contains("must be a boolean"),
                "error should name the expected type: {err}"
            );
        }
        // Absent and explicit null both mean "not supplied", matching how the
        // alias / assertor lists treat null.
        MeshAuthz::new(&json!({ (key): serde_json::Value::Null }))
            .unwrap_or_else(|e| panic!("explicit null {key} is absence, not an error: {e}"));
    }
}

#[test]
fn mesh_authz_rejects_unknown_members_at_every_policy_nesting_level() {
    let base = json!({
        "name": "deny-admin",
        "namespace": "default",
        "scope": {"kind": "mesh_wide"},
        "rules": [{"action": "deny", "to": [{"paths": ["/admin/*"]}]}]
    });
    let mut cases: Vec<(&str, serde_json::Value)> = Vec::new();

    let mut policy_typo = base.clone();
    policy_typo["ruless"] = json!([]);
    cases.push(("ruless", policy_typo));

    let mut rule_typo = base.clone();
    rule_typo["rules"][0]["not_path"] = json!(["/public/*"]);
    cases.push(("not_path", rule_typo));

    let mut match_typo = base.clone();
    match_typo["rules"][0]["to"][0]["not_hostz"] = json!(["admin.example.com"]);
    cases.push(("not_hostz", match_typo));

    let mut principal_typo = base.clone();
    principal_typo["rules"][0]["from"] = json!([{"spiffe_id_patern": "spiffe://cluster.local/*"}]);
    cases.push(("spiffe_id_patern", principal_typo));

    let mut negation_typo = base.clone();
    negation_typo["rules"][0]["source_negation"] = json!({"not_ip_block": ["10.0.0.0/8"]});
    cases.push(("not_ip_block", negation_typo));

    let mut condition_typo = base.clone();
    condition_typo["rules"][0]["when"] = json!([{"key": "connection.sni", "valuez": ["admin"]}]);
    cases.push(("valuez", condition_typo));

    let mut selector_typo = base.clone();
    selector_typo["scope"] = json!({"kind": "workload_selector", "selector": {"labelz": {}}});
    cases.push(("labelz", selector_typo));

    for (misspelling, policy) in cases {
        let err = match MeshAuthz::new(&json!({ "mesh_policies": [policy] })) {
            Ok(_) => panic!("misspelled '{misspelling}' must fail closed, not drop a restriction"),
            Err(err) => err,
        };
        assert!(
            err.contains("unknown field"),
            "error should classify the unknown member: {err}"
        );
        assert!(err.contains("`mesh_policies`"), "{err}");
        assert!(!err.contains(&format!("`{misspelling}`")), "{err}");
    }
}

#[test]
fn mesh_authz_requires_an_explicit_rule_action() {
    // Without this, `action` fell back to its `Allow` default, so a rule whose
    // action key was misspelled (or simply forgotten) became a GRANT.
    let err = match MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "deny-admin",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{"to": [{"paths": ["/admin/*"]}]}]
        }]
    })) {
        Ok(_) => panic!("a rule with no action must fail closed, not default to allow"),
        Err(err) => err,
    };
    assert!(err.contains("action"), "error should name the field: {err}");
}

#[test]
fn mesh_authz_keeps_omitted_optional_matchers_and_empty_scaffolds() {
    // Strictness must not turn documented omissions into errors: an omitted
    // `to` still means "any request", and an explicitly empty rule list is a
    // valid scaffold.
    MeshAuthz::new(&json!({
        "mesh_policies": [{
            "name": "deny-everything",
            "namespace": "default",
            "scope": {"kind": "mesh_wide"},
            "rules": [{"action": "deny"}]
        }]
    }))
    .expect("a rule carrying only its action is valid");

    MeshAuthz::new(&json!({
        "namespace": "default",
        "mesh_policies": [{
            "name": "scaffold",
            "namespace": "default",
            "scope": {"kind": "namespace", "namespace": "default"}
        }]
    }))
    .expect("a policy with no rules is a valid scaffold");
}

#[test]
fn mesh_authz_rejects_a_mesh_slice_carrying_a_misspelled_policy_member() {
    // The slice path deserializes the same closed grammar, so an injected or
    // control-plane-supplied slice cannot smuggle a dropped restriction past
    // the admission the direct config enforces.
    let err = match MeshAuthz::new(&json!({
        "mesh_slice": {
            "node_id": "node-a",
            "namespace": "default",
            "version": "test",
            "mesh_policies": [{
                "name": "deny-admin",
                "namespace": "default",
                "scope": {"kind": "mesh_wide"},
                "rules": [{"action": "deny", "to": [{"not_path": ["/public/*"]}]}]
            }]
        }
    })) {
        Ok(_) => panic!("a misspelled matcher inside a mesh_slice must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.contains("mesh_policies[0].rules[0].to[0]"),
        "error should retain the trusted matcher path: {err}"
    );
    assert!(err.contains("unknown field"), "{err}");
    assert!(!err.contains("`not_path`"), "{err}");
}

fn assert_rendered_mesh_diagnostic(error: String, expected: &[&str], withheld: &[&str]) {
    let rendered = ferrum_edge::startup::render_startup_error(
        anyhow::Error::msg(error).context("mesh plugin configuration rejected"),
        &[],
    );
    assert!(
        rendered.contains("mesh plugin configuration rejected"),
        "{rendered}"
    );
    for fragment in expected {
        assert!(
            rendered.contains(fragment),
            "missing {fragment:?}: {rendered}"
        );
    }
    for fragment in withheld {
        assert!(
            !rendered.contains(fragment),
            "disclosed {fragment:?}: {rendered}"
        );
    }
}

#[test]
fn mesh_authz_rendered_scope_diagnostics_withhold_policy_and_selector_content() {
    let hostile = "'MESH_DIAG_SECRET\"\\`\n";
    let namespace_policy = policy_with_scope(
        hostile,
        PolicyScope::Namespace {
            namespace: hostile.into(),
        },
        PolicyAction::Deny,
    );
    let selector_policy = policy_with_scope(
        hostile,
        PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([(hostile.into(), hostile.into())]),
                namespace: None,
            },
        },
        PolicyAction::Deny,
    );
    for (config, field, reason) in [
        (
            json!({"mesh_policies": [namespace_policy]}),
            "`mesh_slice.namespace`",
            "no proxy namespace",
        ),
        (
            json!({"mesh_policies": [selector_policy.clone()]}),
            "`labels`",
            "no proxy labels",
        ),
        (
            json!({"mesh_slice": {
                "node_id": "test-node",
                "version": "test",
                "namespace": "default",
                "labels_ambiguous": true,
                "mesh_policies": [selector_policy.clone()]
            }}),
            "`mesh_slice.labels`",
            "no proxy labels",
        ),
        (
            json!({"mesh_slice": {
                "node_id": "test-node",
                "version": "test",
                "namespace": "default",
                "labels_ambiguous": true,
                "labels": {"another": hostile},
                "mesh_policies": [selector_policy]
            }}),
            "`mesh_slice.labels`",
            "partial label intersection",
        ),
    ] {
        let error = MeshAuthz::new(&config)
            .err()
            .expect("scope must still be rejected");
        assert_rendered_mesh_diagnostic(
            error,
            &["mesh_authz", field, reason, "<redacted scalar>"],
            &["MESH_DIAG_SECRET"],
        );
    }
}

#[test]
fn mesh_authz_rendered_condition_diagnostics_keep_indexes_and_reason() {
    for (key, values, field, reason) in [
        (
            "'MESH_DIAG_KEY\"\\`",
            vec!["MESH_DIAG_VALUE"],
            "key",
            "unsupported",
        ),
        (
            "destination.port",
            vec!["'MESH_DIAG_VALUE\"\\`"],
            "values[0]",
            "numeric port",
        ),
    ] {
        let mut policy = allow_client_policy(PolicyAction::Deny);
        policy.name = "'MESH_DIAG_POLICY\"\\`".into();
        policy.namespace = "'MESH_DIAG_NAMESPACE\"\\`".into();
        policy.rules[0].when.push(ConditionMatch {
            key: key.into(),
            values: values.into_iter().map(str::to_string).collect(),
            not_values: Vec::new(),
        });
        let error = MeshAuthz::new(&json!({"mesh_policies": [policy]}))
            .err()
            .expect("condition must still be rejected");
        assert_rendered_mesh_diagnostic(
            error,
            &["`rules[0].when[0]`", field, reason],
            &["MESH_DIAG_"],
        );
    }
}

#[test]
fn mesh_shared_trust_diagnostics_withhold_values_and_preserve_fields() {
    let hostile = "'MESH_DIAG_SECRET\"\\`";
    let cases = [
        (
            json!({"trust_domain_aliases": [hostile]}),
            "trust_domain_aliases[0]",
            "valid trust domain",
        ),
        (
            json!({"trust_domain_aliases": [8675309]}),
            "trust_domain_aliases[0]",
            "string",
        ),
        (
            json!({"local_trust_domain": hostile}),
            "local_trust_domain",
            "valid trust domain",
        ),
        (
            json!({"local_trust_domain": 8675309}),
            "local_trust_domain",
            "string",
        ),
        (
            json!({"trusted_hbone_assertors": ["'MESH_DIAG_SECRET://bad"]}),
            "trusted_hbone_assertors[0]",
            "not a `spiffe://`",
        ),
        (
            json!({"trusted_hbone_assertors": ["spiffe://bad?MESH_DIAG_SECRET"]}),
            "trusted_hbone_assertors[0]",
            "invalid SPIFFE id",
        ),
        (
            json!({"trusted_hbone_assertors": [{"assertor": hostile, "scope": hostile}]}),
            "trusted_hbone_assertors[0]",
            "unknown `scope`",
        ),
        (
            json!({"trusted_hbone_assertors": [{"assertor": hostile, "scope": "mesh_wide"}]}),
            "trusted_hbone_assertors[0]",
            "requires an exact `spiffe://`",
        ),
        (
            json!({"trusted_hbone_assertors": [{"assertor": hostile, "asserts": [hostile]}]}),
            "asserts[0]",
            "valid SPIFFE id",
        ),
        (
            json!({"trusted_hbone_assertors": [{"assertor": hostile, "scope": true}]}),
            "`scope`",
            "must be a string",
        ),
    ];
    for (config, field, reason) in cases {
        let authz_error = MeshAuthz::new(&config)
            .err()
            .expect("invalid authz trust config");
        let metrics_error = WorkloadMetrics::new(&config)
            .err()
            .expect("invalid telemetry trust config");
        for error in [authz_error, metrics_error] {
            assert_rendered_mesh_diagnostic(
                error,
                &[field, reason],
                &["MESH_DIAG_SECRET", "8675309", "true"],
            );
        }
    }
}

#[test]
fn mesh_authz_rendered_label_type_errors_withhold_document_keys_and_scalars() {
    for value in [json!(8675309), json!(true), json!(["MESH_DIAG_VALUE"])] {
        let error = MeshAuthz::new(&json!({
            "labels": {"'MESH_DIAG_KEY\"\\`": value}
        }))
        .err()
        .expect("non-string label must still be rejected");
        assert_rendered_mesh_diagnostic(
            error,
            &["`labels`", "expected an object with string values"],
            &["MESH_DIAG_", "8675309", "true"],
        );
    }
}

#[test]
fn mesh_telemetry_rendered_scalar_and_tag_errors_preserve_schema_context() {
    let cases = [
        (
            json!({"sampling_percentage": 8675309}),
            "`sampling_percentage`",
            "between 0.0 and 100.0",
        ),
        (
            json!({"sampling_percentage": true}),
            "`sampling_percentage`",
            "must be a number",
        ),
        (
            json!({"workload_spiffe_id": "'MESH_DIAG_SECRET\"\\`"}),
            "`workload_spiffe_id`",
            "valid SPIFFE id",
        ),
        (
            json!({"custom_tags": {"'MESH_DIAG_KEY\"\\`": "MESH_DIAG_VALUE"}}),
            "custom tag name",
            "invalid",
        ),
        (
            json!({"custom_header_tags": {"region": "'MESH_DIAG_SECRET\"\\`"}}),
            "custom tag",
            "invalid header name",
        ),
        (
            json!({"tracing_providers": [{"kind": "'MESH_DIAG_SECRET\"\\`", "config": {}}]}),
            "`tracing_providers`",
            "unknown variant",
        ),
        (
            json!({"tracing_providers": [{"kind": "zipkin", "config": {"url": 8675309}}]}),
            "`tracing_providers`",
            "expected a string",
        ),
        (
            json!({"tracing_provider": {"kind": "zipkin", "config": {"url": true}}}),
            "`tracing_provider`",
            "expected a string",
        ),
        (
            json!({"tracing_provider": {
                "kind": "zipkin",
                "config": {"url": "'MESH_DIAG_SECRET://bad"}
            }}),
            "`tracing_provider.config` (provider index 0)",
            "`endpoint` must be a valid URL",
        ),
    ];
    for (config, field, reason) in cases {
        let error = WorkloadMetrics::new(&config)
            .err()
            .expect("invalid telemetry config");
        assert_rendered_mesh_diagnostic(
            error,
            &[field, reason],
            &["MESH_DIAG_", "8675309", "true"],
        );
    }
}

#[test]
fn typed_mesh_adapters_withhold_document_keys_and_keep_schema_context() {
    use ferrum_edge::plugins::mesh::outbound_registry::OutboundRegistry;
    use ferrum_edge::plugins::mesh_route_dispatch::MeshRouteDispatch;

    for key in [
        "UNREGISTERED_KEY_5594",
        "'UNREGISTERED_KEY_5594",
        "\"UNREGISTERED_KEY_5594\\\n",
        "`UNREGISTERED_KEY_5594`, expected `injected_schema`",
    ] {
        let config = json!({key: true});
        for (caller, result) in [
            (
                "mesh_route_dispatch",
                MeshRouteDispatch::new(&config).map(|_| ()),
            ),
            (
                "mesh_outbound_registry",
                OutboundRegistry::new(&config).map(|_| ()),
            ),
        ] {
            assert_rendered_mesh_diagnostic(
                result.expect_err("unknown root key must still reject"),
                &[caller, "config", "unknown field"],
                &["UNREGISTERED_KEY_5594", "injected_schema", "true"],
            );
        }

        let mut slice = serde_json::to_value(MeshSlice::default()).unwrap();
        slice["labels"] = json!({key: true});
        assert_rendered_mesh_diagnostic(
            MeshAuthz::new(&json!({"mesh_slice": slice})).err().unwrap(),
            &[
                "mesh_authz",
                "`mesh_slice`",
                "labels[<redacted key>]",
                "expected a string",
            ],
            &["UNREGISTERED_KEY_5594", "injected_schema", "true"],
        );
    }

    // A document key with the spelling of a real schema field is still opaque
    // below a map. Do not promote it with a global field-name allowlist.
    let mut slice = serde_json::to_value(MeshSlice::default()).unwrap();
    slice["labels"] = json!({"namespace": true});
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&json!({"mesh_slice": slice})).err().unwrap(),
        &["labels[<redacted key>]", "expected a string"],
        &["labels.namespace", "true"],
    );

    assert_rendered_mesh_diagnostic(
        MeshRouteDispatch::new(&json!({"rules": [
            {"match": {"methods": ["GET"]}, "destination": {"upstream_id": "first"}},
            {"timeout_ms": true}
        ]}))
        .unwrap_err(),
        &["rules[1].timeout_ms", "invalid type", "expected u64"],
        &["true"],
    );
    assert_rendered_mesh_diagnostic(
        OutboundRegistry::new(&json!({"registry": ["first.example", true]})).unwrap_err(),
        &["registry[1]", "expected a string"],
        &["first.example", "true"],
    );
    assert_rendered_mesh_diagnostic(
        WorkloadMetrics::new(&json!({"tracing_providers": [
            {"kind": "zipkin", "config": {"url": "https://collector.example/spans"}},
            {"kind": "datadog", "config": {"agent_url": true}}
        ]}))
        .err()
        .unwrap(),
        &["`tracing_providers`", "[1].config", "expected a string"],
        &["collector.example", "true"],
    );
}

#[test]
fn typed_mesh_maps_keep_trusted_fields_after_withheld_keys() {
    let mut slice = serde_json::to_value(MeshSlice::default()).unwrap();
    slice["destination_rules"] = json!([{
        "name": "name-marker-5594", "namespace": "default", "host": "host-marker-5594",
        "port_level_settings": {"8080": {"connect_timeout_ms": true}}
    }]);
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&json!({"mesh_slice": slice})).err().unwrap(),
        &[
            "destination_rules[0].port_level_settings[<redacted key>].connect_timeout_ms",
            "expected u64",
        ],
        &["8080", "name-marker-5594", "host-marker-5594", "true"],
    );

    let mut slice = serde_json::to_value(MeshSlice::default()).unwrap();
    slice["telemetry_resources"] = json!([{
        "name": "telemetry-marker-5594", "namespace": "default", "scope": {"kind": "mesh_wide"},
        "config": {"tracing": {"custom_tags": {"'MAP_KEY_5594`\"\\\n": true}}}
    }]);
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&json!({"mesh_slice": slice})).err().unwrap(),
        &[
            "telemetry_resources[0].config.tracing.custom_tags[<redacted key>]",
            "expected a string",
        ],
        &["MAP_KEY_5594", "telemetry-marker-5594", "true"],
    );
}

/// Every serde field of a typed mesh adapter is in its scoped diagnostics
/// table (issue #7146): a type error under `MeshService.allow_path_parameters`
/// or `RequestMatch.headers` / `port_patterns` names its schema path instead
/// of a redacted key, and an unknown `to` key lists them as expected fields.
#[test]
fn typed_mesh_diagnostics_name_service_and_request_match_fields() {
    let mut slice = serde_json::to_value(MeshSlice::default()).unwrap();
    slice["services"] = json!([{
        "name": "service-marker-7146", "namespace": "default",
        "allow_path_parameters": "yes-marker-7146"
    }]);
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&json!({"mesh_slice": slice})).err().unwrap(),
        &["services[0].allow_path_parameters", "expected a boolean"],
        &["<redacted key>", "yes-marker-7146", "service-marker-7146"],
    );

    let policy_with_to = |to: serde_json::Value| {
        let mut policy = serde_json::to_value(allow_client_policy(PolicyAction::Allow)).unwrap();
        policy["rules"][0]["to"] = json!([to]);
        json!({"mesh_policies": [policy]})
    };
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&policy_with_to(json!({"port_patterns": true})))
            .err()
            .unwrap(),
        &["rules[0].to[0].port_patterns", "expected a sequence"],
        &["<redacted key>", "true"],
    );
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&policy_with_to(json!({"headers": {"x-marker-7146": true}})))
            .err()
            .unwrap(),
        &[
            "rules[0].to[0].headers[<redacted key>]",
            "expected a string",
        ],
        &["x-marker-7146", "true"],
    );
    assert_rendered_mesh_diagnostic(
        MeshAuthz::new(&policy_with_to(json!({"unknown_marker_7146": true})))
            .err()
            .unwrap(),
        &[
            "rules[0].to[0][<redacted key>]",
            "unknown field; expected one of",
            "`headers`",
            "`port_patterns`",
            "`not_port_patterns`",
        ],
        &["unknown_marker_7146", "true"],
    );
}

/// The bare-FQDN `connection.sni` warning logs its operator-supplied fields
/// with `Debug` escaping: the operator can read which policy to fix (nothing
/// is redacted), and a newline in a policy name cannot forge a log line.
#[test]
fn connection_sni_bare_fqdn_warning_logs_debug_escaped_fields() {
    let mut policy = allow_client_policy(PolicyAction::Deny);
    policy.name = "deny-bare-sni-warning\nforged=1".to_string();
    policy.rules[0].when.push(ConditionMatch {
        key: "connection.sni".to_string(),
        values: vec!["Ratings.Warning-Test.svc.cluster.local.".to_string()],
        not_values: Vec::new(),
    });
    let slice = MeshSlice {
        mesh_policies: vec![policy],
        ..MeshSlice::default()
    };

    let (logs, guard) = super::plugin_utils::capture_logs();
    ferrum_edge::modes::mesh::warn_connection_sni_bare_service_fqdn(&slice, "cluster.local");
    drop(guard);
    let logs = logs.contents();

    assert!(
        logs.contains("names a service's bare FQDN"),
        "the warning must be logged: {logs}"
    );
    for field in [
        r#"policy="deny-bare-sni-warning\nforged=1""#,
        r#"namespace="default""#,
        r#"sni_value="ratings.warning-test.svc.cluster.local""#,
        r#"suggested_value="*.ratings.warning-test.svc.cluster.local""#,
    ] {
        assert!(
            logs.contains(field),
            "expected the Debug-escaped field {field} in: {logs}"
        );
    }
    assert!(
        !logs.contains("redacted"),
        "the warning fields must not be redacted: {logs}"
    );
    assert!(
        !logs.contains("\nforged=1"),
        "a newline in the policy name must not reach the log unescaped: {logs}"
    );
}

// ── Mesh CONNECT relays are authorized on transport facts only ───────────────
//
// A byte-stream or datagram HBONE CONNECT is relayed as opaque bytes: the
// requests written into the tunnel are never parsed. The CONNECT's own method,
// path, authority, headers and credentials describe the tunnel, so L7 fields
// are unobservable on it. These pin the Layer-4 semantics: DENY ignores
// HTTP-only fields and still matches on the rest, ALLOW never matches on them.

const RELAY_PEER: &str = "spiffe://cluster.local/ns/attacker/sa/client";
const RELAY_APP_PORT: u16 = 8080;

/// A relayed CONNECT as the proxy hands it to the plugin chain, carrying the
/// CONNECT authority and a peer-written header.
fn marked_connect_relay_context() -> RequestContext {
    let mut ctx = hbone_relay_request_context(RELAY_PEER, None, "10.0.0.20", RELAY_APP_PORT);
    ctx.mesh_inbound_listener_authz_port = Some(RELAY_APP_PORT);
    ctx.headers
        .insert("host".to_string(), "10.0.0.20:8080".to_string());
    ctx.headers
        .insert("x-allow".to_string(), "granted".to_string());
    ctx.mark_hbone_connect_relay();
    ctx
}

/// The same peer sending an ordinary HTTP request, for contrast.
fn http_context(method: &str, path: &str) -> RequestContext {
    let mut ctx = request_context(Some(RELAY_PEER));
    ctx.method = method.to_string();
    ctx.path = path.to_string();
    ctx.headers
        .insert("host".to_string(), "10.0.0.20:8080".to_string());
    ctx
}

fn allow_relay_peer_policy() -> MeshPolicy {
    MeshPolicy {
        name: "allow-peer".to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::MeshWide,
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(RELAY_PEER.to_string()),
                namespace_pattern: None,
                trust_domain: None,
                trust_domain_pattern: None,
            }],
            action: PolicyAction::Allow,
            ..MeshRule::default()
        }],
    }
}

fn operation_policy(name: &str, action: PolicyAction, to: RequestMatch) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::MeshWide,
        rules: vec![MeshRule {
            to: vec![to],
            action,
            ..MeshRule::default()
        }],
    }
}

fn condition_policy(name: &str, action: PolicyAction, key: &str, value: &str) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: "default".to_string(),
        scope: PolicyScope::MeshWide,
        rules: vec![MeshRule {
            when: vec![ConditionMatch {
                key: key.to_string(),
                values: vec![value.to_string()],
                not_values: Vec::new(),
            }],
            action,
            ..MeshRule::default()
        }],
    }
}

async fn authorize_with(policies: &[MeshPolicy], ctx: &mut RequestContext) -> PluginResult {
    let plugin = MeshAuthz::new(&json!({ "mesh_policies": policies })).expect("mesh_authz");
    plugin.authorize(ctx).await
}

fn assert_forbidden(result: &PluginResult, case: &str) {
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ),
        "{case}: expected 403, got {result:?}"
    );
}

fn assert_continue(result: &PluginResult, case: &str) {
    assert!(
        matches!(result, PluginResult::Continue),
        "{case}: expected Continue, got {result:?}"
    );
}

#[test]
fn a_new_request_context_is_not_a_connect_relay_until_marked() {
    let mut ctx = hbone_relay_request_context(RELAY_PEER, None, "10.0.0.20", RELAY_APP_PORT);
    assert!(!ctx.is_hbone_connect_relay());
    ctx.mark_hbone_connect_relay();
    let snapshot = ctx.clone();
    assert!(ctx.is_hbone_connect_relay());
    assert!(
        snapshot.is_hbone_connect_relay(),
        "a cloned context (the admission-fence snapshot) keeps the mark"
    );
}

#[tokio::test]
async fn mesh_authz_connect_relay_l7_deny_rules_refuse_the_tunnel() {
    let deny_rules = [
        (
            "deny-admin-path",
            RequestMatch {
                paths: vec!["/admin/*".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "deny-delete",
            RequestMatch {
                methods: vec!["DELETE".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "deny-admin-host",
            RequestMatch {
                hosts: vec!["admin.internal".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "deny-admin-header",
            RequestMatch {
                headers: HashMap::from([("x-admin".to_string(), "*".to_string())]),
                ..RequestMatch::default()
            },
        ),
    ];
    for (name, to) in deny_rules {
        let policies = [
            allow_relay_peer_policy(),
            operation_policy(name, PolicyAction::Deny, to),
        ];
        let mut relay = marked_connect_relay_context();
        let result = authorize_with(&policies, &mut relay).await;
        assert_forbidden(&result, name);
        assert_eq!(
            relay.metadata.get("mesh_authz.deny_policy"),
            Some(&name.to_string()),
            "{name}: the L7 DENY itself must refuse the tunnel"
        );

        // The same rule still judges a parsed HTTP request on its own terms.
        let mut http = http_context("GET", "/public");
        assert_continue(&authorize_with(&policies, &mut http).await, name);
    }

    let mut http = http_context("GET", "/admin/users");
    let policies = [
        allow_relay_peer_policy(),
        operation_policy(
            "deny-admin-path",
            PolicyAction::Deny,
            RequestMatch {
                paths: vec!["/admin/*".to_string()],
                ..RequestMatch::default()
            },
        ),
    ];
    assert_forbidden(
        &authorize_with(&policies, &mut http).await,
        "plain GET /admin/users",
    );
}

#[tokio::test]
async fn mesh_authz_connect_relay_header_conditions_are_unobservable() {
    // A DENY keyed on a header the tunnel cannot show still refuses it.
    let policies = [
        allow_relay_peer_policy(),
        condition_policy(
            "deny-admin-header",
            PolicyAction::Deny,
            "request.headers[x-admin]",
            "*",
        ),
    ];
    let mut relay = marked_connect_relay_context();
    assert_forbidden(
        &authorize_with(&policies, &mut relay).await,
        "DENY when request.headers",
    );

    // An ALLOW keyed on a header the peer wrote onto the CONNECT never
    // admits the tunnel.
    let policies = [condition_policy(
        "allow-header",
        PolicyAction::Allow,
        "request.headers[x-allow]",
        "granted",
    )];
    let mut relay = marked_connect_relay_context();
    assert_forbidden(
        &authorize_with(&policies, &mut relay).await,
        "ALLOW when request.headers",
    );
    let mut http = http_context("GET", "/");
    http.headers
        .insert("x-allow".to_string(), "granted".to_string());
    assert_continue(
        &authorize_with(&policies, &mut http).await,
        "ALLOW when request.headers on HTTP",
    );
}

#[tokio::test]
async fn mesh_authz_connect_relay_l7_allow_rules_never_admit_the_tunnel() {
    let allow_rules = [
        (
            "allow-not-admin",
            RequestMatch {
                not_paths: vec!["/admin/*".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "allow-everything-path",
            RequestMatch {
                paths: vec!["/*".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "allow-connect-method",
            RequestMatch {
                methods: vec!["CONNECT".to_string()],
                ..RequestMatch::default()
            },
        ),
        (
            "allow-not-delete",
            RequestMatch {
                not_methods: vec!["DELETE".to_string()],
                ..RequestMatch::default()
            },
        ),
    ];
    for (name, to) in allow_rules {
        let policies = [operation_policy(name, PolicyAction::Allow, to)];
        let mut relay = marked_connect_relay_context();
        assert_forbidden(&authorize_with(&policies, &mut relay).await, name);
    }

    // `notPaths` still admits a parsed request outside the excluded prefix.
    let policies = [operation_policy(
        "allow-not-admin",
        PolicyAction::Allow,
        RequestMatch {
            not_paths: vec!["/admin/*".to_string()],
            ..RequestMatch::default()
        },
    )];
    let mut http = http_context("GET", "/public");
    assert_continue(
        &authorize_with(&policies, &mut http).await,
        "notPaths on HTTP",
    );

    // A JWT principal is an HTTP-only attribute too.
    let mut policy = allow_relay_peer_policy();
    policy.rules[0].request_principals = vec!["*".to_string()];
    let mut relay = marked_connect_relay_context();
    relay.metadata.insert(
        "mesh.request_principal".to_string(),
        "https://issuer.example/user".to_string(),
    );
    assert_forbidden(
        &authorize_with(&[policy], &mut relay).await,
        "requestPrincipals",
    );
}

#[tokio::test]
async fn mesh_authz_connect_relay_keeps_transport_rules() {
    let mut relay = marked_connect_relay_context();
    assert_continue(
        &authorize_with(&[allow_relay_peer_policy()], &mut relay).await,
        "source-only ALLOW",
    );

    // An L7 DENY scoped to another port does not reach this tunnel.
    let policies = [
        allow_relay_peer_policy(),
        operation_policy(
            "deny-admin-other-port",
            PolicyAction::Deny,
            RequestMatch {
                paths: vec!["/admin/*".to_string()],
                ports: vec![9090],
                ..RequestMatch::default()
            },
        ),
    ];
    let mut relay = marked_connect_relay_context();
    assert_continue(
        &authorize_with(&policies, &mut relay).await,
        "port-scoped L7 DENY on another port",
    );

    // A port DENY on the tunnel's own port refuses it.
    let policies = [
        allow_relay_peer_policy(),
        operation_policy(
            "deny-app-port",
            PolicyAction::Deny,
            RequestMatch {
                ports: vec![RELAY_APP_PORT],
                ..RequestMatch::default()
            },
        ),
    ];
    let mut relay = marked_connect_relay_context();
    assert_forbidden(
        &authorize_with(&policies, &mut relay).await,
        "port DENY on the tunnel port",
    );

    // An L7 DENY for a different source does not reach this peer.
    let mut deny_other = operation_policy(
        "deny-other-source-admin",
        PolicyAction::Deny,
        RequestMatch {
            paths: vec!["/admin/*".to_string()],
            ..RequestMatch::default()
        },
    );
    deny_other.rules[0].from = vec![PrincipalMatch {
        spiffe_id_pattern: Some("spiffe://cluster.local/ns/other/sa/client".to_string()),
        namespace_pattern: None,
        trust_domain: None,
        trust_domain_pattern: None,
    }];
    let policies = [allow_relay_peer_policy(), deny_other];
    let mut relay = marked_connect_relay_context();
    assert_continue(
        &authorize_with(&policies, &mut relay).await,
        "L7 DENY for another source",
    );
}

// ── Standalone `mesh_policies` matcher admission (parity with MeshConfig::validate)

fn mesh_authz_construction_error(config: &serde_json::Value) -> String {
    // Match rather than `expect_err`: MeshAuthz intentionally omits Debug.
    match MeshAuthz::new(config) {
        Ok(_) => panic!("mesh_authz must refuse {config}"),
        Err(error) => error,
    }
}

fn single_rule_policies(rule: serde_json::Value) -> serde_json::Value {
    json!([{
        "name": "guard",
        "namespace": "default",
        "scope": { "kind": "mesh_wide" },
        "rules": [rule],
    }])
}

#[test]
fn mesh_authz_refuses_a_pseudo_header_to_headers_deny_in_direct_policies() {
    // A request's `:path` lives in `ctx.path`, never in the ordinary header
    // map, so this DENY could never match and `GET /admin` would be allowed.
    let policies = single_rule_policies(json!({
        "action": "deny",
        "to": [{ "headers": { ":path": "/admin*" } }],
    }));
    let config = json!({ "mesh_policies": policies });
    let error = mesh_authz_construction_error(&config);
    assert!(error.contains("pseudo-header"), "got: {error}");

    // The admin/file admission path runs the same constructor.
    let admin = ferrum_edge::plugins::validate_plugin_config("mesh_authz", &config)
        .expect_err("admin admission must refuse an inert DENY");
    assert!(admin.contains("pseudo-header"), "got: {admin}");

    // An embedded slice that did not come through `MeshConfig::validate` is
    // held to the same contract.
    let slice = json!({
        "mesh_slice": {
            "node_id": "node-a",
            "namespace": "default",
            "version": "test",
            "mesh_policies": policies,
        }
    });
    let error = mesh_authz_construction_error(&slice);
    assert!(error.contains("pseudo-header"), "got: {error}");
}

#[test]
fn mesh_authz_refuses_never_matching_request_matchers_in_direct_policies() {
    for (label, rule, needle) in [
        (
            "impossible port prefix",
            json!({ "action": "deny", "to": [{ "port_patterns": ["70000*"] }] }),
            "port_patterns[0]",
        ),
        (
            "mid-string port wildcard",
            json!({ "action": "deny", "to": [{ "port_patterns": ["8*0"] }] }),
            "port_patterns[0]",
        ),
        (
            "impossible negated port",
            json!({ "action": "allow", "to": [{ "not_port_patterns": ["0*"] }] }),
            "not_port_patterns[0]",
        ),
        (
            "out-of-range host port",
            json!({ "action": "deny", "to": [{ "hosts": ["api:99999"] }] }),
            "hosts[0]",
        ),
        (
            "ambiguous negated host",
            json!({ "action": "deny", "to": [{ "not_hosts": ["a:b:c"] }] }),
            "not_hosts[0]",
        ),
        (
            "empty to entry",
            json!({ "action": "deny", "to": [{}] }),
            "to[0]: at least one",
        ),
        (
            "empty from entry",
            json!({ "action": "deny", "from": [{}] }),
            "from[0]: at least one",
        ),
    ] {
        let config = json!({ "mesh_policies": single_rule_policies(rule) });
        let error = mesh_authz_construction_error(&config);
        assert!(
            error.contains(needle),
            "{label}: refusal must name the field ({needle}), got: {error}"
        );
    }
}

#[test]
fn mesh_authz_refuses_an_unnamed_direct_policy() {
    let config = json!({
        "mesh_policies": [{
            "name": "",
            "namespace": "default",
            "scope": { "kind": "mesh_wide" },
            "rules": [{ "action": "deny", "to": [{ "paths": ["/admin/*"] }] }],
        }]
    });
    let error = mesh_authz_construction_error(&config);
    assert!(error.contains("MeshPolicy.name"), "got: {error}");
}

#[test]
fn mesh_authz_still_admits_a_pseudo_header_when_condition() {
    // `when: request.headers[:path]` is sourced from the typed request facts
    // and remains supported; only the `to.headers` spelling is refused.
    let config = json!({
        "mesh_policies": single_rule_policies(json!({
            "action": "deny",
            "when": [{ "key": "request.headers[:path]", "values": ["/admin*"] }],
        }))
    });
    assert!(MeshAuthz::new(&config).is_ok());
}

// ── One resolution for a repeated request header ─────────────────────────

fn repeated_tenant_context(values: &[&str], materialize: bool) -> RequestContext {
    let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
    let mut headers = http::HeaderMap::new();
    for value in values {
        headers.append("x-tenant", value.parse().expect("header value"));
    }
    ctx.set_raw_headers(headers);
    if materialize {
        ctx.materialize_headers();
    }
    ctx
}

#[tokio::test]
async fn mesh_authz_when_header_condition_sees_every_repeated_field_line() {
    // DENY when `x-tenant` ends in `banned`. The client hides the banned value
    // behind an earlier field line; a first-value reading saw only `ok`.
    let mut deny = allow_client_policy(PolicyAction::Deny);
    deny.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-tenant]".to_string(),
        values: vec!["*banned".to_string()],
        not_values: Vec::new(),
    }];
    let plugin = MeshAuthz::new(&json!({ "mesh_policies": [deny] })).expect("plugin config");

    for materialize in [false, true] {
        let mut ctx = repeated_tenant_context(&["ok", "banned"], materialize);
        assert!(
            matches!(
                plugin.authorize(&mut ctx).await,
                PluginResult::Reject {
                    status_code: 403,
                    ..
                }
            ),
            "the DENY must see the second field line (materialized: {materialize})"
        );
        let mut clean = repeated_tenant_context(&["ok", "fine"], materialize);
        assert!(matches!(
            plugin.authorize(&mut clean).await,
            PluginResult::Continue
        ));
    }
}

#[tokio::test]
async fn mesh_authz_to_headers_and_when_judge_the_same_repeated_header_value() {
    // The `to.headers` predicate and the `when:` condition read the SAME
    // joined value, whether or not anything materialized the headers first.
    let mut header_deny = allow_client_policy(PolicyAction::Deny);
    header_deny.name = "header-deny".to_string();
    header_deny.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([("x-tenant".to_string(), "ok, banned".to_string())]),
        ..RequestMatch::default()
    }];
    let mut condition_deny = allow_client_policy(PolicyAction::Deny);
    condition_deny.name = "condition-deny".to_string();
    condition_deny.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-tenant]".to_string(),
        values: vec!["ok, banned".to_string()],
        not_values: Vec::new(),
    }];
    for (policy, expected_rule) in [
        (header_deny, "header-deny"),
        (condition_deny, "condition-deny"),
    ] {
        let plugin = MeshAuthz::new(&json!({ "mesh_policies": [policy] })).expect("plugin config");
        for materialize in [false, true] {
            let mut ctx = repeated_tenant_context(&["ok", "banned"], materialize);
            let result = plugin.authorize(&mut ctx).await;
            assert!(
                matches!(result, PluginResult::Reject { .. }),
                "{expected_rule} must match the joined value (materialized: {materialize}), got {result:?}"
            );
            assert!(
                ctx.metadata
                    .get("mesh_authz.deny_policy")
                    .is_some_and(|rule| rule.contains(expected_rule)),
                "unexpected deny attribution: {:?}",
                ctx.metadata.get("mesh_authz.deny_policy")
            );
        }
    }
}

#[tokio::test]
async fn mesh_authz_header_rule_resolves_its_header_among_many_unrelated_ones() {
    // Behaviour pin for the selective header lookup: the predicate reads only
    // `x-tenant`, however many unrelated headers the client sends.
    let mut policy = allow_client_policy(PolicyAction::Allow);
    policy.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([("x-tenant".to_string(), "prod".to_string())]),
        ..RequestMatch::default()
    }];
    let plugin = MeshAuthz::new(&json!({ "mesh_policies": [policy] })).expect("plugin config");

    for (tenant, allowed) in [("prod", true), ("dev", false)] {
        let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
        let mut headers = http::HeaderMap::new();
        for index in 0..64 {
            headers.insert(
                http::HeaderName::from_bytes(format!("x-unrelated-{index}").as_bytes())
                    .expect("header name"),
                "irrelevant-value".parse().expect("header value"),
            );
        }
        headers.insert("x-tenant", tenant.parse().expect("header value"));
        ctx.set_raw_headers(headers);
        let result = plugin.authorize(&mut ctx).await;
        assert_eq!(
            matches!(result, PluginResult::Continue),
            allowed,
            "x-tenant={tenant}: unexpected verdict {result:?}"
        );
    }
}

#[tokio::test]
async fn mesh_authz_does_not_resurrect_a_header_removed_after_materialization() {
    // An earlier plugin materialized the request, removed the untrusted client
    // `x-role`, and published no vetted replacement. Once headers are
    // materialized the map is authoritative: neither `to.headers` nor a `when:`
    // condition may read the removed value back from the raw block.
    let mut header_allow = allow_client_policy(PolicyAction::Allow);
    header_allow.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([("x-role".to_string(), "admin".to_string())]),
        ..RequestMatch::default()
    }];
    let mut condition_allow = allow_client_policy(PolicyAction::Allow);
    condition_allow.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-role]".to_string(),
        values: vec!["admin".to_string()],
        not_values: Vec::new(),
    }];
    for (label, policy) in [("to.headers", header_allow), ("when", condition_allow)] {
        let plugin = MeshAuthz::new(&json!({ "mesh_policies": [policy] })).expect("plugin config");
        for (removed, expect_allowed) in [(true, false), (false, true)] {
            let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
            let mut headers = http::HeaderMap::new();
            headers.insert("x-role", "admin".parse().expect("header value"));
            ctx.set_raw_headers(headers);
            ctx.materialize_headers();
            if removed {
                ctx.headers.remove("x-role");
            }
            let result = plugin.authorize(&mut ctx).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                expect_allowed,
                "{label}, removed={removed}: unexpected verdict {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn mesh_authz_matches_a_plugin_inserted_mixed_case_header_on_every_surface() {
    // An earlier plugin materializes the request, removes the untrusted client
    // `x-tenant`, and publishes a vetted value under an operator-cased key. The
    // egress builders forward it as the ordinary `x-tenant` field, so both a
    // `to.headers` DENY and a `when:` DENY must see it.
    let mut header_deny = allow_client_policy(PolicyAction::Deny);
    header_deny.rules[0].to = vec![RequestMatch {
        headers: HashMap::from([("x-tenant".to_string(), "blocked".to_string())]),
        ..RequestMatch::default()
    }];
    let mut condition_deny = allow_client_policy(PolicyAction::Deny);
    condition_deny.rules[0].when = vec![ConditionMatch {
        key: "request.headers[x-tenant]".to_string(),
        values: vec!["blocked".to_string()],
        not_values: Vec::new(),
    }];
    for (label, policy) in [("to.headers", header_deny), ("when", condition_deny)] {
        let plugin = MeshAuthz::new(&json!({ "mesh_policies": [policy] })).expect("plugin config");
        for (published, expect_denied) in [("blocked", true), ("allowed", false)] {
            let mut ctx = request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
            let mut headers = http::HeaderMap::new();
            headers.insert("x-tenant", "client-forged".parse().expect("header value"));
            ctx.set_raw_headers(headers);
            ctx.materialize_headers();
            ctx.headers.remove("x-tenant");
            ctx.headers
                .insert("X-Tenant".to_string(), published.to_string());
            let result = plugin.authorize(&mut ctx).await;
            assert_eq!(
                matches!(result, PluginResult::Reject { .. }),
                expect_denied,
                "{label}, published={published}: unexpected verdict {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn mesh_authz_case_variant_readings_match_egress_for_lists_cookies_and_singletons() {
    use ferrum_edge::proxy::headers::merge_proxy_headers_preserving_repeated;

    for (names, joined) in [
        (["X-Tenant", "x-TENANT", "x-tenant"], "ok, blocked"),
        (["Cookie", "cOOKIE", "cookie"], "ok; blocked"),
        (["Authorization", "aUTHORIZATION", "authorization"], "ok"),
    ] {
        for with_lowercase in [false, true] {
            let expected = if with_lowercase {
                match names[2] {
                    "authorization" => "lowercase",
                    "cookie" => "ok; blocked; lowercase",
                    _ => "ok, blocked, lowercase",
                }
            } else {
                joined
            };
            for when_condition in [false, true] {
                let mut deny = allow_client_policy(PolicyAction::Deny);
                if when_condition {
                    deny.rules[0].when = vec![ConditionMatch {
                        key: format!("request.headers[{}]", names[2]),
                        values: vec![expected.to_owned()],
                        not_values: Vec::new(),
                    }];
                } else {
                    deny.rules[0].to = vec![RequestMatch {
                        headers: HashMap::from([(names[2].to_owned(), expected.to_owned())]),
                        ..RequestMatch::default()
                    }];
                }
                let plugin = MeshAuthz::new(&json!({ "mesh_policies": [deny] })).unwrap();
                for materialized in [false, true] {
                    for reverse_insertion in [false, true] {
                        let mut ctx =
                            request_context(Some("spiffe://cluster.local/ns/default/sa/client"));
                        ctx.set_raw_headers(http::HeaderMap::new());
                        if materialized {
                            ctx.materialize_headers();
                        }
                        let mut entries = vec![(names[0], "ok"), (names[1], "blocked")];
                        if with_lowercase {
                            entries.push((names[2], "lowercase"));
                        }
                        if reverse_insertion {
                            entries.reverse();
                        }
                        ctx.headers.extend(
                            entries
                                .into_iter()
                                .map(|(key, value)| (key.to_owned(), value.to_owned())),
                        );

                        // Exercise egress BEFORE authorization has had a chance
                        // to normalize the map: direct merge callers must agree.
                        let mut outbound = http::HeaderMap::new();
                        merge_proxy_headers_preserving_repeated(&mut outbound, &ctx.headers);
                        assert_eq!(outbound.get(names[2]).unwrap(), expected);
                        assert_eq!(outbound.get_all(names[2]).iter().count(), 1);
                        assert!(matches!(
                            plugin.authorize(&mut ctx).await,
                            PluginResult::Reject {
                                status_code: 403,
                                ..
                            }
                        ));
                        assert_eq!(ctx.headers.get(names[2]).unwrap(), expected);
                        assert_eq!(ctx.headers.len(), 1);

                        // The positive denial is not an unconditional refusal.
                        ctx.headers.insert(names[2].to_owned(), "clean".to_owned());
                        assert!(matches!(
                            plugin.authorize(&mut ctx).await,
                            PluginResult::Continue
                        ));
                    }
                }
            }
        }
    }
}

/// `node_waypoint_route_branches` (issue #7383) is closed and refused when
/// malformed: a candidate list that drops or garbles a destination would
/// leave a branch without a verdict, so the generation is rejected and the
/// previous one keeps serving.
#[test]
fn mesh_authz_route_branches_admit_only_well_formed_candidate_lists() {
    let with_branches = |branches: serde_json::Value| {
        json!({
            "per_pod_policy_scoping": true,
            "mesh_policies": [],
            "node_waypoint_route_branches": branches,
        })
    };
    let own = json!({"upstream_id": "__mesh-out-upstream-default-reviews-8080"});
    MeshAuthz::new(&with_branches(json!([{
        "namespace": "default",
        "proxy_id": "istio-vs-default-reviews-0",
        "destinations": [
            own.clone(),
            {"upstream_id": "__mesh-out-upstream-default-ratings-8080"},
            {"backend_host": "API.example.com.", "backend_port": 443}
        ]
    }])))
    .expect("a well-formed candidate list is admitted");

    let too_many: Vec<serde_json::Value> = (0..65)
        .map(|index| json!({"upstream_id": format!("upstream-{index}")}))
        .collect();
    for (case, destinations) in [
        ("empty", json!([])),
        (
            "both forms",
            json!([{"upstream_id": "u", "backend_host": "h", "backend_port": 80}]),
        ),
        (
            "host without port",
            json!([own.clone(), {"backend_host": "h"}]),
        ),
        (
            "zero port",
            json!([own.clone(), {"backend_host": "h", "backend_port": 0}]),
        ),
        ("blank upstream", json!([{"upstream_id": "  "}])),
        ("unknown member", json!([{"upstream_id": "u", "weight": 1}])),
        ("over the bound", serde_json::Value::Array(too_many)),
    ] {
        let config = with_branches(json!([{
            "namespace": "default",
            "proxy_id": "route",
            "destinations": destinations
        }]));
        assert!(MeshAuthz::new(&config).is_err(), "{case} must be refused");
    }
    assert!(
        MeshAuthz::new(&with_branches(json!([{
            "namespace": "default",
            "destinations": [own.clone()]
        }])))
        .is_err(),
        "a candidate list must name its route"
    );
    assert!(
        MeshAuthz::new(&with_branches(json!([{
            "namespace": "default",
            "proxy_id": "route",
            "destinations": [own],
            "extra": true
        }])))
        .is_err(),
        "entries are closed"
    );
}
