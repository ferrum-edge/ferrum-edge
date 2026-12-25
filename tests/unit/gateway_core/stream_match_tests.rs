//! External tests for VirtualService L4 `Proxy.stream_match` predicates.

use ferrum_edge::config::db_backend::NamespacedResourceId;
use ferrum_edge::config::types::{Proxy, wildcard_matches};
use ferrum_edge::proxy::stream_match::{
    CompiledStreamMatch, OtherGatewayRouteLog, SharedStreamCohort, StreamMatchArm,
    StreamMatchCriteria, StreamMatchEvidence, canonicalize_gateway_name,
    source_namespace_from_spiffe, stream_route_applies_to_gateway, trustworthy_source_labels,
    validate_canonical_gateway_ref,
};
use ferrum_edge::request_epoch::RequestEpoch;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

fn workload(
    address: &str,
    labels: serde_json::Value,
) -> ferrum_edge::modes::mesh::config::Workload {
    serde_json::from_value(serde_json::json!({
        "spiffe_id": "spiffe://cluster.local/ns/prod/sa/client",
        "selector": {"labels": labels},
        "service_name": "client",
        "addresses": [address],
        "trust_domain": "cluster.local",
        "namespace": "prod"
    }))
    .unwrap()
}

fn passthrough_proxy_with_hosts(
    id: &str,
    hosts: &[&str],
    criteria: StreamMatchCriteria,
) -> ferrum_edge::config::types::Proxy {
    let mut proxy: ferrum_edge::config::types::Proxy = serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": "default",
        "hosts": hosts,
        "backend_scheme": "tcp",
        "backend_host": "127.0.0.1",
        "backend_port": 9443,
        "listen_port": 8443,
        "passthrough": true,
        "stream_match": criteria
    }))
    .unwrap();
    proxy.normalize_fields();
    proxy
}

fn passthrough_proxy(id: &str, criteria: StreamMatchCriteria) -> ferrum_edge::config::types::Proxy {
    passthrough_proxy_with_hosts(id, &["secure.example.com"], criteria)
}

fn epoch_for(
    proxies: Vec<ferrum_edge::config::types::Proxy>,
) -> ferrum_edge::request_epoch::RequestEpochStore {
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::consumer_index::ConsumerIndex;
    use ferrum_edge::load_balancer::LoadBalancerCache;
    use ferrum_edge::plugin_cache::PluginCache;

    let config = GatewayConfig {
        proxies,
        ..Default::default()
    };
    let plugin_cache = PluginCache::new(&config).unwrap();
    let consumer_index = ConsumerIndex::new(&config.consumers);
    let load_balancer = LoadBalancerCache::new(&config);
    ferrum_edge::request_epoch::RequestEpochStore::from_runtime_parts(
        config,
        &plugin_cache,
        &consumer_index,
        &load_balancer,
    )
}

fn cohort_of(candidates: &[NamespacedResourceId]) -> SharedStreamCohort {
    SharedStreamCohort::new(candidates[0].clone(), candidates.to_vec())
}

fn select_shared_stream_proxy<'e>(
    sni: Option<&str>,
    candidates: &[NamespacedResourceId],
    evidence: &StreamMatchEvidence<'_>,
    epoch: &'e RequestEpoch,
) -> Option<&'e Proxy> {
    cohort_of(candidates)
        .for_epoch(epoch)
        .select(sni, evidence, epoch)
}

/// The routing rule stated as one scan over the candidates: every candidate
/// with a matcher makes the list ordered, otherwise exact beats wildcard beats
/// catch-all, and the first candidate wins within a tier.
fn scan_candidates<'e>(
    sni: Option<&str>,
    candidates: &[NamespacedResourceId],
    evidence: &StreamMatchEvidence<'_>,
    epoch: &'e RequestEpoch,
) -> Option<&'e str> {
    let find = |id: &NamespacedResourceId| {
        epoch
            .config()
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == id.namespace && proxy.id == id.id)
    };
    let constrained = |proxy: &Proxy| proxy.stream_match.as_ref().is_some_and(|m| !m.is_empty());
    let present: Vec<&Proxy> = candidates.iter().filter_map(find).collect();
    if present
        .iter()
        .any(|proxy| constrained(proxy) && proxy.compiled_stream_match.is_none())
    {
        return None;
    }
    let accepted: Vec<&Proxy> = present
        .iter()
        .copied()
        .filter(|proxy| {
            proxy
                .compiled_stream_match
                .as_ref()
                .is_none_or(|matcher| matcher.matches(evidence))
        })
        .collect();
    let exact = |proxy: &Proxy| sni.is_some_and(|name| proxy.hosts.iter().any(|h| h == name));
    let wildcard = |proxy: &Proxy| {
        sni.is_some_and(|name| proxy.hosts.iter().any(|h| wildcard_matches(h, name)))
    };
    let catch_all = |proxy: &Proxy| proxy.hosts.is_empty();
    let first = |tier: &dyn Fn(&Proxy) -> bool| accepted.iter().copied().find(|proxy| tier(proxy));
    let selected = if !present
        .iter()
        .any(|proxy| proxy.passthrough || !proxy.hosts.is_empty())
    {
        first(&|_| true)
    } else if present.len() == candidates.len() && present.iter().all(|proxy| constrained(proxy)) {
        first(&|proxy| exact(proxy) || wildcard(proxy) || catch_all(proxy))
    } else {
        first(&exact)
            .or_else(|| first(&wildcard))
            .or_else(|| first(&catch_all))
    };
    selected.map(|proxy| proxy.id.as_str())
}

#[test]
fn stream_match_criteria_round_trips_through_json() {
    let criteria = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_labels: BTreeMap::from([("app".into(), "billing".into())]),
            source_namespace: Some("prod".into()),
            source_subnets: vec!["10.0.0.0/8".into()],
            destination_subnets: vec!["192.168.1.0/24".into()],
            gateways: vec!["mesh".into()],
        }],
    };
    let json = serde_json::to_value(&criteria).expect("serialize");
    let back: StreamMatchCriteria = serde_json::from_value(json).expect("deserialize");
    assert_eq!(back, criteria);
    let compiled: CompiledStreamMatch = back.compile().expect("compile");
    assert!(!compiled.is_empty());
}

/// The listener planner opens a port for a route only when one of its arms can
/// match this process's gateway binding, so the answer must agree with what the
/// runtime matcher would decide for every binding.
#[test]
fn applies_to_gateway_agrees_with_the_runtime_matcher() {
    let arm = |gateways: &[&str]| StreamMatchArm {
        source_subnets: vec!["10.0.0.0/8".to_string()],
        gateways: gateways.iter().map(|name| name.to_string()).collect(),
        ..Default::default()
    };
    let criteria = |arms: Vec<StreamMatchArm>| StreamMatchCriteria { arms };
    let cases = [
        (criteria(vec![]), [true, true, true]),
        (criteria(vec![arm(&[])]), [true, true, true]),
        (criteria(vec![arm(&["mesh"])]), [false, true, false]),
        (criteria(vec![arm(&["edge/ingress"])]), [false, false, true]),
        (
            criteria(vec![arm(&["mesh", "edge/ingress"])]),
            [false, true, true],
        ),
        (
            criteria(vec![arm(&["mesh"]), arm(&["edge/ingress"])]),
            [false, true, true],
        ),
    ];
    for (criteria, expected) in cases {
        for (binding, expected) in [None, Some("mesh"), Some("edge/ingress")]
            .into_iter()
            .zip(expected)
        {
            assert_eq!(
                criteria.applies_to_gateway(binding),
                expected,
                "{criteria:?} on {binding:?}"
            );
            let evidence = StreamMatchEvidence {
                source_ip: Some("10.1.2.3".parse().unwrap()),
                trusted_gateway_ref: binding,
                ..Default::default()
            };
            assert_eq!(
                criteria.compile().unwrap().matches(&evidence),
                expected,
                "runtime matcher: {criteria:?} on {binding:?}"
            );
        }
    }
}

#[test]
fn missing_evidence_denies_each_predicate() {
    let criteria = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_labels: BTreeMap::from([("app".into(), "billing".into())]),
            source_namespace: Some("prod".into()),
            source_subnets: vec!["10.0.0.0/8".into()],
            destination_subnets: vec!["192.168.0.0/16".into()],
            gateways: vec!["mesh".into()],
        }],
    };
    let compiled = criteria.compile().unwrap();
    assert!(!compiled.matches(&StreamMatchEvidence::default()));
}

#[test]
fn combined_predicates_require_all_evidence() {
    let mut labels = BTreeMap::new();
    labels.insert("app".into(), "billing".into());
    let criteria = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_labels: labels.clone(),
            source_namespace: Some("prod".into()),
            source_subnets: vec!["10.0.0.0/8".into()],
            destination_subnets: vec!["192.168.0.0/16".into()],
            gateways: vec!["mesh".into()],
        }],
    };
    let compiled = criteria.compile().unwrap();
    let evidence = StreamMatchEvidence {
        source_ip: Some("10.1.2.3".parse::<IpAddr>().unwrap()),
        destination_ip: Some("192.168.1.9".parse::<IpAddr>().unwrap()),
        source_namespace: Some("prod"),
        source_labels: Some(&labels),
        trusted_gateway_ref: Some("mesh"),
    };
    assert!(compiled.matches(&evidence));
}

#[test]
fn gateway_canonicalize_and_validate_binding() {
    assert_eq!(
        canonicalize_gateway_name("ingress", "bookinfo").unwrap(),
        "bookinfo/ingress"
    );
    assert!(validate_canonical_gateway_ref("mesh").is_ok());
    assert!(validate_canonical_gateway_ref("bookinfo/ingress").is_ok());
    assert!(validate_canonical_gateway_ref("ingress").is_err());
    assert_eq!(
        source_namespace_from_spiffe("spiffe://cluster.local/ns/prod/sa/web").as_deref(),
        Some("prod")
    );
}

#[test]
fn shared_spiffe_divergent_labels_fail_closed_without_exact_evidence() {
    let workloads = vec![
        workload("10.0.0.1", serde_json::json!({"app": "billing"})),
        workload("10.0.0.2", serde_json::json!({"app": "reporting"})),
    ];
    assert!(
        trustworthy_source_labels(
            &workloads,
            "spiffe://cluster.local/ns/prod/sa/client",
            None,
            None,
        )
        .is_none()
    );
}

#[test]
fn canonical_source_ip_selects_exact_shared_spiffe_workload() {
    let workloads = vec![
        workload("10.0.0.1", serde_json::json!({"app": "billing"})),
        workload("10.0.0.2", serde_json::json!({"app": "reporting"})),
    ];
    let labels = trustworthy_source_labels(
        &workloads,
        "spiffe://cluster.local/ns/prod/sa/client",
        Some("::ffff:10.0.0.2".parse().unwrap()),
        None,
    )
    .unwrap();
    assert_eq!(labels.get("app").map(String::as_str), Some("reporting"));
}

#[test]
fn identical_shared_spiffe_replica_labels_are_safe_evidence() {
    let workloads = vec![
        workload("10.0.0.1", serde_json::json!({"app": "billing"})),
        workload("10.0.0.2", serde_json::json!({"app": "billing"})),
    ];
    let labels = trustworthy_source_labels(
        &workloads,
        "spiffe://cluster.local/ns/prod/sa/client",
        None,
        None,
    )
    .unwrap();
    assert_eq!(labels.get("app").map(String::as_str), Some("billing"));
}

#[test]
fn exact_node_waypoint_scope_overrides_shared_spiffe_ambiguity() {
    use ferrum_edge::identity::spiffe::SpiffeId;
    use ferrum_edge::modes::mesh::runtime::PolicyScopeCache;
    use std::collections::HashMap;

    let workloads = vec![
        workload("10.0.0.1", serde_json::json!({"app": "billing"})),
        workload("10.0.0.2", serde_json::json!({"app": "reporting"})),
    ];
    let scope = PolicyScopeCache::new(
        SpiffeId::new("spiffe://cluster.local/ns/prod/sa/client").unwrap(),
        "prod",
        HashMap::from([("app".to_string(), "reporting".to_string())]),
    );
    let labels = trustworthy_source_labels(
        &workloads,
        "spiffe://cluster.local/ns/prod/sa/client",
        None,
        Some(&scope),
    )
    .unwrap();
    assert_eq!(labels.get("app").map(String::as_str), Some("reporting"));
}

#[test]
fn passthrough_same_sni_uses_semantic_candidate_order_with_double_digits() {
    let match_two = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_subnets: vec!["127.0.0.0/8".to_string()],
            ..Default::default()
        }],
    };
    let match_ten = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_subnets: vec!["127.0.0.1/32".to_string()],
            ..Default::default()
        }],
    };
    let epoch_store = epoch_for(vec![
        passthrough_proxy("route-match-2", match_two),
        passthrough_proxy("route-match-10", match_ten),
    ]);
    let epoch = epoch_store.load();
    let candidates = vec![
        NamespacedResourceId::new("default".to_string(), "route-match-2".to_string()),
        NamespacedResourceId::new("default".to_string(), "route-match-10".to_string()),
    ];
    let evidence = StreamMatchEvidence {
        source_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let selected =
        select_shared_stream_proxy(Some("secure.example.com"), &candidates, &evidence, &epoch)
            .unwrap();
    assert_eq!(selected.id, "route-match-2");
}

#[test]
fn virtual_service_tls_order_precedes_generic_sni_specificity() {
    let criteria = || StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            gateways: vec!["mesh".to_string()],
            ..Default::default()
        }],
    };
    let epoch_store = epoch_for(vec![
        passthrough_proxy_with_hosts("earlier-wildcard", &["*.example.com"], criteria()),
        passthrough_proxy_with_hosts("later-exact", &["secure.example.com"], criteria()),
    ]);
    let epoch = epoch_store.load();
    let candidates = vec![
        NamespacedResourceId::new("default".to_string(), "earlier-wildcard".to_string()),
        NamespacedResourceId::new("default".to_string(), "later-exact".to_string()),
    ];
    let selected = select_shared_stream_proxy(
        Some("secure.example.com"),
        &candidates,
        &StreamMatchEvidence {
            trusted_gateway_ref: Some("mesh"),
            ..Default::default()
        },
        &epoch,
    )
    .unwrap();
    assert_eq!(selected.id, "earlier-wildcard");
}

#[test]
fn source_namespace_requires_canonical_unambiguous_istio_spiffe_path() {
    for account in ["backend", "frontend", "sa"] {
        assert_eq!(
            source_namespace_from_spiffe(&format!("spiffe://cluster.local/ns/sa/sa/{account}"))
                .as_deref(),
            Some("sa")
        );
    }
    assert_eq!(
        source_namespace_from_spiffe("spiffe://cluster.local/ns/prod/sa/client").as_deref(),
        Some("prod")
    );
    assert_eq!(
        source_namespace_from_spiffe("spiffe://cluster.local/prefix/ns/prod/sa/client"),
        None
    );
    assert_eq!(
        source_namespace_from_spiffe("spiffe://cluster.local/ns/prod/ns/other/sa/client"),
        None
    );
    assert_eq!(
        source_namespace_from_spiffe("spiffe://cluster.local/ns/prod/workload/client"),
        None
    );
}

#[test]
fn configured_but_uncompiled_passthrough_matcher_fails_closed() {
    let invalid = StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_subnets: vec!["not-a-cidr".to_string()],
            ..Default::default()
        }],
    };
    let epoch_store = epoch_for(vec![
        passthrough_proxy("invalid", invalid),
        passthrough_proxy("fallback", StreamMatchCriteria::default()),
    ]);
    let epoch = epoch_store.load();
    let candidates = vec![
        NamespacedResourceId::new("default".to_string(), "invalid".to_string()),
        NamespacedResourceId::new("default".to_string(), "fallback".to_string()),
    ];
    assert!(
        select_shared_stream_proxy(
            Some("secure.example.com"),
            &candidates,
            &StreamMatchEvidence {
                source_ip: Some("127.0.0.1".parse().unwrap()),
                ..Default::default()
            },
            &epoch,
        )
        .is_none()
    );
}

/// Issue #8295: the precomputed host lookup selects what a scan over the
/// candidates selects, for every candidate order.
#[test]
fn a_shared_cohort_selects_what_a_candidate_scan_selects() {
    let from = |subnet: &str| StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_subnets: vec![subnet.to_string()],
            ..Default::default()
        }],
    };
    let open = StreamMatchCriteria::default;
    let route = passthrough_proxy_with_hosts;
    let mut l4_a = route("l4-a", &[], from("192.0.2.0/24"));
    let mut l4_b = route("l4-b", &[], from("127.0.0.0/8"));
    l4_a.passthrough = false;
    l4_b.passthrough = false;

    let groups = [
        // Host tiers, with exact names repeated and shadowed by wildcards.
        vec![
            route("catch-all", &[], open()),
            route("wildcard", &["*.example.com"], open()),
            route("wildcard-deep", &["*.a.example.com", "other.test"], open()),
            route("exact", &["x.example.com", "y.a.example.com"], open()),
            route("exact-again", &["x.example.com"], open()),
        ],
        // Some candidates constrained: tiers still decide, and a candidate the
        // evidence refuses leaves its tier to the next one.
        vec![
            route("exact-refused", &["x.example.com"], from("192.0.2.0/24")),
            route("exact-accepted", &["x.example.com"], from("127.0.0.0/8")),
            route("wildcard-refused", &["*.example.com"], from("192.0.2.0/24")),
            route("wildcard-open", &["*.example.com"], open()),
        ],
        // Every candidate constrained: the first rule wins.
        vec![
            route("rule-refused", &["x.example.com"], from("192.0.2.0/24")),
            route("rule-wildcard", &["*.example.com"], from("127.0.0.0/8")),
            route("rule-exact", &["x.example.com"], from("127.0.0.0/8")),
            route("rule-any", &[], from("127.0.0.0/8")),
        ],
        // No SNI at all.
        vec![l4_a, l4_b],
        // One matcher that does not compile refuses the group.
        vec![
            route("invalid", &["y.example.com"], from("not-a-cidr")),
            route("valid", &["x.example.com"], open()),
        ],
    ];
    let names = [
        None,
        Some("x.example.com"),
        Some("y.a.example.com"),
        Some("z.a.example.com"),
        Some("example.com"),
        Some("other.test"),
        Some("unknown.test"),
    ];
    for group in groups {
        let mut candidates: Vec<NamespacedResourceId> = group
            .iter()
            .map(|proxy| NamespacedResourceId::new(proxy.namespace.clone(), proxy.id.clone()))
            .collect();
        let epoch_store = epoch_for(group);
        let epoch = epoch_store.load();
        for with_missing in [false, true] {
            if with_missing {
                // A candidate the configuration no longer holds is skipped.
                candidates.push(NamespacedResourceId::new("default", "removed"));
            }
            for _ in 0..candidates.len() {
                candidates.rotate_left(1);
                for reversed in [false, true] {
                    let mut order = candidates.clone();
                    if reversed {
                        order.reverse();
                    }
                    let cohort = cohort_of(&order);
                    for source in ["127.0.0.1", "192.0.2.1", "198.51.100.1"] {
                        let evidence = StreamMatchEvidence {
                            source_ip: Some(source.parse().unwrap()),
                            ..Default::default()
                        };
                        for sni in names {
                            let selected = cohort
                                .for_epoch(&epoch)
                                .select(sni, &evidence, &epoch)
                                .map(|proxy| proxy.id.as_str());
                            assert_eq!(
                                selected,
                                scan_candidates(sni, &order, &evidence, &epoch),
                                "sni {sni:?}, source {source}, order {order:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// The facts are derived once per configuration, and a connection never gets
/// another configuration's.
#[test]
fn a_shared_cohort_is_derived_once_per_configuration() {
    let open = StreamMatchCriteria::default;
    let candidates = [
        NamespacedResourceId::new("default", "one"),
        NamespacedResourceId::new("default", "two"),
    ];
    let before_store = epoch_for(vec![
        passthrough_proxy_with_hosts("one", &["a.test"], open()),
        passthrough_proxy_with_hosts("two", &["b.test"], open()),
    ]);
    // The reload swaps the names, reorders the proxies and makes one terminate.
    let mut two = passthrough_proxy_with_hosts("two", &["a.test"], open());
    two.passthrough = false;
    two.frontend_tls = true;
    let after_store = epoch_for(vec![
        two,
        passthrough_proxy_with_hosts("one", &["b.test"], open()),
    ]);
    let before = before_store.load();
    let after = after_store.load();

    let cohort = cohort_of(&candidates);
    let evidence = StreamMatchEvidence::default();
    let old = cohort.for_epoch(&before);
    assert!(Arc::ptr_eq(&old, &cohort.for_epoch(&before)));
    assert!(old.uses_sni());
    assert!(!old.terminates_tls());

    let new = cohort.for_epoch(&after);
    assert!(!Arc::ptr_eq(&old, &new));
    assert!(Arc::ptr_eq(&new, &cohort.for_epoch(&after)));
    assert!(new.terminates_tls());

    let id = |selected: Option<&Proxy>| selected.map(|proxy| proxy.id.clone());
    let name = Some("a.test");
    assert_eq!(
        id(old.select(name, &evidence, &before)).as_deref(),
        Some("one")
    );
    assert_eq!(
        id(new.select(name, &evidence, &after)).as_deref(),
        Some("two")
    );
    // Facts of one configuration select nothing in another.
    assert!(old.select(name, &evidence, &after).is_none());
    assert!(new.select(name, &evidence, &before).is_none());
}

/// A connection admitted before a reload neither displaces the newer facts nor
/// derives its own again, and simultaneous connections share one derivation.
#[test]
fn late_and_concurrent_connections_share_one_derivation() {
    use ferrum_edge::config::types::GatewayConfig;
    use ferrum_edge::consumer_index::ConsumerIndex;
    use ferrum_edge::load_balancer::LoadBalancerCache;
    use ferrum_edge::plugin_cache::PluginCache;

    let group = |host: &str| {
        vec![
            passthrough_proxy_with_hosts("one", &[host], StreamMatchCriteria::default()),
            passthrough_proxy_with_hosts("two", &["other.test"], StreamMatchCriteria::default()),
        ]
    };
    let store = epoch_for(group("a.test"));
    let old = store.load();
    let config = GatewayConfig {
        proxies: group("b.test"),
        ..Default::default()
    };
    store
        .republish_from_runtime_parts_for_test(
            config.clone(),
            &PluginCache::new(&config).unwrap(),
            &ConsumerIndex::new(&config.consumers),
            &LoadBalancerCache::new(&config),
        )
        .unwrap();
    let new = store.load();
    assert!(new.config_generation() > old.config_generation());

    let candidates = [
        NamespacedResourceId::new("default", "one"),
        NamespacedResourceId::new("default", "two"),
    ];
    let cohort = cohort_of(&candidates);
    let barrier = std::sync::Barrier::new(8);
    let first: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    cohort.for_epoch(&new)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    assert!(first.iter().all(|facts| Arc::ptr_eq(facts, &first[0])));

    // Dropped after each selection, as a connection does, and still shared.
    let late = Arc::downgrade(&cohort.for_epoch(&old));
    for _ in 0..3 {
        let again = cohort.for_epoch(&old);
        assert!(std::ptr::eq(late.as_ptr(), Arc::as_ptr(&again)));
        let selected = again.select(Some("a.test"), &StreamMatchEvidence::default(), &old);
        assert_eq!(selected.map(|proxy| proxy.id.as_str()), Some("one"));
        assert!(Arc::ptr_eq(&first[0], &cohort.for_epoch(&new)));
    }
}

#[test]
fn a_stream_route_applies_only_where_an_arm_can_match_the_binding() {
    let arm = |gateways: &[&str]| StreamMatchArm {
        gateways: gateways.iter().map(|name| name.to_string()).collect(),
        ..Default::default()
    };
    let bindings = [None, Some("mesh"), Some("infra/edge")];
    for (arms, expected) in [
        (vec![arm(&["mesh"])], [false, true, false]),
        (vec![arm(&["infra/edge"])], [false, false, true]),
        (
            vec![arm(&["mesh"]), arm(&["infra/edge"])],
            [false, true, true],
        ),
        // A route that names no gateway applies everywhere.
        (vec![arm(&[])], [true, true, true]),
        (vec![], [true, true, true]),
    ] {
        let proxy = passthrough_proxy("route", StreamMatchCriteria { arms: arms.clone() });
        assert_eq!(
            bindings.map(|binding| stream_route_applies_to_gateway(&proxy, binding)),
            expected,
            "{arms:?}"
        );
    }
    let mut unmatched = passthrough_proxy("operator", StreamMatchCriteria::default());
    unmatched.stream_match = None;
    assert_eq!(
        bindings.map(|binding| stream_route_applies_to_gateway(&unmatched, binding)),
        [true, true, true]
    );
}

/// The same configuration is prepared again and again; the routes left out of
/// it are logged when their set changes, not each time.
#[test]
fn routes_of_other_gateways_are_logged_once_per_change() {
    let log = OtherGatewayRouteLog::new();
    assert!(!log.report(&mut []), "nothing left out, nothing to say");
    assert!(log.report(&mut [("default", "a"), ("default", "b")]));
    assert!(
        !log.report(&mut [("default", "b"), ("default", "a")]),
        "the order of the routes is not a change"
    );
    assert!(log.report(&mut [("default", "a")]));
    assert!(log.report(&mut [("infra", "a")]));
    assert!(!log.report(&mut []));
    assert!(
        log.report(&mut [("infra", "a")]),
        "a route that comes back is a change"
    );
}
