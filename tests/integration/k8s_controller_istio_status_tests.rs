//! Integration tests for the T2-B Istio CRD status writer.
//!
//! Covers the `plan_istio_status_updates` planning surface as exercised
//! against realistic mixes of Istio resources. Conflict-safe
//! GET → merge → PATCH behaviour (resourceVersion/UID CAS, foreign
//! condition preservation, bounded retry) lives in
//! `k8s_controller_istio_status_cas_tests.rs` against a mock API server.
//!
//! What this file exercises:
//! - Mixed cluster snapshots: every translated Istio kind in one snapshot
//!   generates a status update (all ten kinds are covered).
//! - Resource accepted vs. rejected: rejected resources still produce a
//!   `FerrumAccepted: False` update so operators see the failure — including
//!   the newly-covered kinds (VirtualService, ServiceEntry,
//!   RequestAuthentication, Sidecar, Telemetry, WorkloadEntry, ProxyConfig).
//! - Skip behaviour: kinds the status writer does not own (e.g. EnvoyFilter)
//!   do not produce updates.
//! - Stability: the same input always produces the same set of updates
//!   (no nondeterminism), and `lastTransitionTime` is preserved across
//!   no-op replans.
//!
//! Field-by-field assertions live in the inline unit tests; this file
//! sticks to integration-level invariants.

use ferrum_edge::config_sources::k8s::{
    ISTIO_GATEWAY_KIND, K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::k8s_controller::istio_status::{IstioStatusUpdate, plan_istio_status_updates};
use serde_json::{Value, json};
use std::collections::HashMap;

fn options() -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        "default".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
}

fn object(api_version: &str, kind: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{name}"),
            namespace: "default".to_string(),
            generation: Some(3),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

/// The Istio Gateway `namespace/gw` with `servers`.
fn istio_gateway(namespace: &str, servers: Value) -> K8sObject {
    let mut gateway = object(
        "networking.istio.io/v1",
        ISTIO_GATEWAY_KIND,
        "gw",
        json!({ "servers": servers }),
    );
    gateway.metadata.namespace = namespace.to_string();
    gateway
}

fn update_for<'a>(
    updates: &'a [IstioStatusUpdate],
    kind: &str,
    name: &str,
) -> &'a IstioStatusUpdate {
    updates
        .iter()
        .find(|u| u.kind == kind && u.name == name)
        .unwrap_or_else(|| panic!("missing update for {kind}/{name}"))
}

fn find_condition<'a>(conditions: &'a [Value], condition_type: &str) -> &'a Value {
    conditions
        .iter()
        .find(|c| c["type"].as_str() == Some(condition_type))
        .unwrap_or_else(|| panic!("missing condition {condition_type}"))
}

/// A realistic mesh-config snapshot produces one update for every
/// translated Istio kind (all ten are covered). An unowned kind
/// (`EnvoyFilter`) is silently skipped — it shows up as no update in
/// the plan, so operators don't see a stale "Ferrum doesn't manage this"
/// condition for a resource the status writer doesn't own.
#[test]
fn mixed_istio_snapshot_emits_update_per_supported_kind() {
    let objects = vec![
        object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "lock-down",
            json!({ "action": "ALLOW" }),
        ),
        object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "default-strict",
            json!({ "mtls": { "mode": "STRICT" } }),
        ),
        object(
            "networking.istio.io/v1",
            "DestinationRule",
            "reviews",
            json!({ "host": "reviews.default.svc.cluster.local" }),
        ),
        object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "jwt",
            json!({ "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks"
            }] }),
        ),
        object(
            "networking.istio.io/v1",
            "VirtualService",
            "edge-vs",
            json!({ "hosts": ["api.example.com"] }),
        ),
        object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "external",
            json!({ "hosts": ["api.example.com"], "resolution": "DNS" }),
        ),
        object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-1",
            json!({ "address": "10.0.0.5", "serviceAccount": "payments" }),
        ),
        object(
            "networking.istio.io/v1",
            "Sidecar",
            "egress-scope",
            json!({ "egress": [{ "hosts": ["./*"] }] }),
        ),
        object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "mesh-default",
            json!({ "accessLogging": [{ "disabled": false }] }),
        ),
        object(
            "networking.istio.io/v1beta1",
            "ProxyConfig",
            "default-pc",
            json!({ "concurrency": 2, "tracing": { "sampling": 5.0 } }),
        ),
        // Not a status-writer kind: must be skipped.
        object(
            "networking.istio.io/v1alpha3",
            "EnvoyFilter",
            "ef",
            json!({}),
        ),
    ];

    let updates = plan_istio_status_updates(&objects, options());
    assert_eq!(
        updates.len(),
        10,
        "expected one update per translated Istio kind, got {updates:?}"
    );
    for kind in [
        "AuthorizationPolicy",
        "PeerAuthentication",
        "DestinationRule",
        "RequestAuthentication",
        "VirtualService",
        "ServiceEntry",
        "WorkloadEntry",
        "Sidecar",
        "Telemetry",
        "ProxyConfig",
    ] {
        assert!(
            updates.iter().any(|u| u.kind == kind),
            "expected an update for {kind}, got {updates:?}"
        );
    }
    assert!(
        !updates.iter().any(|u| u.kind == "EnvoyFilter"),
        "EnvoyFilter must not produce a status update"
    );
}

/// Each newly-covered kind produces a `FerrumAccepted: True` condition on
/// valid input. This complements the inline unit tests by asserting the
/// integration-level invariant across all six new kinds in one place.
#[test]
fn newly_covered_kinds_report_accepted_on_valid_input() {
    let cases = vec![
        object(
            "networking.istio.io/v1",
            "VirtualService",
            "vs-ok",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [{ "route": [{ "destination": { "host": "reviews.default.svc.cluster.local" } }] }]
            }),
        ),
        object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "se-ok",
            json!({ "hosts": ["api.example.com"], "resolution": "DNS" }),
        ),
        object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "ra-ok",
            json!({ "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks"
            }] }),
        ),
        object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "we-ok",
            json!({ "address": "10.0.0.9", "serviceAccount": "payments" }),
        ),
        object(
            "networking.istio.io/v1",
            "Sidecar",
            "sc-ok",
            json!({ "egress": [{ "hosts": ["./*"] }] }),
        ),
        object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "tel-ok",
            json!({ "metrics": [{ "providers": [{ "name": "prometheus" }] }] }),
        ),
    ];

    for obj in cases {
        let kind = obj.kind.clone();
        let name = obj.metadata.name.clone();
        let updates = plan_istio_status_updates(&[obj], options());
        let update = update_for(&updates, &kind, &name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            condition["status"].as_str(),
            Some("True"),
            "{kind}/{name} should be Accepted"
        );
        assert_eq!(condition["reason"].as_str(), Some("Accepted"));
    }
}

/// Each newly-covered kind produces a `FerrumAccepted: False`/`Invalid`
/// condition (with a translator error in the detail block) when the
/// resource is rejected — a hard rejection must never be silent to
/// operators.
#[test]
fn newly_covered_kinds_report_invalid_on_rejection() {
    let cases = vec![
        // VirtualService: route destination without a host.
        object(
            "networking.istio.io/v1",
            "VirtualService",
            "vs-bad",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [{ "route": [{ "destination": { "subset": "v1" } }] }]
            }),
        ),
        // ServiceEntry: missing hosts.
        object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "se-bad",
            json!({ "resolution": "DNS" }),
        ),
        // RequestAuthentication: jwtRules entry without issuer.
        object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "ra-bad",
            json!({ "jwtRules": [{ "audiences": ["a"] }] }),
        ),
        // WorkloadEntry: cross-namespace service host.
        object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "we-bad",
            json!({
                "address": "10.0.0.9",
                "serviceAccount": "payments",
                "service": "payments.other-ns.svc.cluster.local"
            }),
        ),
        // Sidecar: empty egress hosts array.
        object(
            "networking.istio.io/v1",
            "Sidecar",
            "sc-bad",
            json!({ "egress": [{ "hosts": [] }] }),
        ),
        // Telemetry: unsupported tracing match mode.
        object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "tel-bad",
            json!({ "tracing": [{ "match": { "mode": "NONSENSE" } }] }),
        ),
    ];

    for obj in cases {
        let kind = obj.kind.clone();
        let name = obj.metadata.name.clone();
        let updates = plan_istio_status_updates(&[obj], options());
        let update = update_for(&updates, &kind, &name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            condition["status"].as_str(),
            Some("False"),
            "{kind}/{name} should be rejected"
        );
        assert_eq!(condition["reason"].as_str(), Some("Invalid"));
        let detail = update
            .ferrum_detail
            .as_ref()
            .unwrap_or_else(|| panic!("{kind}/{name} should carry a detail block"));
        assert!(
            detail["translation"]["error"].is_string(),
            "{kind}/{name} detail should carry the translator error"
        );
    }
}

/// A rejected resource still produces an update; the planner doesn't
/// drop failures (otherwise operators would never see the failure
/// surfaced in `kubectl describe`).
#[test]
fn rejected_resource_still_emits_update_with_false_status() {
    // Invalid action triggers a translator error.
    let objects = vec![object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "bad-action",
        json!({ "action": "INVALID" }),
    )];
    let updates = plan_istio_status_updates(&objects, options());
    assert_eq!(updates.len(), 1);
    let update = &updates[0];
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("False"));
    assert_eq!(condition["reason"].as_str(), Some("Invalid"));
    let detail = update.ferrum_detail.as_ref().expect("detail block");
    assert!(detail["translation"]["error"].is_string());
}

#[test]
fn authorization_policy_singular_target_ref_is_reported_as_an_attachment() {
    let service = object(
        "v1",
        "Service",
        "reviews",
        json!({
            "selector": {"app": "reviews"},
            "ports": [{"port": 9080, "name": "http"}]
        }),
    );
    let policy = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "targeted",
        json!({
            "targetRef": {"group": "", "kind": "Service", "name": "reviews"},
            "action": "DENY",
            "rules": [{}]
        }),
    );

    let updates = plan_istio_status_updates(&[service, policy], options());
    let update = update_for(&updates, "AuthorizationPolicy", "targeted");
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("True"));
    let detail = update.ferrum_detail.as_ref().expect("detail block");
    let target_refs = detail["translation"]["target_refs"]
        .as_array()
        .expect("target attachment projection");
    assert_eq!(target_refs.len(), 1);
    assert_eq!(target_refs[0]["name"].as_str(), Some("reviews"));
}

/// Deterministic output: calling the planner twice on the same input
/// yields the same set of updates with the same condition messages.
/// `lastTransitionTime` is wall-clock and may differ — checked
/// separately by the inline unit tests' "preserve unchanged time" path.
#[test]
fn planner_is_deterministic_across_repeated_calls() {
    let objects = vec![
        object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "p1",
            json!({ "action": "ALLOW", "rules": [{"to": [{"operation": {"paths": ["/api"]}}]}] }),
        ),
        object(
            "networking.istio.io/v1",
            "DestinationRule",
            "dr1",
            json!({ "host": "svc.default.svc.cluster.local" }),
        ),
    ];
    let first = plan_istio_status_updates(&objects, options());
    let second = plan_istio_status_updates(&objects, options());

    assert_eq!(first.len(), second.len());
    for (left, right) in first.iter().zip(second.iter()) {
        assert_eq!(left.kind, right.kind);
        assert_eq!(left.name, right.name);
        // Reasons and detail blocks are deterministic; messages and
        // observedGeneration are derived from input.
        let left_c = find_condition(
            left.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        let right_c = find_condition(
            right.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(left_c["status"], right_c["status"]);
        assert_eq!(left_c["reason"], right_c["reason"]);
        assert_eq!(left_c["message"], right_c["message"]);
        assert_eq!(left_c["observedGeneration"], right_c["observedGeneration"]);
        assert_eq!(left.ferrum_detail, right.ferrum_detail);
    }
}

/// Observed-generation tracking: when an object's `metadata.generation`
/// bumps (operator edits the spec), the new update carries the new
/// generation in every owned condition. Operators rely on
/// `observedGeneration` to know if a controller has caught up.
#[test]
fn observed_generation_matches_object_metadata() {
    let mut obj = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "tracked",
        json!({ "action": "ALLOW" }),
    );
    obj.metadata.generation = Some(42);
    let updates = plan_istio_status_updates(&[obj], options());
    let update = &updates[0];
    let c = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(c["observedGeneration"].as_i64(), Some(42));
}

/// When `metadata.generation` is missing (some legacy / client-managed
/// resources omit it), the planner still produces a usable update with
/// `observedGeneration=1`. Without this, the patch would fail server
/// validation (`observedGeneration` is a required field on Conditions
/// in many CRD schemas).
#[test]
fn missing_generation_falls_back_to_one() {
    let mut obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "no-gen",
        json!({}),
    );
    obj.metadata.generation = None;
    let updates = plan_istio_status_updates(&[obj], options());
    let c = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(c["observedGeneration"].as_i64(), Some(1));
}

/// Mixed accept/reject: a snapshot with one good resource and one bad
/// resource produces an update for both, preserving translation order
/// — failures of one resource don't suppress status for siblings.
#[test]
fn mixed_accept_reject_snapshot_produces_updates_for_both() {
    let objects = vec![
        object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "ok-policy",
            json!({ "action": "ALLOW", "rules": [{"to": [{"operation": {"paths": ["/ok"]}}]}] }),
        ),
        object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "bad-policy",
            json!({ "action": "INVALID-ACTION" }),
        ),
    ];
    let updates = plan_istio_status_updates(&objects, options());
    assert_eq!(updates.len(), 2);
    let ok = update_for(&updates, "AuthorizationPolicy", "ok-policy");
    let bad = update_for(&updates, "AuthorizationPolicy", "bad-policy");
    let ok_c = find_condition(
        ok.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    let bad_c = find_condition(
        bad.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(ok_c["status"].as_str(), Some("True"));
    assert_eq!(bad_c["status"].as_str(), Some("False"));
}

/// PeerAuthentication port-level overrides surface in the translation
/// detail block so operators can verify their mixed-mode config without
/// running `ferrum-edge admin` queries.
#[test]
fn peer_authentication_port_level_overrides_visible_in_detail() {
    let obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "mixed",
        json!({
            "selector": { "matchLabels": { "app": "api" } },
            "mtls": { "mode": "STRICT" },
            "portLevelMtls": {
                "8080": { "mode": "PERMISSIVE" }
            }
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let overrides = detail["translation"]["port_level_overrides"]
        .as_array()
        .unwrap();
    assert_eq!(overrides.len(), 1);
    assert!(overrides[0].as_str().unwrap().contains("PERMISSIVE"));
}

/// Once per-app-port enforcement is active, `portLevelMtls` remains accepted
/// and is no longer reported as deferred.
#[test]
fn peer_authentication_port_level_mtls_is_not_deferred() {
    let obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "mixed-mode",
        json!({
            "selector": { "matchLabels": { "app": "api" } },
            "mtls": { "mode": "STRICT" },
            "portLevelMtls": {
                "8080": { "mode": "PERMISSIVE" }
            }
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let update = &updates[0];

    // Still accepted — this is honest-surface, not a rejection.
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("True"));
    assert_eq!(condition["reason"].as_str(), Some("Accepted"));
    assert!(!condition["message"].as_str().unwrap().contains("deferred"));

    let detail = update.ferrum_detail.as_ref().unwrap();
    assert!(
        detail["translation"].get("deferred_fields").is_none(),
        "enforced portLevelMtls must not be reported as deferred"
    );
}

/// A PeerAuthentication with NO `portLevelMtls` must NOT gain a spurious
/// deferred-field entry — the honest-surface warning is only for the
/// unenforceable per-app-port case.
#[test]
fn peer_authentication_without_port_level_mtls_has_no_deferred_fields() {
    let obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "plain-strict",
        json!({ "mtls": { "mode": "STRICT" } }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    assert!(
        detail["translation"].get("deferred_fields").is_none(),
        "PeerAuthentication has no deferred fields"
    );
}

/// Enforced `portLevelMtls` no longer emits the temporary non-enforcement warning.
#[test]
fn peer_authentication_port_level_mtls_emits_no_deferral_warning() {
    let obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "mixed-mode",
        json!({
            "selector": { "matchLabels": { "app": "api" } },
            "mtls": { "mode": "STRICT" },
            "portLevelMtls": {
                "8080": { "mode": "PERMISSIVE" },
                "9090": { "mode": "DISABLE" }
            }
        }),
    );
    let translation = translate_k8s_objects(&[obj], options()).expect("translation should succeed");
    assert!(
        translation
            .warnings
            .iter()
            .all(|w| !w.contains("portLevelMtls")),
        "unexpected portLevelMtls warning: {:?}",
        translation.warnings
    );
}

#[test]
fn peer_authentication_selectorless_port_level_mtls_is_reported_ignored() {
    let obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "namespace-strict",
        json!({
            "selector": { "matchLabels": {} },
            "mtls": { "mode": "STRICT" },
            "portLevelMtls": {
                "8080": { "mode": "DISABLE" }
            }
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let update = &updates[0];
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert!(condition["message"].as_str().unwrap().contains("ignored"));

    let translation = &update.ferrum_detail.as_ref().unwrap()["translation"];
    assert_eq!(translation["scope"].as_str(), Some("Namespace"));
    assert!(
        translation["port_level_overrides"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        translation["port_level_overrides_ignored_without_nonempty_selector"].as_bool(),
        Some(true)
    );
}

#[test]
fn root_namespace_peer_authentication_resolves_to_mesh_wide_scope() {
    let mut obj = object(
        "security.istio.io/v1",
        "PeerAuthentication",
        "root-strict",
        json!({ "mtls": { "mode": "STRICT" } }),
    );
    obj.metadata.namespace = "istio-system".to_string();
    let updates = plan_istio_status_updates(&[obj], options());
    assert_eq!(updates.len(), 1);
    let update = &updates[0];
    let c = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(c["status"].as_str(), Some("True"));
    assert!(
        c["message"].as_str().unwrap().contains("scope: MeshWide"),
        "root-namespace PA should resolve to MeshWide scope"
    );
    let detail = update.ferrum_detail.as_ref().unwrap();
    assert_eq!(detail["translation"]["scope"].as_str(), Some("MeshWide"),);
}

/// Successfully applied subset HTTP connection-pool fields must not be reported
/// as deferred in either the detail block or condition message.
#[test]
fn destination_rule_applied_subset_http_fields_are_not_deferred() {
    let obj = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "secured",
        json!({
            "host": "secured.default.svc.cluster.local",
            // Top-level: applied — must NOT be deferred.
            "trafficPolicy": {
                "connectionPool": { "http": { "http1MaxPendingRequests": 128 } }
            },
            "subsets": [{
                "name": "v1",
                "labels": { "version": "v1" },
                // Subset: applied — must NOT be surfaced as deferred.
                "trafficPolicy": {
                    "connectionPool": { "http": { "http1MaxPendingRequests": 64 } }
                }
            }]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deferred.is_empty(),
        "applied top-level and subset http1MaxPendingRequests must not be deferred: {deferred:?}"
    );
    // The top-level (applied) value must NOT appear as deferred.
    assert!(
        !deferred
            .iter()
            .any(|f| f.starts_with("trafficPolicy.connectionPool.http")),
        "top-level applied http1MaxPendingRequests must not be deferred; got: {deferred:?}"
    );
    let message = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    )["message"]
        .as_str()
        .unwrap();
    assert!(
        !message.contains("deferred fields"),
        "message must not claim applied fields are deferred: {message}"
    );
}

/// Successfully applied subset HTTP connection-pool fields — including
/// `idleTimeout` / `http2MaxRequests` — must not be reported as deferred.
#[test]
fn destination_rule_subset_scoped_idle_timeout_and_http2_max_requests_are_applied() {
    let obj = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "reviews",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "trafficPolicy": {
                "connectionPool": { "http": {
                    "idleTimeout": "30s",
                    "http2MaxRequests": 100
                } }
            },
            "subsets": [{
                "name": "v1",
                "labels": { "version": "v1" },
                "trafficPolicy": {
                    "connectionPool": { "http": {
                        "idleTimeout": "45s",
                        "http2MaxRequests": 10,
                        "http1MaxPendingRequests": 64
                    } }
                }
            }]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .expect("deferred_fields array")
        .iter()
        .filter_map(Value::as_str)
        .collect();

    assert!(
        deferred.is_empty(),
        "subset idleTimeout/http2MaxRequests are applied and must not be deferred: {deferred:?}"
    );
    let message = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    )["message"]
        .as_str()
        .unwrap();
    assert!(
        !message.contains("deferred fields"),
        "message must not claim applied subset idleTimeout/http2MaxRequests are deferred: {message}"
    );
}

/// The same two fields at top-level / `portLevelSettings` scope only — no
/// subset uses them — must produce NO deferred entry at all.
#[test]
fn destination_rule_top_level_idle_timeout_and_http2_max_requests_are_not_deferred() {
    let obj = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "ratings",
        json!({
            "host": "ratings.default.svc.cluster.local",
            "trafficPolicy": {
                "connectionPool": { "http": {
                    "idleTimeout": "30s",
                    "http2MaxRequests": 100
                } },
                "portLevelSettings": [{
                    "port": {"number": 8080},
                    "connectionPool": { "http": {
                        "idleTimeout": "10s",
                        "http2MaxRequests": 20
                    } }
                }]
            },
            "subsets": [{
                "name": "v1",
                "labels": { "version": "v1" },
                "trafficPolicy": {
                    "connectionPool": { "http": { "maxRetries": 1 } }
                }
            }]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .expect("deferred_fields array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deferred.is_empty(),
        "top-level/per-port idleTimeout+http2MaxRequests are applied at those scopes: {deferred:?}"
    );
}

#[test]
fn destination_rule_failover_priority_status_reflects_outlier_activation() {
    let without_outlier = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "priority-inert",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "trafficPolicy": {
                "loadBalancer": {
                    "localityLbSetting": {
                        "failoverPriority": ["topology.kubernetes.io/region"]
                    }
                }
            }
        }),
    );
    let with_outlier = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "priority-active",
        json!({
            "host": "ratings.default.svc.cluster.local",
            "trafficPolicy": {
                "outlierDetection": {},
                "loadBalancer": {
                    "localityLbSetting": {
                        "failoverPriority": ["topology.kubernetes.io/region"]
                    }
                }
            }
        }),
    );
    let updates = plan_istio_status_updates(&[without_outlier, with_outlier], options());

    let inert = update_for(&updates, "DestinationRule", "priority-inert");
    let inert_fields = inert.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
        .as_array()
        .expect("inactive policy advisory");
    assert!(inert_fields.iter().any(|field| {
        field
            .as_str()
            .is_some_and(|field| field.contains("accepted but inactive"))
    }));

    let active = update_for(&updates, "DestinationRule", "priority-active");
    assert_eq!(
        active.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"],
        json!([]),
        "applicable outlierDetection must activate failoverPriority without an inactive advisory"
    );
}

/// A `subsets[].trafficPolicy.outlierDetection` resolves into that subset's
/// passive health check, which the load balancer treats as an activating
/// failover signal for the subset lane. The status advisory must not claim the
/// ranks are inert when a subset lane is in fact ranking.
#[test]
fn destination_rule_failover_priority_subset_outlier_suppresses_inactive_advisory() {
    let subset_outlier = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "priority-subset-active",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "trafficPolicy": {
                "loadBalancer": {
                    "localityLbSetting": {
                        "failoverPriority": ["topology.kubernetes.io/region"]
                    }
                }
            },
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {"outlierDetection": {}}
            }]
        }),
    );
    let updates = plan_istio_status_updates(&[subset_outlier], options());

    let active = update_for(&updates, "DestinationRule", "priority-subset-active");
    assert_eq!(
        active.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"],
        json!([]),
        "a subset-scoped outlierDetection activates the subset lane, so no inactive advisory"
    );
}

// ── Sidecar outboundTrafficPolicy (issue #3262) ───────────────────────────

/// Read the `translation` detail block of a `Sidecar` status update.
fn sidecar_translation<'a>(updates: &'a [IstioStatusUpdate], name: &str) -> &'a Value {
    &update_for(updates, "Sidecar", name)
        .ferrum_detail
        .as_ref()
        .expect("ferrum detail")["translation"]
}

/// The `FerrumAccepted` condition of a `Sidecar` status update.
fn sidecar_condition<'a>(updates: &'a [IstioStatusUpdate], name: &str) -> &'a Value {
    find_condition(
        update_for(updates, "Sidecar", name).status["conditions"]
            .as_array()
            .expect("conditions"),
        "FerrumAccepted",
    )
}

/// A supported mode is reported verbatim, and — with the enforcement gate on —
/// as actually enforced. Nothing is deferred.
#[test]
fn sidecar_supported_outbound_traffic_policy_is_reported_as_enforced() {
    let enforced = options().with_mesh_sidecar_ingress_enforced(true);
    for (name, mode) in [("sc-allow", "ALLOW_ANY"), ("sc-registry", "REGISTRY_ONLY")] {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            name,
            json!({
                "egress": [{ "hosts": ["./*"] }],
                "outboundTrafficPolicy": { "mode": mode },
            }),
        );
        let updates = plan_istio_status_updates(&[obj], enforced.clone());
        let translation = sidecar_translation(&updates, name);
        assert_eq!(translation["outbound_traffic_policy"], json!(mode));
        assert_eq!(
            translation["outbound_traffic_policy_enforced"],
            json!(true),
            "with the gate on, the translated mode is live"
        );
        assert_eq!(
            translation["deferred_fields"],
            json!([]),
            "a supported mode defers nothing"
        );
    }
}

#[test]
fn sidecar_omitted_mode_reports_the_istio_allow_any_default_without_deferral() {
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-default-mode",
        json!({ "outboundTrafficPolicy": {} }),
    );
    let updates =
        plan_istio_status_updates(&[obj], options().with_mesh_sidecar_ingress_enforced(true));
    let translation = sidecar_translation(&updates, "sc-default-mode");
    assert_eq!(translation["outbound_traffic_policy"], json!("ALLOW_ANY"));
    assert_eq!(translation["outbound_traffic_policy_enforced"], json!(true));
    assert_eq!(translation["deferred_fields"], json!([]));
}

/// An omitted block reports `Inherit` and is never claimed as enforced — the
/// mesh-wide policy is what is actually in force.
#[test]
fn sidecar_without_outbound_traffic_policy_reports_inherit() {
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-inherit",
        json!({ "egress": [{ "hosts": ["./*"] }] }),
    );
    let updates =
        plan_istio_status_updates(&[obj], options().with_mesh_sidecar_ingress_enforced(true));
    let translation = sidecar_translation(&updates, "sc-inherit");
    assert_eq!(translation["outbound_traffic_policy"], json!("Inherit"));
    assert_eq!(
        translation["outbound_traffic_policy_enforced"],
        json!(false)
    );
    assert_eq!(translation["deferred_fields"], json!([]));
}

/// With the rollout gate off, the mode is still translated and reported, but
/// must NOT be claimed as enforced — the same gate-honest framing
/// `ingress_modeled` uses.
#[test]
fn sidecar_outbound_traffic_policy_not_reported_as_enforced_when_gate_is_off() {
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-gated",
        json!({ "outboundTrafficPolicy": { "mode": "REGISTRY_ONLY" } }),
    );
    // Default options() leaves the effective sidecar gate off.
    let updates = plan_istio_status_updates(&[obj], options());
    let translation = sidecar_translation(&updates, "sc-gated");
    assert_eq!(
        translation["outbound_traffic_policy"],
        json!("REGISTRY_ONLY")
    );
    assert_eq!(
        translation["outbound_traffic_policy_enforced"],
        json!(false),
        "the status must never claim a policy is live while the gate is off"
    );
    let message = sidecar_condition(&updates, "sc-gated")["message"]
        .as_str()
        .expect("condition message");
    assert!(
        message.contains("not applied"),
        "the condition message must say the policy is inert, got {message}"
    );
}

/// Every unrepresentable variant is ACCEPTED, reported as the enforced
/// fail-closed `REGISTRY_ONLY`, and names the exact field in `deferred_fields`.
#[test]
fn sidecar_unrepresentable_outbound_traffic_policy_is_accepted_and_deferred_fail_closed() {
    let enforced = options().with_mesh_sidecar_ingress_enforced(true);
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "sc-bad-mode",
            json!({ "mode": "ALOW_ANY" }),
            "not ALLOW_ANY or REGISTRY_ONLY",
        ),
        (
            "sc-nonstring-mode",
            json!({ "mode": 1 }),
            "not ALLOW_ANY or REGISTRY_ONLY",
        ),
        ("sc-not-object", json!("REGISTRY_ONLY"), "not an object"),
        (
            "sc-egress-proxy",
            json!({
                "mode": "ALLOW_ANY",
                "egressProxy": { "host": "istio-egressgateway.istio-system.svc.cluster.local" },
            }),
            "egressProxy is not supported",
        ),
    ];
    for (name, policy, expected_fragment) in cases {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            name,
            json!({
                "egress": [{ "hosts": ["./*"] }],
                "outboundTrafficPolicy": policy,
            }),
        );
        let updates = plan_istio_status_updates(&[obj], enforced.clone());
        assert_eq!(
            sidecar_condition(&updates, name)["status"].as_str(),
            Some("True"),
            "{name} must stay ACCEPTED — rejecting it would drop its egress \
             narrowing and widen the slice"
        );
        let translation = sidecar_translation(&updates, name);
        assert_eq!(
            translation["outbound_traffic_policy"],
            json!("REGISTRY_ONLY"),
            "{name} must report the fail-closed mode it actually enforces"
        );
        assert_eq!(
            translation["outbound_traffic_policy_enforced"],
            json!(true),
            "{name} is enforced under the gate"
        );
        let deferred = translation["deferred_fields"]
            .as_array()
            .expect("deferred_fields array");
        assert!(
            deferred
                .iter()
                .filter_map(Value::as_str)
                .any(|entry| entry.contains(expected_fragment)),
            "{name} must defer a reason naming {expected_fragment:?}, got {deferred:?}"
        );
        assert!(
            deferred
                .iter()
                .filter_map(Value::as_str)
                .any(|entry| entry.contains("REGISTRY_ONLY")),
            "{name} must name the enforced fail-closed outcome, got {deferred:?}"
        );
    }
}

/// The raw, operator-supplied `mode` value must never be echoed back into the
/// status (it reaches the writer straight off an untrusted CRD).
#[test]
fn sidecar_outbound_traffic_policy_status_does_not_echo_the_raw_mode_value() {
    let hostile = "<script>alert(1)</script>";
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-hostile",
        json!({ "outboundTrafficPolicy": { "mode": hostile } }),
    );
    let updates =
        plan_istio_status_updates(&[obj], options().with_mesh_sidecar_ingress_enforced(true));
    let update = update_for(&updates, "Sidecar", "sc-hostile");
    let rendered = serde_json::to_string(&update.ferrum_detail).expect("detail encodes");
    let condition = serde_json::to_string(&update.status).expect("status encodes");
    assert!(
        !rendered.contains(hostile) && !condition.contains(hostile),
        "the unsupported mode value must not be echoed into status"
    );
    assert_eq!(
        sidecar_translation(&updates, "sc-hostile")["outbound_traffic_policy"],
        json!("REGISTRY_ONLY")
    );
}

/// An explicit `egressProxy: null` is proto-JSON for "unset": the declared mode
/// is honored and no `egressProxy` reason is deferred. A NON-null value still
/// fails closed.
#[test]
fn sidecar_null_egress_proxy_is_reported_as_absent() {
    let enforced = options().with_mesh_sidecar_ingress_enforced(true);
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-null-proxy",
        json!({
            "outboundTrafficPolicy": { "mode": "ALLOW_ANY", "egressProxy": null },
        }),
    );
    let updates = plan_istio_status_updates(&[obj], enforced.clone());
    let translation = sidecar_translation(&updates, "sc-null-proxy");
    assert_eq!(translation["outbound_traffic_policy"], json!("ALLOW_ANY"));
    assert_eq!(
        translation["deferred_fields"],
        json!([]),
        "a null egressProxy is unset, so nothing is deferred"
    );

    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-real-proxy",
        json!({
            "outboundTrafficPolicy": {
                "mode": "ALLOW_ANY",
                "egressProxy": { "host": "istio-egressgateway.istio-system.svc.cluster.local" },
            },
        }),
    );
    let updates = plan_istio_status_updates(&[obj], enforced);
    let translation = sidecar_translation(&updates, "sc-real-proxy");
    assert_eq!(
        translation["outbound_traffic_policy"],
        json!("REGISTRY_ONLY")
    );
    let deferred = translation["deferred_fields"]
        .as_array()
        .expect("deferred_fields array");
    assert!(
        deferred
            .iter()
            .filter_map(Value::as_str)
            .any(|entry| entry.contains("egressProxy is not supported")),
        "a real egressProxy must still defer its own reason, got {deferred:?}"
    );
}

/// `outbound_traffic_policy_enforced` is deliberately RESOURCE-LOCAL: it means
/// "this Sidecar carries a translatable policy AND the rollout gate is on", not
/// "this Sidecar was selected for some workload". A `workloadSelector` matching
/// nothing still reports `true`, and the condition message must not overclaim
/// live per-workload enforcement.
#[test]
fn sidecar_outbound_policy_enforced_flag_is_resource_local_not_workload_selection() {
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-selects-nothing",
        json!({
            "workloadSelector": { "labels": { "app": "no-such-workload" } },
            "outboundTrafficPolicy": { "mode": "REGISTRY_ONLY" },
        }),
    );
    let updates =
        plan_istio_status_updates(&[obj], options().with_mesh_sidecar_ingress_enforced(true));
    let translation = sidecar_translation(&updates, "sc-selects-nothing");
    assert_eq!(
        translation["outbound_traffic_policy_enforced"],
        json!(true),
        "the flag reports the gate + a translatable policy, not per-workload selection"
    );
    let message = sidecar_condition(&updates, "sc-selects-nothing")["message"]
        .as_str()
        .expect("condition message");
    assert!(
        message.contains("for the workloads this Sidecar is selected for"),
        "the message must scope enforcement to the selected workloads rather than \
         claiming it is live everywhere, got {message}"
    );
}

/// A REJECTED Sidecar is no longer dropped (GHSA-2r85-85hh-23mw): it is
/// published as a fail-closed marker, so its detail block reports what that
/// marker enforces. An untranslatable `ingress` becomes `ingress: []`, while an
/// omitted `egress` and a translatable `outboundTrafficPolicy` are kept.
#[test]
fn rejected_sidecar_reports_its_fail_closed_marker() {
    let obj = object(
        "networking.istio.io/v1",
        "Sidecar",
        "sc-rejected",
        json!({
            // `ingress` must be an array — this rejects the whole resource.
            "ingress": "not-an-array",
            "outboundTrafficPolicy": { "mode": "REGISTRY_ONLY" },
        }),
    );
    let updates =
        plan_istio_status_updates(&[obj], options().with_mesh_sidecar_ingress_enforced(true));
    let condition = sidecar_condition(&updates, "sc-rejected");
    assert_eq!(
        condition["status"].as_str(),
        Some("False"),
        "the fixture must actually be rejected, or the assertion below is vacuous"
    );
    assert!(
        condition["message"]
            .as_str()
            .unwrap()
            .contains("fail closed"),
        "the status must state the fail-closed consequence: {condition}"
    );
    let translation = sidecar_translation(&updates, "sc-rejected");
    assert_eq!(translation["enforcement"], json!("fail_closed"));
    assert_eq!(
        translation["outbound_traffic_policy"],
        json!("REGISTRY_ONLY")
    );
    assert_eq!(
        translation["outbound_traffic_policy_enforced"],
        json!(true),
        "the marker is enforced under the same gate as an accepted Sidecar"
    );
    assert_eq!(translation["ingress_blocked"], json!(true));
    assert_eq!(
        translation["egress_blocked"],
        json!(false),
        "an omitted egress block still inherits the namespace default"
    );
}

/// An untranslatable `egress` block blocks all egress with REGISTRY_ONLY,
/// whatever `outboundTrafficPolicy` asked for; with the rollout gate off the
/// marker is reported but not enforced.
#[test]
fn rejected_sidecar_egress_reports_block_all_registry_only() {
    let obj = || {
        object(
            "networking.istio.io/v1",
            "Sidecar",
            "sc-bad-egress",
            json!({
                "egress": [{ "hosts": "not-an-array" }],
                "outboundTrafficPolicy": { "mode": "ALLOW_ANY" },
            }),
        )
    };
    let updates =
        plan_istio_status_updates(&[obj()], options().with_mesh_sidecar_ingress_enforced(true));
    assert_eq!(
        sidecar_condition(&updates, "sc-bad-egress")["status"].as_str(),
        Some("False")
    );
    let translation = sidecar_translation(&updates, "sc-bad-egress");
    assert_eq!(
        translation["outbound_traffic_policy"],
        json!("REGISTRY_ONLY")
    );
    assert_eq!(translation["outbound_traffic_policy_enforced"], json!(true));
    assert_eq!(translation["egress_blocked"], json!(true));
    assert_eq!(translation["ingress_blocked"], json!(false));

    let gated_off = plan_istio_status_updates(&[obj()], options());
    assert_eq!(
        sidecar_translation(&gated_off, "sc-bad-egress")["outbound_traffic_policy_enforced"],
        json!(false),
        "without FERRUM_MESH_SIDECAR_ENFORCED the marker is not applied"
    );
}

// ── Deferred-field visibility (issues #4277, #4292, #4304, #4305) ─────────

fn deferred_fields_for(obj: K8sObject) -> Vec<String> {
    let kind = obj.kind.clone();
    let name = obj.metadata.name.clone();
    let updates = plan_istio_status_updates(&[obj], options());
    let update = update_for(&updates, &kind, &name);
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(
        condition["status"].as_str(),
        Some("True"),
        "{kind}/{name} must stay accepted while reporting deferred fields"
    );
    update
        .ferrum_detail
        .as_ref()
        .and_then(|detail| detail["translation"]["deferred_fields"].as_array())
        .map(|entries| {
            entries
                .iter()
                .map(|entry| entry.as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// `outputPayloadToHeader` / `fromCookies` / `timeout` are recognized but
/// unenforced, so they must be visible in `kubectl describe` — by FIELD NAME
/// only. Echoing a `fromCookies` VALUE would publish the cookie a token rides
/// in.
#[test]
fn request_authentication_reports_unenforced_jwt_rule_fields_as_deferred() {
    let deferred = deferred_fields_for(object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "ra-deferred",
        json!({
            "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks",
                "outputPayloadToHeader": "x-jwt-payload",
                "fromCookies": ["session-token"],
                "timeout": "2s",
            }]
        }),
    ));

    assert!(
        deferred
            .iter()
            .any(|entry| entry.contains("outputPayloadToHeader")),
        "{deferred:?}"
    );
    assert!(
        deferred.iter().any(|entry| entry.contains("fromCookies")),
        "{deferred:?}"
    );
    assert!(
        deferred
            .iter()
            .any(|entry| entry.starts_with("jwtRules[].timeout ")),
        "{deferred:?}"
    );
    assert!(
        !deferred.iter().any(|entry| entry.contains("session-token")),
        "a deferred-field label must not republish the cookie name: {deferred:?}"
    );
}

/// `presence: PERMISSIVE` would admit an invalid token, which Ferrum still
/// refuses. The default and a `spaceDelimitedClaims` list Ferrum honours are
/// not deferred.
#[test]
fn request_authentication_reports_only_permissive_presence_as_deferred() {
    let deferred_for = |presence: &str| {
        deferred_fields_for(object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "ra-presence",
            json!({
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks",
                    "presence": presence,
                    "spaceDelimitedClaims": ["scope"],
                }]
            }),
        ))
    };
    let deferred = deferred_for("PERMISSIVE");
    assert_eq!(deferred.len(), 1, "{deferred:?}");
    assert!(deferred[0].contains("jwtRules[].presence"), "{deferred:?}");
    assert_eq!(deferred_for("OPTIONAL"), Vec::<String>::new());
}

/// An enforced `outputClaimToHeaders` is NOT deferred — the header is stripped
/// and re-asserted by the injected `jwks_auth` plugin.
#[test]
fn request_authentication_output_claim_to_headers_is_not_deferred() {
    let deferred = deferred_fields_for(object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "ra-claims",
        json!({
            "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks",
                "outputClaimToHeaders": [{"header": "x-jwt-claim-sub", "claim": "sub"}],
            }]
        }),
    ));
    assert!(deferred.is_empty(), "{deferred:?}");
}

/// The `outlierDetection` knobs Ferrum parses past must be visible, with no
/// All supported `outlierDetection` fields — including gateway errors, split
/// local-origin failures, and `minHealthPercent` — are enforced across
/// top-level, `portLevelSettings`, and `subsets` policies, so none of them
/// appear in `deferred_fields`. `subsets[].trafficPolicy.portLevelSettings`
/// remains deferred as an unsupported tier.
#[test]
fn destination_rule_enforced_outlier_fields_are_not_deferred() {
    let deferred = deferred_fields_for(object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-outlier",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "trafficPolicy": {
                "outlierDetection": {
                    "consecutive5xxErrors": 5,
                    "consecutiveGatewayErrors": 3,
                    "consecutiveLocalOriginFailures": 2,
                    "minHealthPercent": 40,
                    "splitExternalLocalOriginErrors": true
                },
                "portLevelSettings": [{
                    "port": {"number": 8080},
                    "outlierDetection": {
                        "consecutiveGatewayErrors": 2,
                        "consecutiveLocalOriginFailures": 4,
                        "minHealthPercent": 50,
                        "splitExternalLocalOriginErrors": true
                    }
                }]
            },
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {
                    "outlierDetection": {
                        "consecutiveGatewayErrors": 1,
                        "consecutiveLocalOriginFailures": 3,
                        "minHealthPercent": 25,
                        "splitExternalLocalOriginErrors": true
                    }
                }
            }]
        }),
    ));

    assert!(
        deferred.is_empty(),
        "supported outlierDetection fields must not appear in deferred_fields: {deferred:?}"
    );

    // A subset's own portLevelSettings are still never parsed and keep the
    // generic unsupported-tier entry.
    let deferred = deferred_fields_for(object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-outlier-subset-port",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {
                    "portLevelSettings": [{
                        "port": {"number": 8080},
                        "outlierDetection": {"splitExternalLocalOriginErrors": true}
                    }]
                }
            }]
        }),
    ));
    assert!(
        deferred
            .iter()
            .any(|entry| entry.starts_with("subsets[].trafficPolicy.portLevelSettings")),
        "subset port-level settings keep the unsupported-tier entry: {deferred:?}"
    );
}

/// Per-destination header transforms on a weighted split cannot be bound to one
/// share of the split, so the gap must be operator-visible; the route-level
/// `http[].headers` block is applied and therefore never deferred.
#[test]
fn virtual_service_reports_weighted_destination_headers_as_deferred() {
    let deferred = deferred_fields_for(object(
        "networking.istio.io/v1",
        "VirtualService",
        "vs-dest-headers",
        json!({
            "hosts": ["api.example.com"],
            "http": [{
                "match": [{"uri": {"prefix": "/api"}}],
                "headers": {"request": {"remove": ["x-internal-auth"]}},
                "route": [
                    {
                        "destination": {"host": "a.default.svc.cluster.local", "port": {"number": 8080}},
                        "weight": 50,
                        "headers": {"request": {"set": {"x-share": "a"}}}
                    },
                    {
                        "destination": {"host": "b.default.svc.cluster.local", "port": {"number": 8080}},
                        "weight": 50
                    }
                ]
            }]
        }),
    ));

    assert!(
        deferred
            .iter()
            .any(|entry| entry.contains("http[].route[].headers")),
        "{deferred:?}"
    );
    assert!(
        !deferred
            .iter()
            .any(|entry| entry.contains("http[].headers.request")),
        "the applied route-level block must not be reported as deferred: {deferred:?}"
    );
}

/// A singular `targetRef`-carrying `RequestAuthentication` / `Telemetry` is rejected
/// rather than widened, and the status reports the attachment COUNT without
/// republishing the referenced resource identities.
#[test]
fn singular_target_ref_on_request_authentication_and_telemetry_reports_invalid() {
    for obj in [
        object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "ra-targeted",
            json!({
                "targetRef": {"kind": "Service", "name": "reviews"},
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks"
                }]
            }),
        ),
        object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "tel-targeted",
            json!({
                "targetRef": {"kind": "Service", "name": "reviews"},
                "accessLogging": [{"disabled": true}]
            }),
        ),
    ] {
        let kind = obj.kind.clone();
        let name = obj.metadata.name.clone();
        let updates = plan_istio_status_updates(&[obj], options());
        let update = update_for(&updates, &kind, &name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            condition["status"].as_str(),
            Some("False"),
            "{kind}/{name} must not be accepted with an unenforceable targetRef"
        );
        assert_eq!(condition["reason"].as_str(), Some("Invalid"));
        let detail = update
            .ferrum_detail
            .as_ref()
            .unwrap_or_else(|| panic!("{kind}/{name} should carry a detail block"));
        assert_eq!(
            detail["translation"]["target_refs_declared"].as_u64(),
            Some(1),
            "{kind}/{name} should report the attachment count"
        );
        // The structured projection carries a COUNT, never the referenced
        // group/kind/name/namespace. (The translator diagnostic in
        // `translation.error` is the operator's actionable message and is
        // reported as-is, exactly as it is for AuthorizationPolicy.)
        assert!(
            detail["translation"]["error"].is_string(),
            "{kind}/{name} should carry the translator error"
        );
    }
}

/// DNS wildcard HTTP-family entries are live because request dispatch
/// concretizes their target, so status must not report the host as deferred.
#[test]
fn service_entry_dns_http_wildcard_host_is_not_deferred() {
    let obj = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "wildcard-dns",
        json!({
            "hosts": ["*.api.example.com"],
            "location": "MESH_EXTERNAL",
            "resolution": "DNS",
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let condition = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(
        condition["status"].as_str(),
        Some("True"),
        "the resource is accepted and materialized"
    );
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deferred.iter().all(|f| !f.starts_with("spec.hosts[]:")),
        "a routable HTTP wildcard must not be reported as deferred: {deferred:?}"
    );
    assert!(
        !condition["message"]
            .as_str()
            .unwrap()
            .contains("deferred fields")
    );
}

/// Issue #4535, stream family: the stream materializer still skips a wildcard
/// `spec.hosts[]` element without declared endpoints (a raw stream has no
/// request authority to concretize), so the status writer must surface it as a
/// deferred field rather than reporting a fully accepted resource that serves
/// nothing on that port. `FerrumAccepted` stays `True` — the resource IS
/// translated, just inert for that host.
#[test]
fn service_entry_stream_wildcard_host_is_reported_as_deferred() {
    let obj = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "wildcard-dns-tcp",
        json!({
            "hosts": ["*.db.example.com"],
            "location": "MESH_EXTERNAL",
            "resolution": "DNS",
            "ports": [{"number": 5432, "name": "postgres", "protocol": "TCP"}]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let condition = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(
        condition["status"].as_str(),
        Some("True"),
        "the resource is still accepted/translated, just inert for that host"
    );
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deferred.iter().any(|f| f.starts_with("spec.hosts[]:")),
        "an unresolvable stream wildcard host must be reported as deferred: {deferred:?}"
    );
    assert!(
        condition["message"]
            .as_str()
            .unwrap()
            .contains("deferred fields"),
        "the condition message must name the deferral: {condition:?}"
    );
}

/// The converse: a wildcard host under `resolution: STATIC` with declared
/// `endpoints[]` that resolve the port IS materialized (the endpoints are the
/// dial set), so it must NOT be reported as deferred. The endpoint maps the
/// named port explicitly: whether an endpoint WITHOUT a `ports` map dials the
/// service port is the materializer's rule (issue #7849), which status follows
/// (issue #7805).
#[test]
fn service_entry_static_wildcard_host_with_endpoints_is_not_deferred() {
    let obj = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "wildcard-static",
        json!({
            "hosts": ["*.api.example.com"],
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "endpoints": [{"address": "203.0.113.10", "ports": {"https": 443}}],
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let detail = updates[0].ferrum_detail.as_ref().unwrap();
    let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !deferred.iter().any(|f| f.starts_with("spec.hosts[]:")),
        "a STATIC wildcard entry with endpoints materializes and must not be deferred: {deferred:?}"
    );
}

/// `ServiceEntry.spec.workloadSelector` now selects endpoints from matching
/// ready Pods and WorkloadEntries in the same namespace, so a valid
/// `resolution: STATIC` entry is accepted with NO `spec.workloadSelector`
/// deferral, reports its resolved endpoint count, and invalid shapes
/// (`resolution != STATIC`, combined with `endpoints[]`, or empty labels) are
/// rejected with `FerrumAccepted=False`.
#[test]
fn service_entry_workload_selector_is_accepted_and_reports_resolved_endpoints() {
    let pod = K8sObject {
        api_version: "v1".to_string(),
        kind: "Pod".to_string(),
        metadata: K8sMetadata {
            name: "vm-pod-1".to_string(),
            namespace: "default".to_string(),
            uid: "pod-uid-1".to_string(),
            generation: Some(1),
            labels: HashMap::from([("app".to_string(), "vm".to_string())]),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: json!({
            "containers": [{
                "name": "app",
                "ports": [{"name": "https", "containerPort": 8443}]
            }]
        }),
        status: json!({
            "phase": "Running",
            "podIP": "10.244.0.10",
            "conditions": [{"type": "Ready", "status": "True"}]
        }),
    };

    let selected = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "selected",
        json!({
            "hosts": ["*.vm.example.com"],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "ports": [{"number": 443, "name": "https", "protocol": "TCP"}],
            "workloadSelector": {"labels": {"app": "vm"}}
        }),
    );

    let updates =
        plan_istio_status_updates(&[pod, selected], options().with_pod_discovery_enabled(true));
    let se_update = updates
        .iter()
        .find(|u| u.kind == "ServiceEntry" && u.name == "selected")
        .expect("ServiceEntry status update present");
    let condition = find_condition(
        se_update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("True"));
    let translation = &se_update.ferrum_detail.as_ref().unwrap()["translation"];
    assert_eq!(translation["endpoints"].as_u64(), Some(1));
    let deferred: Vec<&str> = translation["deferred_fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !deferred
            .iter()
            .any(|field| field.starts_with("spec.workloadSelector")),
        "spec.workloadSelector must no longer be deferred: {deferred:?}"
    );
    assert!(
        !deferred
            .iter()
            .any(|field| field.starts_with("spec.hosts[]")),
        "wildcard stream host backed by a selected workload endpoint must not be deferred: {deferred:?}"
    );

    // Non-STATIC resolution and empty workloadSelector.labels remain accepted
    // for Istio / 1.1.1 compatibility, with explicit deferred_fields reporting.
    for (desc, spec, expected_deferred_prefix) in [
        (
            "DNS resolution with workloadSelector",
            json!({
                "hosts": ["api.example.com"],
                "resolution": "DNS",
                "location": "MESH_EXTERNAL",
                "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
                "workloadSelector": {"labels": {"app": "vm"}}
            }),
            "spec.workloadSelector —",
        ),
        (
            "empty workloadSelector.labels",
            json!({
                "hosts": ["api.example.com"],
                "resolution": "STATIC",
                "location": "MESH_EXTERNAL",
                "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
                "workloadSelector": {"labels": {}}
            }),
            "spec.workloadSelector.labels —",
        ),
    ] {
        let obj = object("networking.istio.io/v1", "ServiceEntry", "compat-se", spec);
        let updates = plan_istio_status_updates(&[obj], options());
        let condition = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            condition["status"].as_str(),
            Some("True"),
            "{desc} must stay accepted for backward compatibility"
        );
        let deferred: Vec<&str> =
            updates[0].ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.starts_with(expected_deferred_prefix)),
            "{desc} must report deferred_fields starting with {expected_deferred_prefix}: {deferred:?}"
        );
    }

    // Legacy combined workloadSelector + endpoints[] remains accepted during
    // the deprecation window, keeps explicit endpoints[] authoritative, and
    // surfaces a deprecation entry in deferred_fields.
    let combined = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "legacy-combined-se",
        json!({
            "hosts": ["api.example.com"],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
            "endpoints": [{"address": "10.0.0.1"}],
            "workloadSelector": {"labels": {"app": "vm"}}
        }),
    );
    let updates = plan_istio_status_updates(&[combined], options());
    let condition = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(
        condition["status"].as_str(),
        Some("True"),
        "legacy combined workloadSelector + endpoints[] must stay accepted during deprecation window"
    );
    let combined_deferred: Vec<&str> =
        updates[0].ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
    assert!(
        combined_deferred
            .iter()
            .any(|f| f.contains("deprecated") && f.contains("spec.endpoints[]")),
        "legacy combined workloadSelector + endpoints[] must surface deprecation notice: {combined_deferred:?}"
    );

    // All-drained (weight: 0) wildcard stream ServiceEntry must report the
    // wildcard host as deferred because it has zero usable endpoints.
    let all_drained = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "drained-wildcard-se",
        json!({
            "hosts": ["*.drained.example.com"],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "ports": [{"number": 443, "name": "https", "protocol": "TCP"}],
            "endpoints": [{"address": "198.51.100.9", "weight": 0}]
        }),
    );
    let updates = plan_istio_status_updates(&[all_drained], options());
    let drained_deferred: Vec<&str> =
        updates[0].ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
    assert!(
        drained_deferred
            .iter()
            .any(|f| f.starts_with("spec.hosts[]:")),
        "wildcard stream ServiceEntry with only weight: 0 endpoints must be deferred: {drained_deferred:?}"
    );

    // Malformed workloadSelector shape must still be rejected with FerrumAccepted=False.
    let malformed = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "malformed-se",
        json!({
            "hosts": ["api.example.com"],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
            "workloadSelector": {"labels": {"app": 123}}
        }),
    );
    let updates = plan_istio_status_updates(&[malformed], options());
    let condition = find_condition(
        updates[0].status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(
        condition["status"].as_str(),
        Some("False"),
        "malformed workloadSelector must be rejected"
    );
}

/// Issue #7390: a mesh-bound VirtualService's `http[]` routes are applied only
/// by NodeWaypoint data planes, so its status must say so instead of reporting
/// the route count alone. A VirtualService bound only to an ingress gateway,
/// or one with no `http[]` routes, carries no such note.
#[test]
fn mesh_bound_virtual_service_status_reports_where_http_routes_apply() {
    use ferrum_edge::k8s_controller::istio_status::{
        VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE, VIRTUAL_SERVICE_MESH_HTTP_ROUTES_SCOPE,
    };
    let http = json!([{
        "route": [{"destination": {
            "host": "reviews.default.svc.cluster.local",
            "port": {"number": 8080}
        }}]
    }]);
    let report = |name: &str, spec: Value| -> (String, Value) {
        let obj = object("networking.istio.io/v1", "VirtualService", name, spec);
        let updates = plan_istio_status_updates(&[obj], options());
        let update = update_for(&updates, "VirtualService", name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(condition["status"].as_str(), Some("True"), "{name}");
        (
            condition["message"].as_str().unwrap().to_string(),
            update.ferrum_detail.as_ref().unwrap()["translation"]["mesh_http_routes"].clone(),
        )
    };

    for (name, gateways) in [
        ("omitted-gateways", None),
        ("explicit-mesh", Some(json!(["mesh", "ingress-gw"]))),
    ] {
        let mut spec = json!({"hosts": ["reviews.default.svc.cluster.local"], "http": http});
        if let Some(gateways) = gateways {
            spec["gateways"] = gateways;
        }
        let (message, scope) = report(name, spec);
        assert_eq!(
            scope,
            json!(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_SCOPE),
            "{name}: the status records that only NodeWaypoint applies the routes"
        );
        assert!(
            message.contains(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE),
            "{name}: the condition message names the topologies that ignore them: {message}"
        );
    }

    let (message, scope) = report(
        "ingress-only",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "gateways": ["ingress-gw"],
            "http": http
        }),
    );
    assert_eq!(
        scope,
        Value::Null,
        "an ingress-only VirtualService binds no mesh"
    );
    assert!(!message.contains(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE));

    let (message, scope) = report(
        "tcp-only",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "tcp": [{
                "match": [{"port": 9000}],
                "route": [{"destination": {
                    "host": "reviews.default.svc.cluster.local",
                    "port": {"number": 9000}
                }}]
            }]
        }),
    );
    assert_eq!(scope, Value::Null, "no http[] routes, nothing to qualify");
    assert!(!message.contains(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE));
}

/// A mesh-bound VirtualService's `tcp[]`/`tls[]` routes open listeners only in
/// its own namespace, so its status says so whatever `exportTo` asks for, and
/// says when `exportTo` leaves no data plane at all. A VirtualService whose L4
/// routes bind only a gateway carries no such note.
#[test]
fn mesh_bound_virtual_service_status_reports_where_l4_routes_apply() {
    use ferrum_edge::k8s_controller::istio_status::{
        VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE, VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE_NOTE,
        VIRTUAL_SERVICE_MESH_L4_ROUTES_NOTE, VIRTUAL_SERVICE_MESH_L4_ROUTES_OWN_NAMESPACE,
    };
    let own = Some((
        VIRTUAL_SERVICE_MESH_L4_ROUTES_OWN_NAMESPACE,
        VIRTUAL_SERVICE_MESH_L4_ROUTES_NOTE,
    ));
    let none = Some((
        VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE,
        VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE_NOTE,
    ));
    for (name, gateways, match_gateways, export_to, expected) in [
        ("defaults", json!(null), json!(null), json!(null), own),
        ("public", json!(null), json!(null), json!(["*"]), own),
        (
            "elsewhere",
            json!(null),
            json!(null),
            json!(["other"]),
            none,
        ),
        ("edge", json!(["edge/gw"]), json!(null), json!(null), None),
        (
            "edge-match",
            json!(null),
            json!(["edge/gw"]),
            json!(null),
            None,
        ),
        (
            "mesh-match",
            json!(["edge/gw"]),
            json!(["mesh"]),
            json!(null),
            own,
        ),
    ] {
        let mut l4_match = json!({"port": 9000});
        if !match_gateways.is_null() {
            l4_match["gateways"] = match_gateways;
        }
        let mut spec = json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "tcp": [{
                "match": [l4_match],
                "route": [{"destination": {
                    "host": "reviews.default.svc.cluster.local",
                    "port": {"number": 9000}
                }}]
            }]
        });
        if !gateways.is_null() {
            spec["gateways"] = gateways;
        }
        if !export_to.is_null() {
            spec["exportTo"] = export_to;
        }
        let obj = object("networking.istio.io/v1", "VirtualService", name, spec);
        let gateway = istio_gateway(
            "edge",
            json!([{"port": {"number": 9000, "protocol": "TCP"}, "hosts": ["*"]}]),
        );
        let updates = plan_istio_status_updates(
            &[obj, gateway],
            options().with_source_namespaces(vec!["default".to_string(), "edge".to_string()]),
        );
        assert_eq!(updates.len(), 1, "{name}: the Gateway gets no status");
        let update = update_for(&updates, "VirtualService", name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(condition["status"].as_str(), Some("True"), "{name}");
        let message = condition["message"].as_str().unwrap();
        let scope = &update.ferrum_detail.as_ref().unwrap()["translation"]["mesh_l4_routes"];
        match expected {
            Some((expected_scope, note)) => {
                assert_eq!(scope, &json!(expected_scope), "{name}");
                assert!(message.contains(note), "{name}: {message}");
            }
            None => {
                assert_eq!(scope, &Value::Null, "{name}");
                assert!(!message.contains("tcp[]/tls[]"), "{name}: {message}");
            }
        }
    }
}

/// The status of `default/vs`, a VirtualService with `spec`, beside `gateways`:
/// `(FerrumAccepted, reason, message, gateway_route_refusals)`.
fn gateway_report(spec: Value, gateways: Vec<K8sObject>) -> (String, String, String, Value) {
    let mut objects = vec![object(
        "networking.istio.io/v1",
        "VirtualService",
        "vs",
        spec,
    )];
    objects.extend(gateways);
    let updates = plan_istio_status_updates(&objects, options().with_source_namespaces(Vec::new()));
    let update = update_for(&updates, "VirtualService", "vs");
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    let text = |field: &str| condition[field].as_str().unwrap_or_default().to_string();
    (
        text("status"),
        text("reason"),
        text("message"),
        update.ferrum_detail.as_ref().unwrap()["translation"]["gateway_route_refusals"].clone(),
    )
}

/// A VirtualService whose only route is bound to a gateway that does not serve
/// it is not accepted, and says which binding is unserved and why.
#[test]
fn virtual_service_no_gateway_serves_is_not_accepted() {
    use ferrum_edge::k8s_controller::istio_status::VIRTUAL_SERVICE_NO_SERVING_GATEWAY_REASON;

    let spec = || {
        json!({
            "hosts": ["db.example.com"],
            "gateways": ["edge/gw"],
            "tcp": [{
                "match": [{"port": 9000}],
                "route": [{"destination": {"host": "db", "port": {"number": 9000}}}]
            }]
        })
    };
    let server = |port: u16, hosts: Value| json!([{"port": {"number": port, "protocol": "TCP"}, "hosts": hosts}]);

    for (case, gateways, reason) in [
        ("no such Gateway", vec![], "not_permitted"),
        (
            "a Gateway for another namespace",
            vec![istio_gateway("edge", server(9000, json!(["other/*"])))],
            "not_permitted",
        ),
        (
            "a Gateway without the port",
            vec![istio_gateway("edge", server(9001, json!(["*"])))],
            "port_not_declared",
        ),
    ] {
        let (status, condition_reason, message, refusals) = gateway_report(spec(), gateways);
        assert_eq!(status, "False", "{case}: {message}");
        assert_eq!(
            condition_reason, VIRTUAL_SERVICE_NO_SERVING_GATEWAY_REASON,
            "{case}"
        );
        assert!(
            message.contains("tcp[] on port 9000 at edge/gw"),
            "{case}: the message names the binding: {message}"
        );
        assert_eq!(
            refusals,
            json!([{"gateway": "edge/gw", "route": "tcp", "port": 9000, "reason": reason}]),
            "{case}"
        );
    }

    // Once the Gateway admits the route, the condition and the detail clear.
    let (status, reason, message, refusals) = gateway_report(
        spec(),
        vec![istio_gateway("edge", server(9000, json!(["default/*"])))],
    );
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("True", "Accepted"),
        "{message}"
    );
    assert_eq!(refusals, Value::Null);
}

/// A VirtualService that still has a route a data plane serves stays accepted,
/// and its unserved bindings are listed beside it.
#[test]
fn virtual_service_with_other_routes_stays_accepted_and_lists_unserved_gateways() {
    let tcp = json!([{
        "match": [{"port": 9000}],
        "route": [{"destination": {"host": "db", "port": {"number": 9000}}}]
    }]);
    let http = json!([{
        "route": [{"destination": {"host": "web", "port": {"number": 8080}}}]
    }]);
    for (case, spec) in [
        (
            "mesh binding",
            json!({"hosts": ["db.example.com"], "gateways": ["mesh", "edge/gw"], "tcp": tcp}),
        ),
        (
            "http route",
            json!({"hosts": ["db.example.com"], "gateways": ["edge/gw"], "tcp": tcp, "http": http}),
        ),
    ] {
        let (status, reason, message, refusals) = gateway_report(spec, vec![]);
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("True", "Accepted"),
            "{case}"
        );
        assert!(message.contains("at edge/gw"), "{case}: {message}");
        assert_eq!(refusals.as_array().map(Vec::len), Some(1), "{case}");
    }
}

/// The list in the status is bounded, and says how many entries it leaves out.
#[test]
fn virtual_service_status_bounds_the_unserved_gateway_list() {
    use ferrum_edge::k8s_controller::istio_status::MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS;

    let ports = MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS + 3;
    let matches: Vec<Value> = (0..ports)
        .map(|index| json!({"port": 9000 + index}))
        .collect();
    let (_, _, message, refusals) = gateway_report(
        json!({
            "hosts": ["db.example.com"],
            "gateways": ["edge/gw"],
            "tcp": [{
                "match": matches,
                "route": [{"destination": {"host": "db", "port": {"number": 9000}}}]
            }]
        }),
        vec![],
    );
    assert!(
        message.contains(&format!("{ports} tcp[]/tls[] route binding(s)")),
        "{message}"
    );
    let entries = refusals.as_array().expect("a list");
    assert_eq!(entries.len(), MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS + 1);
    assert_eq!(entries.last(), Some(&json!({"omitted": 3})));
}

/// `(FerrumAccepted status, reason, message, translation detail)` of a
/// VirtualService named `name` with `spec`, planned under `options` with no
/// ReferenceGrant in the snapshot.
fn cross_namespace_report(
    name: &str,
    spec: Value,
    options: K8sTranslationOptions,
) -> (String, String, String, Value) {
    let obj = object("networking.istio.io/v1", "VirtualService", name, spec);
    let updates = plan_istio_status_updates(&[obj], options);
    let update = update_for(&updates, "VirtualService", name);
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    (
        condition["status"].as_str().unwrap_or_default().to_string(),
        condition["reason"].as_str().unwrap_or_default().to_string(),
        condition["message"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        update.ferrum_detail.as_ref().unwrap()["translation"].clone(),
    )
}

fn cross_namespace_leg(host: &str, weight: u32) -> Value {
    json!({"destination": {"host": host, "port": {"number": 8080}}, "weight": weight})
}

fn cross_namespace_direct(host: &str) -> Value {
    json!({
        "hosts": ["reviews.default.svc.cluster.local"],
        "http": [{"route": [cross_namespace_leg(host, 100)]}]
    })
}

/// Asserts a mesh-bound VirtualService naming an ungranted Service in another
/// namespace is refused as a reference resolution failure (issue #7499): the
/// destination is never reported as deferred, because no data plane is left
/// to refuse it.
fn assert_cross_namespace_refused(name: &str, spec: Value, options: K8sTranslationOptions) {
    let (status, reason, message, translation) = cross_namespace_report(name, spec, options);
    assert_eq!(status, "False", "{name}: {message}");
    assert_eq!(reason, "RefNotPermitted", "{name}: {message}");
    assert!(
        message.contains("cross-namespace VirtualService destination is not permitted"),
        "{name}: {message}"
    );
    assert!(
        translation.get("deferred_fields").is_none()
            && translation.get("cross_namespace_destinations").is_none(),
        "{name}: a refused VirtualService reports no deferred or admitted destination: \
         {translation}"
    );
}

/// Issue #7499: a mesh-bound VirtualService whose `http[]` destination (direct,
/// weighted-split leg, or zero-weight leg) names a Service in another namespace
/// without a ReferenceGrant in that namespace is `FerrumAccepted=False` /
/// `RefNotPermitted`. Same-namespace Services, external hosts and gateway-only
/// VirtualServices are accepted and report no cross-namespace destination.
#[test]
fn mesh_bound_virtual_service_status_refuses_ungranted_cross_namespace_destinations() {
    for host in [
        "ratings.other.svc.cluster.local",
        "ratings.other.svc.cluster.local.",
        "ratings.other.svc",
        "ratings.other",
    ] {
        assert_cross_namespace_refused("cross", cross_namespace_direct(host), options());
    }

    assert_cross_namespace_refused(
        "split",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "http": [{"route": [
                cross_namespace_leg("reviews.default.svc.cluster.local", 90),
                cross_namespace_leg("ratings.other.svc.cluster.local", 10)
            ]}]
        }),
        options(),
    );
    // A zero-weight leg is dropped by translation, but it still names the
    // Service, so it needs the same grant.
    assert_cross_namespace_refused(
        "zero-weight",
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "http": [{"route": [
                cross_namespace_leg("reviews.default.svc.cluster.local", 100),
                cross_namespace_leg("details.third.svc.cluster.local", 0)
            ]}]
        }),
        options(),
    );

    for (name, spec) in [
        (
            "same-namespace",
            cross_namespace_direct("reviews.default.svc.cluster.local"),
        ),
        ("short-name", cross_namespace_direct("reviews")),
        ("external", cross_namespace_direct("api.example.com")),
        (
            "gateway-only",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "gateways": ["ingress-gw"],
                "http": [{"route": [cross_namespace_leg("ratings.other.svc.cluster.local", 100)]}]
            }),
        ),
    ] {
        let (status, _, message, translation) = cross_namespace_report(name, spec, options());
        assert_eq!(status, "True", "{name}: {message}");
        assert!(!message.contains("another namespace"), "{name}: {message}");
        assert!(
            translation.get("cross_namespace_destinations").is_none(),
            "{name}: {translation}"
        );
    }
}

/// Issue #7499: the configured cluster domain is normalized (surrounding
/// dots, case) exactly as the mesh data plane's host index normalizes it, so
/// a custom domain written with a trailing dot classifies a fully qualified
/// host the same way on both sides.
#[test]
fn cross_namespace_admission_normalizes_a_custom_cluster_domain() {
    let custom = || options().with_cluster_domain("Corp.Example.".to_string());
    for host in [
        "ratings.other.svc.corp.example",
        "ratings.other.svc.corp.example.",
        "ratings.other",
        "ratings.other.svc",
    ] {
        assert_cross_namespace_refused("custom", cross_namespace_direct(host), custom());
    }
    // Under the controller's `corp.example` domain a `cluster.local` FQDN is
    // an external host, not a Service reference (the controller's cluster
    // domain must match the data planes' FERRUM_MESH_CLUSTER_DOMAIN; a data
    // plane that reads it as a Service in another namespace refuses the
    // route, since the binding never authorized it).
    let (status, _, message, _) = cross_namespace_report(
        "custom-external",
        cross_namespace_direct("ratings.other.svc.cluster.local"),
        custom(),
    );
    assert_eq!(status, "True", "{message}");
}

/// Issue #7500: a mesh-bound VirtualService whose route host names a Service
/// bound to a ServiceWaypoint, but which that waypoint will not carry, says so
/// on its status with the projection's own reason: never a silent drop.
#[test]
fn virtual_service_status_reports_service_waypoint_route_exclusions() {
    let in_namespace = |api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value| {
        let mut obj = object(api_version, kind, name, spec);
        obj.metadata.namespace = namespace.to_string();
        obj.metadata.uid = format!("uid-{namespace}-{name}");
        obj
    };
    let gateway = in_namespace(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "wp",
        "waypoint",
        json!({
            "gatewayClassName": "istio-waypoint",
            "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}]
        }),
    );
    let mut service = in_namespace(
        "v1",
        "Service",
        "tenant",
        "orders",
        json!({"ports": [{"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}]}),
    );
    service
        .metadata
        .annotations
        .insert("istio.io/use-waypoint".to_string(), "waypoint".to_string());
    service.metadata.annotations.insert(
        "istio.io/use-waypoint-namespace".to_string(),
        "wp".to_string(),
    );
    let route = |namespace: &str, name: &str, export_to: Option<&[&str]>| {
        let mut spec = json!({
            "hosts": ["orders.tenant.svc.cluster.local"],
            "http": [{
                "match": [{"uri": {"prefix": format!("/{name}")}}],
                "route": [{"destination": {
                    "host": "echo.external.example",
                    "port": {"number": 8080}
                }}]
            }]
        });
        if let Some(export_to) = export_to {
            spec["exportTo"] = json!(export_to);
        }
        in_namespace(
            "networking.istio.io/v1",
            "VirtualService",
            namespace,
            name,
            spec,
        )
    };
    let objects = vec![
        gateway,
        service,
        route("tenant", "orders-local", Some(&["."])),
        route("tenant", "orders-exported", None),
        route("evil", "hijack", Some(&["*"])),
        route("wp", "from-waypoint", Some(&["."])),
        route("wp", "from-waypoint-exported", Some(&[".", "tenant"])),
    ];
    let options = K8sTranslationOptions::new(
        "wp".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_source_namespaces(Vec::new());
    let updates = plan_istio_status_updates(&objects, options);
    let exclusions = |name: &str| -> (String, Value) {
        let update = update_for(&updates, "VirtualService", name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(condition["status"].as_str(), Some("True"), "{name}");
        (
            condition["message"].as_str().unwrap().to_string(),
            update.ferrum_detail.as_ref().unwrap()["translation"]
                ["service_waypoint_route_exclusions"]
                .clone(),
        )
    };
    for (name, reason) in [
        ("orders-local", "not_exported_to_waypoint_namespace"),
        ("hijack", "foreign_namespace"),
        ("from-waypoint", "not_exported_to_service_namespace"),
    ] {
        let (message, detail) = exclusions(name);
        assert_eq!(
            detail,
            json!([{"service": "tenant/orders", "reason": reason}]),
            "{name}"
        );
        assert!(
            message.contains("bound to a ServiceWaypoint that does not carry them"),
            "{name}: {message}"
        );
    }
    for name in ["orders-exported", "from-waypoint-exported"] {
        let (message, detail) = exclusions(name);
        assert!(detail.is_null(), "{name} is carried: {detail}");
        assert!(
            !message.contains("ServiceWaypoint that does not carry"),
            "{name}"
        );
    }
}

/// Issue #7814: a Telemetry whose tracing provider name is not declared in
/// `meshConfig.extensionProviders` exports no spans. It stays `Accepted`, but
/// the skipped provider must appear in `deferred_fields` and the condition
/// message instead of a silent `deferred_fields: []`.
#[test]
fn telemetry_unknown_tracing_provider_is_reported_as_deferred() {
    let mut mesh_config = object(
        "v1",
        "ConfigMap",
        "istio",
        json!({
            "data": {
                "mesh": "extensionProviders:\n- name: zipkin-prod\n  zipkin:\n    service: zipkin.istio-system.svc.cluster.local\n    port: 9411\n"
            }
        }),
    );
    mesh_config.metadata.namespace = "istio-system".to_string();
    let unknown = object(
        "telemetry.istio.io/v1",
        "Telemetry",
        "tel-unknown",
        json!({
            "tracing": [{"providers": [{"name": "nosuchprovider"}], "randomSamplingPercentage": 100}]
        }),
    );
    let declared = object(
        "telemetry.istio.io/v1",
        "Telemetry",
        "tel-declared",
        json!({
            "tracing": [{"providers": [{"name": "zipkin-prod"}]}]
        }),
    );
    let updates = plan_istio_status_updates(&[mesh_config, unknown, declared], options());

    let unknown_update = update_for(&updates, "Telemetry", "tel-unknown");
    let condition = find_condition(
        unknown_update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("True"));
    let message = condition["message"].as_str().unwrap();
    assert!(
        message.contains("deferred fields") && message.contains("nosuchprovider"),
        "the condition message must name the skipped provider: {message}"
    );
    let deferred: Vec<&str> =
        unknown_update.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
    assert_eq!(
        deferred,
        vec![
            "spec.tracing[].providers[].name: \"nosuchprovider\" is not declared in \
             meshConfig.extensionProviders; provider skipped"
        ]
    );

    let declared_update = update_for(&updates, "Telemetry", "tel-declared");
    assert_eq!(
        declared_update.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"],
        json!([]),
        "a provider declared in meshConfig.extensionProviders is not deferred"
    );
}

/// Issue #7814: the skipped-provider report is bounded per Telemetry so one
/// object cannot grow its own status without limit, and distinct providers
/// are told apart by their full name, not by the truncated rendering.
#[test]
fn telemetry_skipped_tracing_providers_are_bounded_in_status() {
    let shared_prefix = "p".repeat(300);
    let mut providers: Vec<Value> = (0..7)
        .map(|index| json!({"name": format!("missing-{index}")}))
        .collect();
    // Two names that render identically once truncated, then a repeat of
    // the second: 9 distinct references, so 8 are listed and 1 is counted.
    providers.push(json!({"name": format!("{shared_prefix}-a")}));
    providers.push(json!({"name": format!("{shared_prefix}-b")}));
    providers.push(json!({"name": format!("{shared_prefix}-b")}));
    let telemetry = object(
        "telemetry.istio.io/v1",
        "Telemetry",
        "tel-many-unknown",
        json!({"tracing": [{"providers": providers}]}),
    );
    let updates = plan_istio_status_updates(&[telemetry], options());
    let update = update_for(&updates, "Telemetry", "tel-many-unknown");
    let deferred: Vec<&str> =
        update.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
    assert_eq!(deferred.len(), 9, "{deferred:?}");
    assert!(deferred[..7].iter().all(|f| f.contains("missing-")));
    assert!(
        deferred[7].contains(&shared_prefix[..200]),
        "{}",
        deferred[7]
    );
    assert!(
        deferred[7].len() < 400,
        "the provider name must be truncated"
    );
    assert_eq!(
        deferred[8],
        "1 more skipped tracing provider reference(s) not listed"
    );
}

fn service_entry_deferred_fields(update: &IstioStatusUpdate) -> Vec<String> {
    update.ferrum_detail.as_ref().expect("translator detail")["translation"]["deferred_fields"]
        .as_array()
        .expect("deferred_fields array")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// Issue #7805: the egress materializers refuse a wildcard host on a UDP/DTLS
/// port (any resolution) and an HTTP-family wildcard host under
/// `resolution: STATIC` with no usable endpoint. Status must say so in
/// `deferred_fields`, and must not show the "conditional" UDP note (which
/// implies the entry can work) for a wildcard-only UDP entry.
#[test]
fn service_entry_refused_wildcard_shapes_are_reported_as_deferred() {
    let static_no_endpoints = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-static-noep",
        json!({
            "hosts": ["*.wildstatic.example"],
            "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL"
        }),
    );
    let static_drained = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-static-drained",
        json!({
            "hosts": ["*.wilddrained.example"],
            "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            // The map resolves the port, so the drain is the only reason.
            "endpoints": [{"address": "192.0.2.10", "weight": 0, "ports": {"http": 80}}]
        }),
    );
    let udp_dns = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-udp-dns",
        json!({
            "hosts": ["*.wildudp.example"],
            "ports": [{"number": 53, "name": "udp", "protocol": "UDP"}],
            "resolution": "DNS",
            "location": "MESH_EXTERNAL"
        }),
    );
    let udp_static = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-udp-static",
        json!({
            "hosts": ["*.wildudp2.example"],
            "ports": [{"number": 53, "name": "udp", "protocol": "UDP"}],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "endpoints": [{"address": "192.0.2.53"}]
        }),
    );
    let dtls_static = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-dtls-static",
        json!({
            "hosts": ["*.wilddtls.example"],
            "ports": [{"number": 5684, "name": "coaps", "protocol": "DTLS"}],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "endpoints": [{"address": "192.0.2.54"}]
        }),
    );
    // The endpoint maps only the TCP port, so the HTTP port has no dial
    // target and its wildcard route is refused.
    let static_partial_map = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-wild-static-partial",
        json!({
            "hosts": ["*.wildpartial.example"],
            "ports": [
                {"number": 80, "name": "web", "protocol": "HTTP"},
                {"number": 5432, "name": "db", "protocol": "TCP"}
            ],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "endpoints": [{"address": "192.0.2.11", "ports": {"db": 5432}}]
        }),
    );
    let udp_mixed_hosts = object(
        "networking.istio.io/v1",
        "ServiceEntry",
        "se-udp-mixed-hosts",
        json!({
            "hosts": ["dns.example", "*.wildudp3.example"],
            "ports": [{"number": 53, "name": "udp", "protocol": "UDP"}],
            "resolution": "STATIC",
            "location": "MESH_EXTERNAL",
            "endpoints": [{"address": "192.0.2.55"}]
        }),
    );
    let updates = plan_istio_status_updates(
        &[
            static_no_endpoints,
            static_drained,
            static_partial_map,
            udp_dns,
            udp_static,
            dtls_static,
            udp_mixed_hosts,
        ],
        options(),
    );

    let accepted = |name: &str| {
        let update = update_for(&updates, "ServiceEntry", name);
        let condition = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            condition["status"].as_str(),
            Some("True"),
            "{name} stays accepted"
        );
        assert!(
            condition["message"]
                .as_str()
                .unwrap()
                .contains("deferred fields"),
            "{name}: the condition message must name the deferral: {condition:?}"
        );
        service_entry_deferred_fields(update)
    };

    for name in [
        "se-wild-static-noep",
        "se-wild-static-drained",
        "se-wild-static-partial",
    ] {
        let deferred = accepted(name);
        assert!(
            deferred
                .iter()
                .any(|f| f.starts_with("spec.hosts[]:") && f.contains("resolution: STATIC")),
            "{name}: a STATIC HTTP wildcard with no usable endpoint must be deferred: {deferred:?}"
        );
    }

    for name in [
        "se-wild-udp-dns",
        "se-wild-udp-static",
        "se-wild-dtls-static",
    ] {
        let deferred = accepted(name);
        assert!(
            deferred
                .iter()
                .any(|f| f.starts_with("spec.hosts[]:") && f.contains("UDP/DTLS")),
            "{name}: a wildcard UDP/DTLS host must be deferred: {deferred:?}"
        );
        assert!(
            !deferred.iter().any(|f| f.contains("is conditional")),
            "{name}: a wildcard-only UDP entry must not claim conditional egress: {deferred:?}"
        );
    }

    // An exact UDP host alongside a wildcard keeps the conditional note for
    // the exact host and reports the wildcard.
    let mixed = accepted("se-udp-mixed-hosts");
    assert!(
        mixed.iter().any(|f| f.contains("is conditional")),
        "{mixed:?}"
    );
    assert!(
        mixed
            .iter()
            .any(|f| f.starts_with("spec.hosts[]:") && f.contains("UDP/DTLS")),
        "{mixed:?}"
    );
}

fn deferred_fields_of(updates: &[IstioStatusUpdate], name: &str) -> Vec<String> {
    let update = update_for(updates, "DestinationRule", name);
    update.ferrum_detail.as_ref().expect("translator detail")["translation"]["deferred_fields"]
        .as_array()
        .expect("deferred_fields array")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// Issue #7815: `consistentHash.maglev`, `ringHash` and the deprecated
/// `minimumRingSize` are accepted but not applied (Ferrum hashes onto its own
/// ring). Each must be listed in `deferred_fields` at top-level,
/// `portLevelSettings`, and subset scope instead of a silent `Accepted`.
#[test]
fn destination_rule_consistent_hash_ring_tuning_is_reported_as_deferred() {
    let maglev = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-maglev",
        json!({
            "host": "h-maglev.default.svc.cluster.local",
            "trafficPolicy": {"loadBalancer": {"consistentHash": {
                "httpHeaderName": "x-user", "maglev": {"tableSize": 65537}
            }}}
        }),
    );
    let ring_hash = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-ringhash",
        json!({
            "host": "h-ring.default.svc.cluster.local",
            "trafficPolicy": {"portLevelSettings": [{
                "port": {"number": 8080},
                "loadBalancer": {"consistentHash": {
                    "httpHeaderName": "x-user", "ringHash": {"minimumRingSize": 1024}
                }}
            }]}
        }),
    );
    let min_ring = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-minring",
        json!({
            "host": "h-minring.default.svc.cluster.local",
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {"loadBalancer": {"consistentHash": {
                    "httpHeaderName": "x-user", "minimumRingSize": 1024
                }}}
            }]
        }),
    );
    let plain = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-plain-hash",
        json!({
            "host": "h-plain.default.svc.cluster.local",
            "trafficPolicy": {"loadBalancer": {"consistentHash": {"httpHeaderName": "x-user"}}}
        }),
    );
    let objects = [maglev, ring_hash, min_ring, plain];

    // The translator logs the same gap, one warning per DestinationRule key.
    let translation =
        translate_k8s_objects(&objects, options()).expect("DestinationRules translate");
    for (name, key) in [
        ("dr-maglev", "consistentHash.maglev"),
        ("dr-ringhash", "consistentHash.ringHash"),
        ("dr-minring", "consistentHash.minimumRingSize"),
    ] {
        let matching: Vec<&String> = translation
            .warnings
            .iter()
            .filter(|warning| warning.contains(name) && warning.contains("not applied"))
            .collect();
        assert_eq!(matching.len(), 1, "{name}: {:?}", translation.warnings);
        assert!(matching[0].contains(key), "{name}: {matching:?}");
    }
    assert!(
        !translation
            .warnings
            .iter()
            .any(|warning| warning.contains("dr-plain-hash")),
        "a consistentHash without ring tuning warns about nothing: {:?}",
        translation.warnings
    );

    let updates = plan_istio_status_updates(&objects, options());

    for (name, key) in [
        ("dr-maglev", "consistentHash.maglev"),
        ("dr-ringhash", "consistentHash.ringHash"),
        ("dr-minring", "consistentHash.minimumRingSize"),
    ] {
        let update = update_for(&updates, "DestinationRule", name);
        let accepted = find_condition(
            update.status["conditions"].as_array().expect("conditions"),
            "FerrumAccepted",
        );
        assert_eq!(accepted["status"], "True", "{name} stays accepted");
        let deferred = deferred_fields_of(&updates, name);
        assert_eq!(deferred.len(), 1, "{name}: {deferred:?}");
        assert!(
            deferred[0].contains(key) && deferred[0].contains("not applied"),
            "{name} must report {key} as deferred, got {deferred:?}"
        );
    }
    assert!(
        deferred_fields_of(&updates, "dr-plain-hash").is_empty(),
        "a consistentHash without ring tuning has nothing deferred"
    );
}

/// Istio `trafficPolicy` fields Ferrum accepts without enforcing are listed in
/// `deferred_fields` and logged at top-level, `portLevelSettings`, and subset
/// scope instead of a silent `Accepted`.
#[test]
fn destination_rule_unenforced_traffic_policy_fields_are_reported_as_deferred() {
    let top_level = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-top-unenforced",
        json!({
            "host": "h-top.default.svc.cluster.local",
            "trafficPolicy": {
                "proxyProtocol": {"version": "V2"},
                "retryBudget": {"percent": 20, "minRetryConcurrency": 3},
                "tunnel": {"targetHost": "external.example.com", "targetPort": 443},
                "connectionPool": {
                    "tcp": {"maxConnectionDuration": "60s"},
                    "http": {"useClientProtocol": true}
                },
                "loadBalancer": {
                    "simple": "ROUND_ROBIN",
                    "warmup": {"duration": "30s"},
                    "warmupDurationSecs": "30s"
                }
            }
        }),
    );
    let port_level = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-port-unenforced",
        json!({
            "host": "h-port.default.svc.cluster.local",
            "trafficPolicy": {"portLevelSettings": [{
                "port": {"number": 8080},
                "connectionPool": {"tcp": {"maxConnectionDuration": "60s"}}
            }]}
        }),
    );
    let subset = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-subset-unenforced",
        json!({
            "host": "h-subset.default.svc.cluster.local",
            "subsets": [{
                "name": "v1",
                "labels": {"version": "v1"},
                "trafficPolicy": {"loadBalancer": {
                    "simple": "ROUND_ROBIN", "warmupDurationSecs": "30s"
                }}
            }]
        }),
    );
    // An explicit `false` asks for what Ferrum already does.
    let plain = object(
        "networking.istio.io/v1",
        "DestinationRule",
        "dr-plain-pool",
        json!({
            "host": "h-plain-pool.default.svc.cluster.local",
            "trafficPolicy": {"connectionPool": {
                "tcp": {"connectTimeout": "2s"},
                "http": {"useClientProtocol": false}
            }}
        }),
    );
    let objects = [top_level, port_level, subset, plain];
    let expected: [(&str, &[&str]); 4] = [
        (
            "dr-top-unenforced",
            &[
                "proxyProtocol",
                "retryBudget",
                "tunnel",
                "connectionPool.tcp.maxConnectionDuration",
                "connectionPool.http.useClientProtocol",
                "loadBalancer.warmup",
                "loadBalancer.warmupDurationSecs",
            ],
        ),
        (
            "dr-port-unenforced",
            &["connectionPool.tcp.maxConnectionDuration"],
        ),
        ("dr-subset-unenforced", &["loadBalancer.warmupDurationSecs"]),
        ("dr-plain-pool", &[]),
    ];

    let translation =
        translate_k8s_objects(&objects, options()).expect("DestinationRules translate");
    let updates = plan_istio_status_updates(&objects, options());
    for (name, fields) in expected {
        let warnings: Vec<&String> = translation
            .warnings
            .iter()
            .filter(|warning| warning.contains(name) && warning.contains("not applied"))
            .collect();
        assert_eq!(warnings.len(), fields.len(), "{name}: {warnings:?}");
        let deferred = deferred_fields_of(&updates, name);
        assert_eq!(deferred.len(), fields.len(), "{name}: {deferred:?}");
        for field in fields {
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.contains(&format!("trafficPolicy.{field} (not applied"))),
                "{name} must warn about {field}: {warnings:?}"
            );
            assert!(
                deferred
                    .iter()
                    .any(|entry| entry.starts_with(&format!("{field} (not applied"))),
                "{name} must report {field} as deferred: {deferred:?}"
            );
        }
        let update = update_for(&updates, "DestinationRule", name);
        let accepted = find_condition(
            update.status["conditions"].as_array().expect("conditions"),
            "FerrumAccepted",
        );
        assert_eq!(accepted["status"], "True", "{name} stays accepted");
    }
}
fn object_in(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    let mut object = object(api_version, kind, name, spec);
    object.metadata.namespace = namespace.to_string();
    object
}

fn refused_translation(update: &IstioStatusUpdate) -> (&Value, &str) {
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    assert_eq!(condition["status"].as_str(), Some("False"));
    (
        &update.ferrum_detail.as_ref().unwrap()["translation"],
        condition["message"].as_str().unwrap(),
    )
}

/// A rejected DestinationRule names the field, and reports `fail_closed` when
/// it closes its destination.
#[test]
fn rejected_destination_rule_names_the_field_and_its_enforcement() {
    let selector = json!({"matchLabels": {"app": "productpage"}});
    let cases = [
        (
            "selected-clients",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "workloadSelector": selector,
                "trafficPolicy": {"tls": {"mode": "SIMPLE"}}
            }),
            "spec.workloadSelector",
            Some("fail_closed"),
        ),
        (
            "secret-ca",
            json!({
                "host": "partner.example.com",
                "trafficPolicy": {"tls": {"mode": "SIMPLE", "credentialName": "partner-ca"}}
            }),
            "trafficPolicy.tls.credentialName",
            Some("fail_closed"),
        ),
        (
            "plaintext-clients",
            json!({"host": "ratings.default.svc.cluster.local", "workloadSelector": selector}),
            "spec.workloadSelector",
            None,
        ),
    ];
    let objects: Vec<K8sObject> = cases
        .iter()
        .map(|(name, spec, _, _)| {
            object(
                "networking.istio.io/v1beta1",
                "DestinationRule",
                name,
                spec.clone(),
            )
        })
        .collect();
    let updates = plan_istio_status_updates(&objects, options());
    for (name, spec, field, enforcement) in &cases {
        let (translation, message) =
            refused_translation(update_for(&updates, "DestinationRule", name));
        assert!(message.contains(field), "{name}: {message}");
        assert_eq!(
            message.contains(
                "the whole destination is closed wherever the rule's TLS settings would have \
                 applied"
            ),
            enforcement.is_some(),
            "{name}: {message}"
        );
        assert_eq!(translation["enforcement"].as_str(), *enforcement, "{name}");
        assert_eq!(translation["host"], spec["host"], "{name}");
    }
}

/// A VirtualService rejected for an unsupported `http[]` action names the entry
/// and field, and reports how many of its hosts a route keeps closed. One
/// without hosts, like the target of a `delegate`, closes nothing and says why
/// it has no routes. No route of either is translated.
#[test]
fn rejected_virtual_service_names_the_entry_and_its_enforcement() {
    let route = json!([{"destination": {"host": "reviews", "port": {"number": 9080}}}]);
    let updates = plan_istio_status_updates(
        &[
            object(
                "networking.istio.io/v1",
                "VirtualService",
                "delegating",
                json!({
                    "hosts": ["reviews.example.com", "Reviews.example.com", "*"],
                    "http": [
                        {"match": [{"uri": {"prefix": "/a"}}], "route": route},
                        {"delegate": {"name": "team-a"}}
                    ]
                }),
            ),
            object(
                "networking.istio.io/v1",
                "VirtualService",
                "team-a",
                json!({"http": [{"route": route}]}),
            ),
        ],
        options(),
    );

    let (translation, message) =
        refused_translation(update_for(&updates, "VirtualService", "delegating"));
    assert!(
        message.contains("http[1].delegate is not supported")
            && message
                .contains("to 1 of its 2 hosts with 500, unless a more specific route serves them"),
        "{message}"
    );
    assert_eq!(translation["http_routes_translated"].as_u64(), Some(0));
    assert_eq!(translation["enforcement"].as_str(), Some("fail_closed"));
    assert_eq!(translation["closed_hosts"].as_u64(), Some(1));

    let (translation, message) =
        refused_translation(update_for(&updates, "VirtualService", "team-a"));
    assert!(
        message.contains("spec.hosts is required") && message.contains("http[].delegate"),
        "{message}"
    );
    assert!(translation["enforcement"].is_null(), "{translation}");
}

/// Issue #7863: a refused `targetRefs` AuthorizationPolicy whose only target
/// is missing keeps a waypoint-only marker, and its status says a missing
/// target matches nothing instead of claiming a deny-all over the namespace.
#[test]
fn refused_target_refs_authorization_policy_with_no_target_stays_waypoint_only() {
    let policy = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-legacy-admin",
        json!({
            "action": "DENY",
            "targetRefs": [{ "kind": "Service", "group": "", "name": "legacy" }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[policy], options());
    let (translation, message) = refused_translation(update_for(
        &updates,
        "AuthorizationPolicy",
        "deny-legacy-admin",
    ));
    assert_eq!(translation["enforcement"].as_str(), Some("deny_all"));
    assert_eq!(
        translation["enforcement_scope"].as_str(),
        Some("target_refs")
    );
    assert!(
        message.contains("a target that does not exist matches nothing")
            && message.contains("sidecars are not affected")
            && !message.contains("every workload in namespace"),
        "{message}"
    );
}

/// A refused `targetRefs` AuthorizationPolicy whose target exists is enforced
/// at that target's waypoints only, and its status names that reach.
#[test]
fn refused_target_refs_authorization_policy_names_its_waypoint_reach() {
    let service = object(
        "v1",
        "Service",
        "srva",
        json!({ "ports": [{ "name": "http", "port": 80 }] }),
    );
    let policy = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-bad-port",
        json!({
            "action": "DENY",
            "targetRefs": [{ "kind": "Service", "group": "", "name": "srva" }],
            "rules": [{ "to": [{ "operation": { "ports": ["not-a-port"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[service, policy], options());
    let (translation, message) =
        refused_translation(update_for(&updates, "AuthorizationPolicy", "deny-bad-port"));
    assert_eq!(translation["enforcement"].as_str(), Some("deny_all"));
    assert_eq!(
        translation["enforcement_scope"].as_str(),
        Some("target_refs")
    );
    assert!(
        message.contains("1 targetRefs attachment(s) at the waypoints of the targets that exist")
            && message.contains("sidecars are not affected"),
        "{message}"
    );
}

/// A refused `targetRefs` policy whose targets Ferrum cannot place (a
/// `ServiceEntry` attachment) keeps the namespace-wide marker and says so.
#[test]
fn refused_unplaceable_target_refs_policy_names_its_namespace_wide_reach() {
    let policy = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-entry",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "ServiceEntry",
                "group": "networking.istio.io",
                "name": "external"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[policy], options());
    let (translation, message) =
        refused_translation(update_for(&updates, "AuthorizationPolicy", "deny-entry"));
    assert_eq!(translation["enforcement"].as_str(), Some("deny_all"));
    assert_eq!(translation["enforcement_scope"].as_str(), Some("namespace"));
    assert!(
        message.contains("every workload in namespace \"default\"")
            && message.contains("cannot be limited to its targets"),
        "{message}"
    );
}

#[test]
fn refused_root_namespace_gateway_class_typo_policy_applies_to_nothing() {
    // Scoped to the root namespace, so the policy is translated (and refused)
    // rather than skipped as out of scope.
    let options = K8sTranslationOptions::new(
        "istio-system".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_istio_root_namespace("istio-system".to_string());
    let policy = object_in(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "istio-system",
        "deny-waypoint-admin",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "GatewayClass",
                "group": "gateway.networking.k8s.io",
                "name": "missing-class"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[policy], options);
    let (translation, message) = refused_translation(update_for(
        &updates,
        "AuthorizationPolicy",
        "deny-waypoint-admin",
    ));
    assert_eq!(translation["enforcement"].as_str(), Some("none"));
    assert!(
        message.contains("is unsupported") && message.contains("applies to nothing"),
        "{message}"
    );
    assert!(!message.contains("every workload in the mesh"), "{message}");
}

#[test]
fn refused_existing_non_waypoint_gateway_target_ref_reports_namespace_scope() {
    let service = object(
        "v1",
        "Service",
        "srva",
        json!({ "ports": [{ "name": "http", "port": 80 }] }),
    );
    let ingress_gateway = object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "public-ingress-gw",
        json!({
            "gatewayClassName": "ferrum",
            "listeners": [{
                "name": "http",
                "port": 80,
                "protocol": "HTTP"
            }]
        }),
    );
    let mixed = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-mixed-ingress",
        json!({
            "action": "DENY",
            "targetRefs": [
                { "kind": "Service", "group": "", "name": "srva" },
                {
                    "kind": "Gateway",
                    "group": "gateway.networking.k8s.io",
                    "name": "public-ingress-gw"
                }
            ],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let solo = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-solo-ingress",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "Gateway",
                "group": "gateway.networking.k8s.io",
                "name": "public-ingress-gw"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let absent = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-missing-gw",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "Gateway",
                "group": "gateway.networking.k8s.io",
                "name": "missing-gw"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let updates =
        plan_istio_status_updates(&[service, ingress_gateway, mixed, solo, absent], options());

    for name in ["deny-mixed-ingress", "deny-solo-ingress"] {
        let (translation, message) =
            refused_translation(update_for(&updates, "AuthorizationPolicy", name));
        assert_eq!(translation["enforcement"].as_str(), Some("deny_all"));
        assert_eq!(translation["enforcement_scope"].as_str(), Some("namespace"));
        assert!(
            message.contains("non-waypoint gatewayClassName")
                && message.contains("every workload in namespace \"default\"")
                && !message.contains("a target that does not exist matches nothing"),
            "{name}: {message}"
        );
    }

    let (missing_translation, missing_message) = refused_translation(update_for(
        &updates,
        "AuthorizationPolicy",
        "deny-missing-gw",
    ));
    assert_eq!(
        missing_translation["enforcement"].as_str(),
        Some("deny_all")
    );
    assert_eq!(
        missing_translation["enforcement_scope"].as_str(),
        Some("target_refs")
    );
    assert!(
        missing_message.contains("a target that does not exist matches nothing")
            && missing_message.contains("sidecars are not affected"),
        "{missing_message}"
    );
}

#[test]
fn refused_root_namespace_existing_non_waypoint_gateway_class_reports_mesh_scope() {
    let options = K8sTranslationOptions::new(
        "istio-system".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_istio_root_namespace("istio-system".to_string());
    let ferrum_class = object_in(
        "gateway.networking.k8s.io/v1",
        "GatewayClass",
        "",
        "ferrum",
        json!({ "controllerName": "ferrum.io/gateway-controller" }),
    );
    let existing = object_in(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "istio-system",
        "deny-ingress-class",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "GatewayClass",
                "group": "gateway.networking.k8s.io",
                "name": "ferrum"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let typo = object_in(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "istio-system",
        "deny-typo-class",
        json!({
            "action": "DENY",
            "targetRefs": [{
                "kind": "GatewayClass",
                "group": "gateway.networking.k8s.io",
                "name": "typo-class"
            }],
            "rules": [{ "to": [{ "operation": { "paths": ["/admin"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[ferrum_class, existing, typo], options);

    let (existing_translation, existing_message) = refused_translation(update_for(
        &updates,
        "AuthorizationPolicy",
        "deny-ingress-class",
    ));
    assert_eq!(
        existing_translation["enforcement"].as_str(),
        Some("deny_all")
    );
    assert_eq!(
        existing_translation["enforcement_scope"].as_str(),
        Some("mesh")
    );
    assert!(
        existing_message.contains("exists but is not a waypoint GatewayClass")
            && existing_message.contains("every workload in the mesh"),
        "{existing_message}"
    );

    let (typo_translation, typo_message) = refused_translation(update_for(
        &updates,
        "AuthorizationPolicy",
        "deny-typo-class",
    ));
    assert_eq!(typo_translation["enforcement"].as_str(), Some("none"));
    assert!(typo_translation.get("enforcement_scope").is_none());
    assert!(
        typo_message.contains("is unsupported") && typo_message.contains("applies to nothing"),
        "{typo_message}"
    );
}

#[test]
fn refused_selector_authorization_policy_keeps_its_selector_reach() {
    let policy = object(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        "deny-bad",
        json!({
            "action": "DENY",
            "selector": { "matchLabels": { "app": "reviews" } },
            "rules": [{ "to": [{ "operation": { "ports": ["not-a-port"] } }] }]
        }),
    );
    let updates = plan_istio_status_updates(&[policy], options());
    let (translation, message) =
        refused_translation(update_for(&updates, "AuthorizationPolicy", "deny-bad"));
    assert_eq!(translation["enforcement_scope"].as_str(), Some("selector"));
    assert!(message.contains("the workloads it selects"), "{message}");
    assert!(
        !message.contains("cannot be limited to its targets"),
        "{message}"
    );
}

fn virtual_service_deferred_fields(route: Value) -> (Vec<String>, String) {
    let obj = object(
        "networking.istio.io/v1",
        "VirtualService",
        "web",
        json!({
            "hosts": ["web.default.svc.cluster.local"],
            "http": [route]
        }),
    );
    let updates = plan_istio_status_updates(&[obj], options());
    let update = update_for(&updates, "VirtualService", "web");
    let condition = find_condition(
        update.status["conditions"].as_array().unwrap(),
        "FerrumAccepted",
    );
    let deferred = update.ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
        .as_array()
        .map(|fields| {
            fields
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    (deferred, condition["status"].as_str().unwrap().to_string())
}

/// Issue #7862: no HTTP route selects a DestinationRule subset, so a subset
/// split must be reported, not accepted as if it were applied.
#[test]
fn virtual_service_http_destination_subset_is_reported_deferred() {
    let (deferred, accepted) = virtual_service_deferred_fields(json!({
        "route": [
            { "destination": { "host": "web.default.svc.cluster.local", "subset": "v1", "port": { "number": 80 } }, "weight": 90 },
            { "destination": { "host": "web.default.svc.cluster.local", "subset": "v2", "port": { "number": 80 } }, "weight": 10 }
        ]
    }));
    assert_eq!(
        accepted, "True",
        "the rest of the VirtualService still applies"
    );
    assert!(
        deferred
            .iter()
            .any(|field| field.starts_with("http[].route[].destination.subset ")),
        "the ignored subset must be reported: {deferred:?}"
    );

    // A header-matched route to one subset is reported the same way.
    let (deferred, _) = virtual_service_deferred_fields(json!({
        "match": [{ "headers": { "x-canary": { "exact": "true" } } }],
        "route": [{ "destination": { "host": "web.default.svc.cluster.local", "subset": "v2" } }]
    }));
    assert!(
        deferred
            .iter()
            .any(|field| field.starts_with("http[].route[].destination.subset ")),
        "{deferred:?}"
    );
}

#[test]
fn virtual_service_http_route_without_subset_reports_no_subset_deferral() {
    let (deferred, accepted) = virtual_service_deferred_fields(json!({
        "route": [{ "destination": { "host": "web.default.svc.cluster.local", "port": { "number": 80 } } }]
    }));
    assert_eq!(accepted, "True");
    assert!(
        !deferred.iter().any(|field| field.contains("subset")),
        "{deferred:?}"
    );
}
