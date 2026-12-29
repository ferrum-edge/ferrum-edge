//! Istio translation regressions for `RequestAuthentication`,
//! `Telemetry`, and `DestinationRule.outlierDetection`
//! (issues #4277, #4292, #4305).
//!
//! Three fail-open shapes are guarded here:
//!
//! * `jwtRules[].outputClaimToHeaders` must reach `MeshJwtRule` — an
//!   unmapped entry leaves the header unowned, so a client-supplied
//!   `x-jwt-claim-sub: admin` would reach a backend migrated from Istio.
//! * a `targetRefs`-only `RequestAuthentication` / `Telemetry` must never be
//!   admitted as "no selector" and widened to namespace — or, in the Istio
//!   root namespace, mesh — scope.
//! * a translated `outlierDetection` that omits `maxEjectionPercent` must
//!   inherit Istio's 10% cap rather than Ferrum's uncapped native default.

use std::collections::HashMap;

use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
    translate_k8s_objects_collecting_skips,
};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{MeshConfig, PolicyScope};
use serde_json::{Value, json};

const ROOT_NS: &str = "istio-system";

fn options(namespace: &str) -> K8sTranslationOptions {
    K8sTranslationOptions::new(
        namespace.to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_istio_root_namespace(ROOT_NS.to_string())
}

fn object(api_version: &str, kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: Value::Object(serde_json::Map::new()),
    }
}

fn request_authentication(namespace: &str, spec: Value) -> K8sObject {
    object(
        "security.istio.io/v1",
        "RequestAuthentication",
        namespace,
        "ra",
        spec,
    )
}

fn telemetry(namespace: &str, spec: Value) -> K8sObject {
    object(
        "telemetry.istio.io/v1",
        "Telemetry",
        namespace,
        "telemetry",
        spec,
    )
}

fn translate_in(namespace: &str, objects: &[K8sObject]) -> Result<MeshConfig, String> {
    translate_k8s_objects(objects, options(namespace))
        .map(|translation| {
            *translation
                .config
                .mesh
                .clone()
                .expect("mesh present in translation")
        })
        .map_err(|error| error.to_string())
}

// ── #4277 outputClaimToHeaders ────────────────────────────────────────────

#[test]
fn output_claim_to_headers_reaches_the_translated_jwt_rule() {
    let mesh = translate_in(
        "default",
        &[request_authentication(
            "default",
            json!({
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks",
                    "outputClaimToHeaders": [
                        {"header": "X-Jwt-Claim-Sub", "claim": "sub"},
                        {"header": "x-jwt-claim-groups", "claim": "profile.groups"},
                    ],
                }]
            }),
        )],
    )
    .expect("a RequestAuthentication with outputClaimToHeaders is admitted");

    let rule = &mesh.request_authentications[0].jwt_rules[0];
    let mapped: Vec<(&str, &str)> = rule
        .output_claim_to_headers
        .iter()
        .map(|entry| (entry.header.as_str(), entry.claim.as_str()))
        .collect();
    assert_eq!(
        mapped,
        vec![
            ("x-jwt-claim-sub", "sub"),
            ("x-jwt-claim-groups", "profile.groups"),
        ],
        "header names normalize to lowercase and declaration order is preserved"
    );
}

#[test]
fn unrepresentable_output_claim_entries_are_rejected_not_dropped() {
    // Each of these would otherwise leave the header unowned — and therefore
    // client-forgeable — on a backend that trusts it.
    for entry in [
        json!({"header": "Authorization", "claim": "sub"}),
        json!({"header": "host", "claim": "sub"}),
        json!({"header": "x-forwarded-for", "claim": "sub"}),
        json!({"header": "bad header", "claim": "sub"}),
        json!({"header": "x-ok", "claim": ""}),
        json!({"header": "x-ok", "claim": "a..b"}),
        json!({"header": "x-ok", "claim": "sub", "unknown": "x"}),
        json!({"claim": "sub"}),
        json!({"header": "x-ok"}),
        json!("x-ok"),
    ] {
        let error = translate_in(
            "default",
            &[request_authentication(
                "default",
                json!({
                    "jwtRules": [{
                        "issuer": "https://issuer.example.com",
                        "jwksUri": "https://issuer.example.com/jwks",
                        "outputClaimToHeaders": [entry],
                    }]
                }),
            )],
        )
        .expect_err("an unrepresentable outputClaimToHeaders entry must fail closed");
        assert!(
            error.contains("outputClaimToHeaders"),
            "diagnostic should name the field, got: {error}"
        );
    }
}

#[test]
fn duplicate_output_claim_destination_is_rejected() {
    let error = translate_in(
        "default",
        &[request_authentication(
            "default",
            json!({
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks",
                    "outputClaimToHeaders": [
                        {"header": "x-claim", "claim": "sub"},
                        {"header": "X-Claim", "claim": "email"},
                    ],
                }]
            }),
        )],
    )
    .expect_err("one destination asserted from two claims is ambiguous");
    assert!(
        error.contains("more than once"),
        "expected a duplicate-destination diagnostic, got: {error}"
    );
}

#[test]
fn recognized_but_unenforced_jwt_rule_fields_still_translate() {
    // `outputPayloadToHeader` / `fromCookies` / `timeout` are reported as
    // deferred fields (see the status-planning tests); they must not reject
    // the resource.
    let mesh = translate_in(
        "default",
        &[request_authentication(
            "default",
            json!({
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks",
                    "outputPayloadToHeader": "x-jwt-payload",
                    "fromCookies": ["session"],
                    "timeout": "2s",
                }]
            }),
        )],
    )
    .expect("a deferred field is accepted, not rejected");
    assert_eq!(mesh.request_authentications[0].jwt_rules.len(), 1);
}

fn translate_with_jwt_rule_field(field: &str, value: Value) -> Result<MeshConfig, String> {
    let mut rule = json!({
        "issuer": "https://issuer.example.com",
        "jwksUri": "https://issuer.example.com/jwks",
    });
    rule[field] = value;
    translate_in(
        "default",
        &[request_authentication(
            "default",
            json!({"jwtRules": [rule]}),
        )],
    )
}

/// `scope` and `permission` are always split on spaces, so naming them changes
/// nothing. No other claim is split, so naming one refuses the resource.
#[test]
fn space_delimited_claims_accept_only_the_claims_that_are_split() {
    for accepted in [json!([]), json!(["scope"]), json!(["permission", "scope"])] {
        let mesh = translate_with_jwt_rule_field("spaceDelimitedClaims", accepted.clone())
            .unwrap_or_else(|error| panic!("{accepted} must be accepted: {error}"));
        assert_eq!(mesh.request_authentications[0].jwt_rules.len(), 1);
    }
    for (refused, path) in [
        (json!(["scope", "roles"]), "spaceDelimitedClaims[1]"),
        (json!(["provider.login.scope"]), "spaceDelimitedClaims[0]"),
        (json!("scope"), "spaceDelimitedClaims must be an array"),
    ] {
        let error = translate_with_jwt_rule_field("spaceDelimitedClaims", refused.clone())
            .expect_err("a claim that is not split must fail closed");
        assert!(error.contains(path), "{refused}: got {error}");
    }
}

/// Ferrum implements `OPTIONAL`. `PERMISSIVE` is looser, so it is accepted and
/// reported as deferred. `REQUIRED` is stricter, so it is refused.
#[test]
fn jwt_rule_presence_refuses_what_is_stricter_than_optional() {
    for accepted in ["OPTIONAL", "PERMISSIVE"] {
        let mesh = translate_with_jwt_rule_field("presence", json!(accepted))
            .unwrap_or_else(|error| panic!("{accepted} must be accepted: {error}"));
        assert_eq!(mesh.request_authentications[0].jwt_rules.len(), 1);
    }
    for refused in [json!("REQUIRED"), json!("SOMETHING_NEW"), json!(1)] {
        let error = translate_with_jwt_rule_field("presence", refused.clone())
            .expect_err("an unsupported presence must fail closed");
        assert!(
            error.contains("jwtRules[].presence supports only")
                && error.contains("notRequestPrincipals"),
            "{refused}: got {error}"
        );
    }
}

// ── #4305 targetRefs must not widen ───────────────────────────────────────

#[test]
fn request_authentication_with_singular_target_ref_is_not_widened_to_namespace() {
    let error = translate_in(
        "default",
        &[
            object(
                "gateway.networking.k8s.io/v1",
                "GatewayClass",
                "",
                "istio-waypoint",
                json!({"controllerName": "istio.io/gateway-controller"}),
            ),
            object(
                "gateway.networking.k8s.io/v1",
                "Gateway",
                "default",
                "waypoint",
                json!({
                    "gatewayClassName": "istio-waypoint",
                    "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}]
                }),
            ),
            request_authentication(
                "default",
                json!({
                    "targetRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "waypoint"
                    },
                    "jwtRules": [{
                        "issuer": "https://issuer.example.com",
                        "jwksUri": "https://issuer.example.com/jwks"
                    }]
                }),
            ),
        ],
    )
    .expect_err("a targetRef-only RequestAuthentication must not be silently widened");
    assert!(
        error.contains("targetRef is not supported"),
        "expected a fail-closed targetRef diagnostic, got: {error}"
    );
}

#[test]
fn telemetry_with_singular_target_ref_is_not_widened_to_mesh_wide() {
    let error = translate_in(
        ROOT_NS,
        &[
            object(
                "gateway.networking.k8s.io/v1",
                "GatewayClass",
                "",
                "istio-waypoint",
                json!({"controllerName": "istio.io/gateway-controller"}),
            ),
            object(
                "gateway.networking.k8s.io/v1",
                "Gateway",
                ROOT_NS,
                "ingress",
                json!({
                    "gatewayClassName": "istio-waypoint",
                    "listeners": [{"name": "mesh", "port": 15008, "protocol": "HBONE"}]
                }),
            ),
            telemetry(
                ROOT_NS,
                json!({
                    "targetRef": {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "ingress"
                    },
                    "accessLogging": [{"disabled": true}]
                }),
            ),
        ],
    )
    .expect_err("a root-namespace targetRef Telemetry must not become MeshWide");
    assert!(
        error.contains("targetRef is not supported"),
        "expected a fail-closed targetRef diagnostic, got: {error}"
    );
}

#[test]
fn selector_and_target_refs_together_are_rejected_on_both_kinds() {
    for object in [
        request_authentication(
            "default",
            json!({
                "selector": {"matchLabels": {"app": "reviews"}},
                "targetRefs": [{"kind": "Service", "name": "reviews"}],
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks"
                }]
            }),
        ),
        telemetry(
            "default",
            json!({
                "selector": {"matchLabels": {"app": "reviews"}},
                "targetRefs": [{"kind": "Service", "name": "reviews"}],
                "accessLogging": [{"disabled": true}]
            }),
        ),
    ] {
        let kind = object.kind.clone();
        let error = translate_in("default", &[object])
            .expect_err("selector + targetRefs is mutually exclusive");
        assert!(
            error.contains("at most one of selector or targetRefs"),
            "{kind}: expected the exclusivity diagnostic, got: {error}"
        );
    }
}

#[test]
fn a_selector_scoped_resource_keeps_its_workload_scope() {
    // Guardrail for the rejection above: the ordinary selector path is
    // untouched, so the fix cannot have narrowed anything else.
    let mesh = translate_in(
        "default",
        &[request_authentication(
            "default",
            json!({
                "selector": {"matchLabels": {"app": "reviews"}},
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks"
                }]
            }),
        )],
    )
    .expect("a selector-scoped RequestAuthentication still translates");
    let scope = &mesh.request_authentications[0].scope;
    assert!(matches!(scope, PolicyScope::WorkloadSelector { .. }));
}

#[test]
fn a_root_namespace_resource_without_target_refs_is_still_mesh_wide() {
    let mesh = translate_in(
        ROOT_NS,
        &[telemetry(
            ROOT_NS,
            json!({"accessLogging": [{"disabled": true}]}),
        )],
    )
    .expect("a selector-less root-namespace Telemetry is mesh-wide as before");
    assert!(matches!(
        mesh.telemetry_resources[0].scope,
        PolicyScope::MeshWide
    ));
}

// ── #4292 outlier detection defaults ──────────────────────────────────────

fn destination_rule(outlier: Value) -> K8sObject {
    object(
        "networking.istio.io/v1",
        "DestinationRule",
        "default",
        "reviews",
        json!({
            "host": "reviews.default.svc.cluster.local",
            "trafficPolicy": {"outlierDetection": outlier}
        }),
    )
}

#[test]
fn translated_outlier_detection_preserves_an_omitted_cap_for_overlay_time() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "consecutive5xxErrors": 5,
            "interval": "10s"
        }))],
    )
    .expect("DestinationRule translates");

    let outlier = mesh.destination_rules[0]
        .traffic_policy
        .as_ref()
        .and_then(|policy| policy.outlier_detection.as_ref())
        .expect("outlierDetection translated");
    assert_eq!(outlier.consecutive_errors, Some(5));
    assert_eq!(
        outlier.max_ejection_percent, None,
        "translation must not synthesize a per-block default that overwrites a lower tier"
    );
}

#[test]
fn an_explicit_max_ejection_percent_still_wins() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "consecutive5xxErrors": 5,
            "maxEjectionPercent": 50
        }))],
    )
    .expect("DestinationRule translates");

    assert_eq!(
        mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|policy| policy.outlier_detection.as_ref())
            .and_then(|outlier| outlier.max_ejection_percent),
        Some(50)
    );
}

#[test]
fn malformed_outlier_detection_values_fail_closed() {
    for (outlier, field) in [
        (json!({"consecutive5xxErrors": "5"}), "consecutive5xxErrors"),
        (json!({"consecutive5xxErrors": -1}), "consecutive5xxErrors"),
        (json!({"consecutive5xxErrors": 5.5}), "consecutive5xxErrors"),
        (
            json!({"consecutive5xxErrors": u64::from(u32::MAX) + 1}),
            "consecutive5xxErrors",
        ),
        (json!({"interval": 10}), "interval"),
        (json!({"interval": "later"}), "interval"),
        (json!({"interval": "0s"}), "interval"),
        (json!({"baseEjectionTime": 30}), "baseEjectionTime"),
        (json!({"baseEjectionTime": "later"}), "baseEjectionTime"),
        (json!({"maxEjectionPercent": "10"}), "maxEjectionPercent"),
        (json!({"maxEjectionPercent": 101}), "maxEjectionPercent"),
    ] {
        let error = translate_in("default", &[destination_rule(outlier)])
            .expect_err("an unrepresentable outlierDetection value must fail closed");
        assert!(
            error.contains(field),
            "expected a field-shaped {field} diagnostic, got: {error}"
        );
    }
}

#[test]
fn extended_outlier_fields_are_translated_and_validated() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "consecutive5xxErrors": 5,
            "consecutiveGatewayErrors": 3,
            "consecutiveLocalOriginFailures": 2,
            "minHealthPercent": 40,
            "splitExternalLocalOriginErrors": true
        }))],
    )
    .expect("valid extended outlier fields translate cleanly");
    let outlier = mesh.destination_rules[0]
        .traffic_policy
        .as_ref()
        .and_then(|policy| policy.outlier_detection.as_ref())
        .expect("outlierDetection should be translated");
    assert_eq!(outlier.consecutive_errors, Some(5));
    assert_eq!(outlier.consecutive_gateway_errors, Some(3));
    assert_eq!(outlier.consecutive_local_origin_failures, Some(2));
    assert_eq!(outlier.min_health_percent, Some(40));
    assert_eq!(outlier.split_external_local_origin_errors, Some(true));

    // Reject out-of-range or wrong-typed extended outlierDetection fields.
    for (field, payload) in [
        (
            "consecutiveGatewayErrors",
            json!({ "consecutiveGatewayErrors": -1 }),
        ),
        (
            "consecutiveGatewayErrors",
            json!({ "consecutiveGatewayErrors": 16_777_216 }),
        ),
        (
            "consecutiveLocalOriginFailures",
            json!({ "consecutiveLocalOriginFailures": "2" }),
        ),
        (
            "consecutiveLocalOriginFailures",
            json!({ "consecutiveLocalOriginFailures": 16_777_216 }),
        ),
        (
            "splitExternalLocalOriginErrors",
            json!({ "splitExternalLocalOriginErrors": "true" }),
        ),
        ("minHealthPercent", json!({ "minHealthPercent": 101 })),
        ("minHealthPercent", json!({ "minHealthPercent": -5 })),
    ] {
        let error = translate_in("default", &[destination_rule(payload)])
            .expect_err("invalid extended outlierDetection value must reject translation")
            .to_string();
        assert!(
            error.contains(field),
            "expected error mentioning {field}, got: {error}"
        );
    }
}

#[test]
fn translated_outlier_detection_preserves_an_omitted_threshold_for_overlay_time() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "interval": "10s"
        }))],
    )
    .expect("DestinationRule translates");

    let outlier = mesh.destination_rules[0]
        .traffic_policy
        .as_ref()
        .and_then(|policy| policy.outlier_detection.as_ref())
        .expect("outlierDetection translated");
    assert_eq!(
        outlier.consecutive_errors, None,
        "translation must preserve omission so a lower tier can supply the threshold"
    );
    assert_eq!(outlier.max_ejection_percent, None);
}

#[test]
fn translated_outlier_detection_empty_block_preserves_omitted_fields() {
    let mesh = translate_in("default", &[destination_rule(json!({}))])
        .expect("empty outlierDetection translates");

    assert_eq!(
        mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|policy| policy.outlier_detection.as_ref())
            .and_then(|outlier| outlier.consecutive_errors),
        None
    );
}

#[test]
fn explicit_zero_consecutive5xx_errors_is_preserved_as_disabled() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "consecutive5xxErrors": 0,
            "interval": "10s"
        }))],
    )
    .expect("DestinationRule translates");

    assert_eq!(
        mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|policy| policy.outlier_detection.as_ref())
            .and_then(|outlier| outlier.consecutive_errors),
        Some(0)
    );
}

#[test]
fn legacy_consecutive_errors_alias_is_preserved_for_overlay() {
    let mesh = translate_in(
        "default",
        &[destination_rule(json!({
            "consecutiveErrors": 9
        }))],
    )
    .expect("DestinationRule translates");

    assert_eq!(
        mesh.destination_rules[0]
            .traffic_policy
            .as_ref()
            .and_then(|policy| policy.outlier_detection.as_ref())
            .and_then(|outlier| outlier.consecutive_errors),
        Some(9)
    );
}

// ── #6656 refused RequestAuthentication fails closed ──────────────────────

/// A RequestAuthentication that translation refuses is still reported as
/// rejected, but it is published as a rule-less `refused` marker with its own
/// selector scope instead of being dropped, so the workloads it selects do not
/// silently lose JWT validation.
#[test]
fn refused_request_authentication_is_carried_as_a_fail_closed_marker() {
    let refused = request_authentication(
        "default",
        json!({
            "selector": {"matchLabels": {"app": "api"}},
            "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks",
                "outputClaimToHeaders": [
                    {"header": "x-claim", "claim": "sub"},
                    {"header": "X-Claim", "claim": "email"},
                ],
            }]
        }),
    );
    let (translation, skipped) =
        translate_k8s_objects_collecting_skips(&[refused], options("default"))
            .expect("translation completes with the resource skipped");
    assert_eq!(
        skipped.len(),
        1,
        "the resource is still reported as rejected"
    );
    assert!(
        skipped
            .keys()
            .any(|key| key.kind == "RequestAuthentication" && key.name == "ra")
    );

    let mesh = translation.config.mesh.expect("refused marker published");
    assert_eq!(mesh.request_authentications.len(), 1);
    let marker = &mesh.request_authentications[0];
    assert!(marker.refused);
    assert!(marker.jwt_rules.is_empty());
    match &marker.scope {
        PolicyScope::WorkloadSelector { selector } => {
            assert_eq!(selector.labels.get("app").map(String::as_str), Some("api"));
            assert_eq!(selector.namespace.as_deref(), Some("default"));
        }
        other => panic!("refusal must keep the selector scope, got {other:?}"),
    }
}

/// An issuer-only rule (no `jwksUri`, no `jwks`) cannot be enforced: Ferrum
/// has no OIDC discovery and native mesh admission requires a key source. It
/// is refused at translation, so the published configuration carries a
/// refusal marker and still passes mesh admission. Before, it was published as
/// an accepted rule that `validate_mesh_fields` rejected, vetoing the whole
/// reload, including a sibling refusal, and keeping the previous configuration.
#[test]
fn issuer_only_request_authentication_is_refused_and_does_not_veto_admission() {
    let issuer_only = object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "default",
        "issuer-only",
        json!({
            "selector": {"matchLabels": {"app": "api"}},
            "jwtRules": [{"issuer": "https://issuer.example.com"}]
        }),
    );
    let blank_uri = object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "default",
        "blank-uri",
        json!({
            "selector": {"matchLabels": {"app": "api"}},
            "jwtRules": [{"issuer": "https://issuer.example.com", "jwksUri": " "}]
        }),
    );
    let blank_issuer = object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "default",
        "blank-issuer",
        json!({
            "selector": {"matchLabels": {"app": "api"}},
            "jwtRules": [{"issuer": " ", "jwksUri": "https://issuer.example.com/jwks"}]
        }),
    );
    let duplicate_claims = object(
        "security.istio.io/v1",
        "RequestAuthentication",
        "default",
        "duplicate-claims",
        json!({
            "selector": {"matchLabels": {"app": "api"}},
            "jwtRules": [{
                "issuer": "https://issuer.example.com",
                "jwksUri": "https://issuer.example.com/jwks",
                "outputClaimToHeaders": [
                    {"header": "x-claim", "claim": "sub"},
                    {"header": "X-Claim", "claim": "email"},
                ],
            }]
        }),
    );
    let (translation, skipped) = translate_k8s_objects_collecting_skips(
        &[issuer_only, blank_uri, blank_issuer, duplicate_claims],
        options("default"),
    )
    .expect("translation completes with the resources skipped");
    let mut skipped_names: Vec<&str> = skipped.keys().map(|key| key.name.as_str()).collect();
    skipped_names.sort_unstable();
    assert_eq!(
        skipped_names,
        vec![
            "blank-issuer",
            "blank-uri",
            "duplicate-claims",
            "issuer-only"
        ]
    );

    let mesh = translation
        .config
        .mesh
        .as_deref()
        .expect("refused markers published");
    assert_eq!(mesh.request_authentications.len(), 4);
    assert!(
        mesh.request_authentications
            .iter()
            .all(|ra| ra.refused && ra.jwt_rules.is_empty())
    );
    let errors = translation.config.validate_mesh_fields();
    assert!(
        errors.is_empty(),
        "published refusal markers must pass mesh admission: {errors:?}"
    );
}

/// A valid RequestAuthentication is never marked refused.
#[test]
fn accepted_request_authentication_is_not_marked_refused() {
    let (translation, skipped) = translate_k8s_objects_collecting_skips(
        &[request_authentication(
            "default",
            json!({
                "jwtRules": [{
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks",
                }]
            }),
        )],
        options("default"),
    )
    .expect("translation completes");
    assert!(skipped.is_empty());
    let mesh = translation.config.mesh.expect("mesh present");
    assert!(!mesh.request_authentications[0].refused);
}

/// Backend-equivalent spellings are one destination (`X_Tenant_Id` reaches a
/// CGI-style backend as `X-Tenant-Id`), and underscore spellings of reserved
/// destinations are reserved, in translation and native mesh admission alike.
#[test]
fn underscore_equivalent_output_claim_destinations_are_rejected() {
    for headers in [
        json!([
            {"header": "X-Tenant-Id", "claim": "tenant"},
            {"header": "X_Tenant_Id", "claim": "role"},
        ]),
        json!([{"header": "X_Real_IP", "claim": "sub"}]),
    ] {
        let error = translate_in(
            "default",
            &[request_authentication(
                "default",
                json!({
                    "jwtRules": [{
                        "issuer": "https://issuer.example.com",
                        "jwksUri": "https://issuer.example.com/jwks",
                        "outputClaimToHeaders": headers,
                    }]
                }),
            )],
        )
        .expect_err("backend-equivalent destination must be refused");
        assert!(error.contains("outputClaimToHeaders"), "{error}");
    }

    let native = ferrum_edge::modes::mesh::config::validate_mesh_jwt_output_claim_headers(&[
        ferrum_edge::modes::mesh::config::MeshJwtClaimHeader {
            header: "x-tenant-id".to_string(),
            claim: "tenant".to_string(),
        },
        ferrum_edge::modes::mesh::config::MeshJwtClaimHeader {
            header: "x_tenant_id".to_string(),
            claim: "role".to_string(),
        },
    ])
    .expect_err("native mesh admission must agree with translation");
    assert!(native.contains("more than once"), "{native}");
}

/// A marker-only translation (every mesh object refused) keeps the configured
/// Istio root namespace, so a mesh-wide refusal stays owned by it.
#[test]
fn refused_marker_only_translation_keeps_the_custom_root_namespace() {
    let options = K8sTranslationOptions::new(
        "mesh-root".to_string(),
        TrustDomain::new("cluster.local").expect("test trust domain"),
    )
    .with_istio_root_namespace("mesh-root".to_string());
    let refused = request_authentication(
        "mesh-root",
        json!({
            "jwtRules": [{"jwksUri": "https://issuer.example.com/jwks"}]
        }),
    );
    let (translation, skipped) = translate_k8s_objects_collecting_skips(&[refused], options)
        .expect("translation completes with the resource skipped");
    assert_eq!(skipped.len(), 1);
    let mesh = translation.config.mesh.expect("refused marker published");
    assert_eq!(mesh.istio_root_namespace, "mesh-root");
    assert!(mesh.request_authentications[0].refused);
    assert!(matches!(
        mesh.request_authentications[0].scope,
        PolicyScope::MeshWide
    ));
}
