//! Tests for the ai_tool_governor plugin.

use ferrum_edge::{
    _test_support::clone_log_metadata,
    config::{BackendAllowIps, BackendEgressPolicy},
    plugins::{
        Plugin, PluginFailurePolicy, PluginHttpClient, PluginResult, RequestContext,
        ResponseStreamAction, ResponseStreamInspector,
        ai_tool_governor::{
            AI_TOOL_GOVERNOR_APPROVAL_KEYS, AI_TOOL_GOVERNOR_BLOCKED_PATTERN_KEYS,
            AI_TOOL_GOVERNOR_CONFIG_KEYS, AI_TOOL_GOVERNOR_INSPECT_KEYS,
            AI_TOOL_GOVERNOR_OBSERVABILITY_KEYS, AI_TOOL_GOVERNOR_RESPONSE_KEYS,
            AI_TOOL_GOVERNOR_TOOL_POLICY_KEYS, AiToolGovernor,
        },
        available_plugins,
        correlation_id::CorrelationId,
        create_plugin_with_http_client, create_response_stream_inspector, plugin_failure_policy,
        priority, validate_plugin_config,
    },
    proxy::deferred_log::BodyOutcome,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::plugin_utils::{assert_continue, assert_reject, create_test_context};

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn make(config: Value) -> AiToolGovernor {
    AiToolGovernor::new(&config, PluginHttpClient::default()).expect("valid config")
}

fn try_make(config: Value) -> Result<AiToolGovernor, String> {
    AiToolGovernor::new(&config, PluginHttpClient::default())
}

fn json_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers
}

/// A request context shaped like the JSON POSTs this plugin governs.
fn json_post_ctx() -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx
}

/// A buffered OpenAI chat-completion response carrying a single tool call.
/// `arguments` is the JSON-encoded arguments *string*, as OpenAI emits.
fn response_with_tool_call(name: &str, arguments: &str) -> Vec<u8> {
    json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": Value::Null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
    })
    .to_string()
    .into_bytes()
}

/// Assert that no metadata value contains `needle` (raw-secret leak guard).
fn assert_no_metadata_contains(ctx: &RequestContext, needle: &str) {
    for (key, value) in &ctx.metadata {
        assert!(
            !value.contains(needle),
            "metadata key {key:?} leaked {needle:?}: {value:?}"
        );
    }
}

/// Assert that metadata owned by this plugin contains no raw governed value.
///
/// Request tests deliberately retain the proxy's `request_body` buffer in
/// context metadata; that transport-owned copy is not emitted by the governor
/// and must not make a governor-metadata leak assertion fail vacuously.
fn assert_no_governor_metadata_contains(ctx: &RequestContext, needle: &str) {
    for (key, value) in &ctx.metadata {
        if !key.starts_with("ai_tool_governor.") {
            continue;
        }
        assert!(
            !value.contains(needle),
            "governor metadata key {key:?} leaked {needle:?}: {value:?}"
        );
    }
}

/// Drive a full SSE body through an inspector, returning all forwarded bytes and
/// whether the stream was terminated.
async fn drive_stream(
    inspector: &mut Box<dyn ResponseStreamInspector>,
    chunks: &[&[u8]],
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut terminated = false;
    for chunk in chunks {
        match inspector
            .on_chunk(&bytes::Bytes::copy_from_slice(chunk))
            .await
        {
            ResponseStreamAction::Forward(bytes) => out.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                if let Some(bytes) = bytes {
                    out.extend_from_slice(&bytes);
                }
                terminated = true;
                break;
            }
        }
    }
    if !terminated {
        match inspector.on_end().await {
            ResponseStreamAction::Forward(bytes) => out.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                if let Some(bytes) = bytes {
                    out.extend_from_slice(&bytes);
                }
                terminated = true;
            }
        }
    }
    (out, terminated)
}

// ---------------------------------------------------------------------------
// Registration / metadata
// ---------------------------------------------------------------------------

#[test]
fn plugin_is_registered_and_priority_is_correct() {
    assert!(available_plugins().contains(&"ai_tool_governor"));
    assert_eq!(priority::AI_TOOL_GOVERNOR, 2978);

    let config = json!({ "tools": { "x": { "action": "allow" } } });
    let plugin =
        create_plugin_with_http_client("ai_tool_governor", &config, PluginHttpClient::default())
            .expect("construction succeeds")
            .expect("plugin exists");
    assert_eq!(plugin.name(), "ai_tool_governor");
    assert_eq!(plugin.priority(), 2978);
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

#[test]
fn rejects_non_object_config() {
    assert!(try_make(json!("nope")).is_err());
}

#[test]
fn rejects_invalid_mode() {
    let err = try_make(json!({ "mode": "audit", "tools": { "x": { "action": "allow" } } }))
        .err()
        .unwrap();
    assert!(err.contains("mode"), "{err}");
}

#[test]
fn rejects_invalid_default_action() {
    let err =
        try_make(json!({ "default_action": "maybe", "tools": { "x": { "action": "allow" } } }))
            .err()
            .unwrap();
    assert!(err.contains("default_action"), "{err}");
}

#[test]
fn rejects_invalid_tool_action() {
    let err = try_make(json!({ "tools": { "x": { "action": "explode" } } }))
        .err()
        .unwrap();
    assert!(err.contains("invalid `action`"), "{err}");
}

#[test]
fn rejects_bad_regex() {
    let err = try_make(json!({
        "tools": { "x": { "action": "deny", "blocked_arg_patterns": [{ "name": "n", "regex": "(" }] } }
    }))
    .err().unwrap();
    assert!(err.contains("invalid regex"), "{err}");
}

#[test]
fn rejects_non_object_json_schema() {
    let err = try_make(json!({
        "tools": { "x": { "action": "allow", "json_schema": "not-a-schema" } }
    }))
    .err()
    .unwrap();
    assert!(err.contains("json_schema"), "{err}");
}

#[test]
fn invalid_json_schema_does_not_retain_document_values() {
    let error = try_make(json!({
        "tools": {"x": {
            "action": "allow",
            "json_schema": {"type": "UNREGISTERED_SCHEMA_TOKEN"}
        }}
    }))
    .err()
    .unwrap();
    assert!(
        error.contains("`json_schema` is not a valid JSON Schema"),
        "{error}"
    );
    assert!(!error.contains("UNREGISTERED_SCHEMA_TOKEN"), "{error}");
}

#[test]
fn rejects_require_approval_without_endpoint() {
    let err = try_make(json!({ "tools": { "x": { "action": "require_approval" } } }))
        .err()
        .unwrap();
    assert!(err.contains("approval.endpoint_url"), "{err}");
}

#[test]
fn rejects_non_http_approval_endpoint() {
    let err = try_make(json!({
        "tools": { "x": { "action": "require_approval" } },
        "approval": { "endpoint_url": "ftp://approve.example.com/x" }
    }))
    .err()
    .unwrap();
    assert!(err.contains("http/https"), "{err}");
}

#[test]
fn rejects_excessive_approval_cache_ttl() {
    let err = try_make(json!({
        "tools": { "x": { "action": "require_approval" } },
        "approval": {
            "endpoint_url": "https://approve.example.com/x",
            "cache_ttl_seconds": u64::MAX
        }
    }))
    .err()
    .unwrap();
    assert!(err.contains("approval.cache_ttl_seconds"), "{err}");
}

#[test]
fn rejects_non_error_deny_status_codes() {
    for status in [100, 200, 302, 399, 600] {
        let err = try_make(json!({
            "tools": { "x": { "action": "deny" } },
            "response": { "deny_status_code": status }
        }))
        .err()
        .unwrap();
        assert!(err.contains("error status"), "status {status}: {err}");
    }

    for status in [400, 599] {
        assert!(
            try_make(json!({
                "tools": { "x": { "action": "deny" } },
                "response": { "deny_status_code": status }
            }))
            .is_ok(),
            "HTTP error status {status} should be accepted"
        );
    }
}

#[test]
fn rejects_no_inspection_surface() {
    let err = try_make(json!({
        "tools": { "x": { "action": "deny" } },
        "inspect": {
            "request_tool_definitions": false,
            "response_tool_calls": false,
            "streaming_response_tool_calls": false,
            "mcp_tool_calls": false,
            "a2a_methods": false
        }
    }))
    .err()
    .unwrap();
    assert!(err.contains("inspect"), "{err}");
}

#[test]
fn rejects_noop_empty_tools_with_default_allow() {
    let err = try_make(json!({ "default_action": "allow", "tools": {} }))
        .err()
        .unwrap();
    assert!(err.contains("no effect"), "{err}");
}

#[test]
fn accepts_empty_tools_when_default_action_denies() {
    // default_action=deny governs everything, so no explicit tool policies is fine.
    assert!(try_make(json!({ "default_action": "deny", "tools": {} })).is_ok());
}

#[test]
fn disabled_config_skips_policy_validation() {
    // Known keys with invalid *values* remain ignored when disabled. Unknown
    // key names are still rejected (see unknown-key tests below).
    assert!(
        try_make(json!({
            "enabled": false,
            "mode": "invalid",
            "tools": { "": { "action": "invalid" } },
            "inspect": {
                "request_tool_definitions": false,
                "response_tool_calls": false,
                "streaming_response_tool_calls": false,
                "mcp_tool_calls": false,
                "a2a_methods": false
            }
        }))
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Unknown-key admission (GHSA-hf5h-425j-58v5)
// ---------------------------------------------------------------------------

fn baseline_allow_policy() -> Value {
    json!({
        "default_action": "deny",
        "tools": {
            "github.create_pr": {
                "action": "allow",
                "required_args": ["ticket_id"],
                "max_arg_bytes": 1024,
                "blocked_arg_patterns": [{ "name": "secret", "regex": "(?i)token" }],
                "json_schema": {
                    "type": "object",
                    "required": ["ticket_id"],
                    "properties": {
                        "ticket_id": { "type": "string" },
                        "x-custom-keyword": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            }
        },
        "inspect": {
            "response_tool_calls": true,
            "request_tool_definitions": true
        },
        "approval": {
            "endpoint_url": "https://approval.example/decide",
            "timeout_ms": 1500
        },
        "response": { "deny_status_code": 403 },
        "observability": { "emit_metadata": true, "hash_arguments": true }
    })
}

fn assert_rendered_unknown_governor_config(
    config: Value,
    path: &str,
    typo: &str,
    suggestion: &str,
) {
    let error = try_make(config)
        .err()
        .expect("unknown keys must reject admission");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(
        rendered.contains(&format!("ai_tool_governor: `{path}`:")),
        "{rendered}"
    );
    assert!(
        rendered.contains("unknown configuration key(s)"),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!("did you mean `{suggestion}`?")),
        "{rendered}"
    );
    for supplied in ["918273", typo, "payloadKey", "payloadValue"] {
        assert!(!rendered.contains(supplied), "{rendered}");
    }
}

#[test]
fn rendered_unknown_fixed_sections_retain_schema_context_without_supplied_data() {
    for (section, typo, suggestion) in [
        ("", "modde", "mode"),
        ("inspect", "response_tool_callz", "response_tool_calls"),
        ("approval", "timeout_mz", "timeout_ms"),
        ("response", "deny_status_codz", "deny_status_code"),
        ("observability", "emit_metadatz", "emit_metadata"),
    ] {
        for (key, payload) in [
            ("suppliedKey918273", json!("payloadValue918273")),
            ("918273", json!({"payloadKey918273": "payloadValue918273"})),
            (
                "'suppliedKey918273\"\\\n`suppliedTail918273`",
                json!([918273]),
            ),
        ] {
            let mut config = baseline_allow_policy();
            let path = if section.is_empty() {
                "config".to_string()
            } else {
                format!("config.{section}")
            };
            let object = if section.is_empty() {
                &mut config
            } else {
                &mut config[section]
            };
            object[typo] = payload.clone();
            object[key] = payload;
            assert_rendered_unknown_governor_config(config, &path, typo, suggestion);
        }
    }
}

#[test]
fn rendered_unknown_tool_keys_withhold_names_and_retain_second_pattern_index() {
    for name in [
        "suppliedTool918273",
        "918273",
        "'suppliedTool918273\"\\\n`suppliedTail918273`",
    ] {
        let payload = json!({"payloadKey918273": ["payloadValue918273", 918273]});
        // The missing action has a structured near-miss. Admission must still
        // reject it in the early key sweep before ordinary policy parsing.
        let config = json!({"tools": {(name): {"actoin": payload, (name): payload}}});
        assert_rendered_unknown_governor_config(config, "config.tools", "actoin", "action");

        let config = json!({"tools": {(name): {
            "action": "allow",
            "blocked_arg_patterns": [
                {"name": "valid-preceding-pattern", "regex": "prior"},
                {"name": name, "regxe": payload, (name): payload}
            ]
        }}});
        assert_rendered_unknown_governor_config(
            config,
            "config.tools.*.blocked_arg_patterns[1]",
            "regxe",
            "regex",
        );
    }
}

fn assert_unknown_key_error(err: &str, path_fragment: &str, typo: &str) {
    assert!(
        err.contains("unknown configuration key"),
        "missing unknown-key wording: {err}"
    );
    assert!(
        err.contains(typo),
        "error must name the typo {typo:?}: {err}"
    );
    assert!(
        err.contains(path_fragment),
        "error must be path-qualified with {path_fragment:?}: {err}"
    );
}

type UnknownKeyCase = (
    &'static str,
    fn() -> Value,
    &'static str,
    Option<&'static str>,
);

#[test]
fn rejects_enforcement_relevant_unknown_keys_with_path_and_suggestion() {
    let cases: &[UnknownKeyCase] = &[
        (
            "modde",
            || {
                let mut cfg = baseline_allow_policy();
                cfg.as_object_mut()
                    .unwrap()
                    .insert("modde".into(), json!("enforce"));
                cfg
            },
            "config.modde",
            Some("mode"),
        ),
        (
            "default_acton",
            || {
                let mut cfg = baseline_allow_policy();
                cfg.as_object_mut()
                    .unwrap()
                    .insert("default_acton".into(), json!("deny"));
                cfg
            },
            "config.default_acton",
            Some("default_action"),
        ),
        (
            "inspect.response_tool_call",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["inspect"]
                    .as_object_mut()
                    .unwrap()
                    .insert("response_tool_call".into(), json!(true));
                cfg
            },
            "config.inspect.response_tool_call",
            Some("response_tool_calls"),
        ),
        (
            "tools.required_arg",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["tools"]["github.create_pr"]
                    .as_object_mut()
                    .unwrap()
                    .insert("required_arg".into(), json!(["ticket_id"]));
                cfg
            },
            "config.tools.github.create_pr.required_arg",
            Some("required_args"),
        ),
        (
            "tools.max_arg_byte",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["tools"]["github.create_pr"]
                    .as_object_mut()
                    .unwrap()
                    .insert("max_arg_byte".into(), json!(1024));
                cfg
            },
            "config.tools.github.create_pr.max_arg_byte",
            Some("max_arg_bytes"),
        ),
        (
            "tools.blocked_arg_pattern",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["tools"]["github.create_pr"]
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        "blocked_arg_pattern".into(),
                        json!([{ "name": "secret", "regex": "x" }]),
                    );
                cfg
            },
            "config.tools.github.create_pr.blocked_arg_pattern",
            Some("blocked_arg_patterns"),
        ),
        (
            "tools.json_shema",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["tools"]["github.create_pr"]
                    .as_object_mut()
                    .unwrap()
                    .insert("json_shema".into(), json!({"type": "object"}));
                cfg
            },
            "config.tools.github.create_pr.json_shema",
            Some("json_schema"),
        ),
        (
            "blocked_arg_patterns[0].regexx",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["tools"]["github.create_pr"]["blocked_arg_patterns"][0]
                    .as_object_mut()
                    .unwrap()
                    .insert("regexx".into(), json!("token"));
                cfg
            },
            "config.tools.github.create_pr.blocked_arg_patterns[0].regexx",
            Some("regex"),
        ),
        (
            "approval.endpoint_urll",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["approval"]
                    .as_object_mut()
                    .unwrap()
                    .insert("endpoint_urll".into(), json!("https://x.example/y"));
                cfg
            },
            "config.approval.endpoint_urll",
            Some("endpoint_url"),
        ),
        (
            "response.deny_status_cod",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["response"]
                    .as_object_mut()
                    .unwrap()
                    .insert("deny_status_cod".into(), json!(403));
                cfg
            },
            "config.response.deny_status_cod",
            Some("deny_status_code"),
        ),
        (
            "observability.emit_metdata",
            || {
                let mut cfg = baseline_allow_policy();
                cfg["observability"]
                    .as_object_mut()
                    .unwrap()
                    .insert("emit_metdata".into(), json!(true));
                cfg
            },
            "config.observability.emit_metdata",
            Some("emit_metadata"),
        ),
    ];

    for (label, build, path_fragment, suggestion) in cases {
        let config = build();
        let err = try_make(config.clone())
            .err()
            .unwrap_or_else(|| panic!("expected unknown-key rejection for {label}"));
        assert_unknown_key_error(
            &err,
            path_fragment,
            path_fragment.rsplit('.').next().unwrap(),
        );
        if let Some(expected) = suggestion {
            assert!(
                err.contains(&format!("did you mean `{expected}`")),
                "{label}: missing suggestion for {expected}: {err}"
            );
        }

        let shared = validate_plugin_config("ai_tool_governor", &config)
            .expect_err("shared admission must reject the same typo");
        assert!(
            shared.contains("unknown configuration key"),
            "{label}: shared admission wording: {shared}"
        );
        assert!(
            shared.contains(path_fragment),
            "{label}: shared admission path: {shared}"
        );
    }
}

#[test]
fn disabled_config_still_rejects_unknown_keys() {
    let err = try_make(json!({
        "enabled": false,
        "required_arg": ["ticket_id"],
        "modde": "enforce"
    }))
    .err()
    .expect("unknown keys must fail even when disabled");
    assert!(err.contains("unknown configuration key"), "{err}");
    assert!(
        err.contains("config.modde") || err.contains("config.required_arg"),
        "{err}"
    );
}

#[test]
fn accepts_free_form_tool_names_and_open_json_schema_keywords() {
    assert!(
        try_make(baseline_allow_policy()).is_ok(),
        "arbitrary tool names and JSON Schema keywords must remain accepted"
    );
    assert!(
        try_make(json!({
            "default_action": "deny",
            "tools": {
                "org.custom/tool-name.v2": {
                    "action": "allow",
                    "json_schema": {
                        "type": "object",
                        "$comment": "operator note",
                        "unevaluatedProperties": false,
                        "properties": { "q": { "type": "string" } }
                    }
                }
            }
        }))
        .is_ok()
    );
}

#[test]
fn null_optional_fields_keep_existing_type_errors() {
    // Present-but-null is not treated as absent for typed optional fields.
    let err = try_make(json!({
        "default_action": "deny",
        "tools": { "x": { "action": "allow" } },
        "mode": null
    }))
    .err()
    .expect("null mode must type-error");
    assert!(err.contains("mode"), "{err}");
    assert!(!err.contains("unknown configuration key"), "{err}");
}

#[test]
fn shared_admission_and_failure_policy_for_unknown_keys() {
    let config = json!({
        "default_action": "deny",
        "tools": {
            "search": {
                "action": "allow",
                "required_arg": ["q"]
            }
        }
    });
    let err = validate_plugin_config("ai_tool_governor", &config)
        .expect_err("shared admission must use the strict constructor");
    assert!(err.contains("config.tools.search.required_arg"), "{err}");
    assert!(err.contains("did you mean `required_args`"), "{err}");
    assert_eq!(
        plugin_failure_policy("ai_tool_governor"),
        Some(PluginFailurePolicy::FailClosed)
    );
}

#[tokio::test]
async fn multiple_instances_admit_independently_for_unknown_keys() {
    let good = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let bad = try_make(json!({
        "default_action": "deny",
        "tools": {
            "report.read": {
                "action": "allow",
                "required_arg": ["id"]
            }
        }
    }));
    assert!(
        bad.err()
            .map(|e| e.contains("config.tools.report.read.required_arg"))
            .unwrap_or(false),
        "second instance typo must fail on its own config"
    );
    // The good instance remains usable after a sibling config fails admission.
    let mut ctx = create_test_context();
    assert_continue(
        good.on_response_body(
            &mut ctx,
            200,
            &mut json_headers(),
            &response_with_tool_call("report.read", "{}"),
        )
        .await,
    );
}

#[test]
fn dry_run_require_approval_does_not_require_endpoint() {
    assert!(
        try_make(json!({
            "mode": "dry_run",
            "tools": { "deploy": { "action": "require_approval" } }
        }))
        .is_ok()
    );
}

#[test]
fn approval_endpoint_literal_ip_is_screened_by_egress_policy() {
    let client = PluginHttpClient::default_with_backend_allow_ips(
        BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
    );
    let err = AiToolGovernor::new(
        &json!({
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": { "endpoint_url": "http://10.0.0.5/approve" }
        }),
        client,
    )
    .err()
    .unwrap();
    assert!(err.contains("backend egress policy"), "{err}");
}

// ---------------------------------------------------------------------------
// Buffered response tool-call inspection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn allows_tool_in_allowlist() {
    let plugin = make(json!({ "tools": { "github.create_pr": { "action": "allow" } } }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("github.create_pr", "{\"repo\":\"acme/app\"}");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow")
    );
}

#[tokio::test]
async fn denies_unknown_tool_via_default_deny() {
    let plugin =
        make(json!({ "default_action": "deny", "tools": { "safe": { "action": "allow" } } }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("kubectl.apply", "{}");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(403));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn denies_explicit_deny_tool() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "deny" } } }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("kubectl.apply", "{}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

#[tokio::test]
async fn denies_on_max_arg_bytes() {
    let plugin = make(json!({
        "tools": { "github.create_pr": { "action": "allow", "max_arg_bytes": 8 } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call(
        "github.create_pr",
        "{\"repo\":\"acme/app\",\"title\":\"big\"}",
    );
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

#[tokio::test]
async fn denies_on_missing_required_args() {
    let plugin = make(json!({
        "tools": { "github.create_pr": { "action": "allow", "required_args": ["repo", "title", "body"] } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("github.create_pr", "{\"repo\":\"acme/app\"}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

#[tokio::test]
async fn json_schema_allows_and_denies() {
    let schema = json!({
        "type": "object",
        "required": ["path", "content"],
        "properties": {
            "path": { "type": "string", "pattern": "^/workspace/" },
            "content": { "type": "string" }
        }
    });
    let plugin = make(json!({
        "tools": { "filesystem.write": { "action": "allow", "json_schema": schema } }
    }));

    // Conforming arguments pass.
    let mut ctx = create_test_context();
    let ok = response_with_tool_call(
        "filesystem.write",
        "{\"path\":\"/workspace/a\",\"content\":\"x\"}",
    );
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &ok)
            .await,
    );

    // A path outside /workspace/ violates the pattern → deny.
    let mut ctx = create_test_context();
    let bad = response_with_tool_call(
        "filesystem.write",
        "{\"path\":\"/etc/passwd\",\"content\":\"x\"}",
    );
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &bad)
            .await,
        Some(403),
    );
}

#[tokio::test]
async fn regex_blocked_arg_denies() {
    let plugin = make(json!({
        "tools": {
            "github.create_pr": {
                "action": "allow",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "(?i)(api[_-]?key|password|token)" }]
            }
        }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call(
        "github.create_pr",
        "{\"repo\":\"acme/app\",\"body\":\"my api_key is x\"}",
    );
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

#[tokio::test]
async fn dry_run_emits_metadata_but_does_not_reject() {
    let plugin = make(json!({
        "mode": "dry_run",
        "tools": { "kubectl.apply": { "action": "deny" } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("kubectl.apply", "{}");
    // Dry-run never rejects...
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    // ...but records what would have happened.
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.mode")
            .map(String::as_str),
        Some("dry_run")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn non_json_and_non_2xx_are_ignored() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "deny" } } }));
    let body = response_with_tool_call("kubectl.apply", "{}");

    // Non-2xx status: not inspected.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 500, &mut json_headers(), &body)
            .await,
    );

    // Non-JSON content-type with a genuinely non-JSON body: not inspected.
    let mut html = HashMap::new();
    html.insert("content-type".to_string(), "text/html".to_string());
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut html, b"<html>hi</html>")
            .await,
    );

    // A non-JSON content-type does NOT skip a JSON-shaped body: a header rule
    // that strips/relabels `Content-Type` must not disable governance of the
    // intact Chat Completions JSON underneath.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut html, &body)
            .await,
        Some(403),
    );
}

// ---------------------------------------------------------------------------
// Redaction + hashing (no raw-secret leaks)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn redacts_matched_args_and_never_leaks_secret_in_metadata() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));

    let body = response_with_tool_call(
        "filesystem.write",
        "{\"path\":\"/workspace/a\",\"token\":\"sk-SUPERSECRET123\"}",
    );
    let mut ctx = create_test_context();

    // redact_args forwards (does not block)...
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    // ...records the redaction...
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.redacted_tools")
            .map(String::as_str),
        Some("filesystem.write")
    );
    // ...and never puts the raw secret in metadata (only hashes).
    assert_no_metadata_contains(&ctx, "SUPERSECRET");
    assert!(
        ctx.metadata
            .contains_key("ai_tool_governor.arguments_hashes")
    );

    // The transform rewrites the secret out of the delivered body. Preflight
    // already computed the rewrite once; the transform must reuse that result
    // (or an equivalent fresh compute on memo miss) without changing output.
    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("body is rewritten");
    let text = String::from_utf8(transformed).unwrap();
    assert!(!text.contains("SUPERSECRET"), "secret leaked: {text}");
    assert!(
        text.contains("[REDACTED_TOOL_ARG:secret]"),
        "placeholder missing: {text}"
    );
}

/// Tool names and raw argument strings are arbitrary JSON strings, so the
/// request-scoped redaction memo key must not rely on a delimiter that either
/// input can contain. These two distinct pairs collided under `name + NUL +
/// args`; each call must receive only its own preflighted rewrite.
#[tokio::test]
async fn redaction_memos_distinguish_embedded_nul_boundaries() {
    let plugin = make(json!({
        "tools": {
            "a": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "first", "regex": "b" }]
            },
            "a\u{0}": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "second", "regex": "b" }]
            }
        }
    }));
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "tool_calls": [
                    {
                        "id": "call_first",
                        "type": "function",
                        "function": { "name": "a", "arguments": "\u{0}b" }
                    },
                    {
                        "id": "call_second",
                        "type": "function",
                        "function": { "name": "a\u{0}", "arguments": "b" }
                    }
                ]
            }
        }]
    }))
    .expect("serialize NUL-boundary redaction response");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("both tool calls require redaction");
    let json: Value = serde_json::from_slice(&transformed).expect("transformed response JSON");
    let calls = json["choices"][0]["message"]["tool_calls"]
        .as_array()
        .expect("tool call array");
    assert_eq!(
        calls[0]["function"]["arguments"],
        json!("\u{0}[REDACTED_TOOL_ARG:first]")
    );
    assert_eq!(
        calls[1]["function"]["arguments"],
        json!("[REDACTED_TOOL_ARG:second]")
    );
}

#[tokio::test]
async fn redacts_non_string_response_arguments_before_forwarding() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));

    let body = json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "function": {
                        "name": "filesystem.write",
                        "arguments": { "path": "/tmp/a", "token": "sk-STRUCTUREDSECRET123" }
                    }
                }]
            }
        }]
    })
    .to_string()
    .into_bytes();
    let mut ctx = create_test_context();

    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("structured arguments are redacted");
    let text = String::from_utf8(transformed).unwrap();
    assert!(!text.contains("STRUCTUREDSECRET"), "secret leaked: {text}");
    assert!(text.contains("[REDACTED_TOOL_ARG:secret]"), "{text}");
}

/// A header transform that strips/relabels `Content-Type` away from JSON must
/// not skip the redaction transform for a body this plugin already governed as
/// JSON-shaped — otherwise the matched argument is forwarded unredacted while
/// the final re-check skips the unchanged governed hash.
#[tokio::test]
async fn relabeled_json_shaped_response_is_still_redacted_by_transform() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));

    let body = response_with_tool_call(
        "filesystem.write",
        "{\"path\":\"/workspace/a\",\"token\":\"sk-RELABELEDSECRET123\"}",
    );
    let mut html = HashMap::new();
    html.insert("content-type".to_string(), "text/html".to_string());
    let mut ctx = create_test_context();

    // The relabeled body is still governed via the JSON-shaped fallback and
    // records the redact decision.
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut html, &body)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.redacted_tools")
            .map(String::as_str),
        Some("filesystem.write")
    );

    // The redaction transform must also apply despite the non-JSON label.
    let transformed = plugin
        .transform_response_body_with_context(&mut ctx, &body, Some("text/html"), &html)
        .await
        .expect("relabeled governed body is rewritten");
    let text = String::from_utf8(transformed.clone()).unwrap();
    assert!(!text.contains("RELABELEDSECRET"), "secret leaked: {text}");
    assert!(text.contains("[REDACTED_TOOL_ARG:secret]"), "{text}");

    // The governed hash (recorded off `ctx.metadata`, on a non-serialized
    // request field so an arg-derived hash cannot leak to logs) now tracks the
    // redacted body, so the final re-check treats the plugin's own redaction as
    // already governed and forwards it untouched — observed here as a `Continue`
    // that does NOT re-run redaction/approval. The internal marker is no longer
    // observable from an external test, so this asserts the behavior it drives.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &html, &transformed)
            .await,
    );
    // Defense in depth: the raw secret must never appear in transaction
    // metadata (the governed-hash / call-identity markers moved off metadata).
    assert_no_metadata_contains(&ctx, "RELABELEDSECRET");

    // A non-JSON body that was never governed as JSON-shaped stays untouched:
    // the fallback keys off this plugin's own governed-response marker.
    let mut fresh = create_test_context();
    assert!(
        plugin
            .transform_response_body_with_context(&mut fresh, &body, Some("text/html"), &html)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn dry_run_does_not_mutate_response_arguments() {
    let plugin = make(json!({
        "mode": "dry_run",
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));

    let body = response_with_tool_call("filesystem.write", "{\"token\":\"sk-DRYRUNSECRET123\"}");
    let mut ctx = create_test_context();
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers()
            )
            .await
            .is_none(),
        "dry-run must not mutate the delivered response body"
    );
}

#[tokio::test]
async fn response_transform_respects_response_tool_calls_toggle() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));

    let body = response_with_tool_call("filesystem.write", "{\"token\":\"sk-TOGGLESECRET123\"}");
    let mut ctx = create_test_context();
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers()
            )
            .await
            .is_none(),
        "response transform must be disabled when response_tool_calls=false"
    );
}

#[tokio::test]
async fn arguments_hashes_do_not_contain_raw_arguments() {
    let plugin = make(json!({ "tools": { "github.create_pr": { "action": "allow" } } }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("github.create_pr", "{\"repo\":\"acme/SENSITIVE\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let hashes = ctx
        .metadata
        .get("ai_tool_governor.arguments_hashes")
        .expect("hashes present");
    assert!(
        !hashes.contains("SENSITIVE"),
        "raw args leaked into hash metadata"
    );
    // A SHA-256 hex is 64 chars.
    assert_eq!(hashes.len(), 64);
}

// ---------------------------------------------------------------------------
// Request tool-definition inspection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn denies_request_exposing_disallowed_tool_definition() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "messages": [],
            "tools": [
                { "type": "function", "function": { "name": "github.create_pr" } },
                { "type": "function", "function": { "name": "kubectl.apply" } }
            ]
        })
        .to_string(),
    );
    let mut headers = json_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn blocks_request_exposing_approval_required_tool_definition() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(0)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "messages": [],
            "tools": [
                { "type": "function", "function": { "name": "deploy" } }
            ]
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
    server.verify().await;
}

#[tokio::test]
async fn allows_request_exposing_only_permitted_tools() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "tools": [{ "type": "function", "function": { "name": "github.create_pr" } }] })
            .to_string(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

#[tokio::test]
async fn request_definition_dry_run_records_distinct_decision() {
    let plugin = make(json!({
        "default_action": "allow",
        "tools": {
            "report.read": { "action": "dry_run", "risk": "high" },
            "status.read": { "action": "allow" }
        },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "tools": [
                { "type": "function", "function": { "name": "report.read" } },
                { "type": "function", "function": { "name": "status.read" } }
            ]
        })
        .to_string(),
    );
    let mut headers = json_headers();

    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("dry_run")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("report.read")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.risk")
            .map(String::as_str),
        Some("high")
    );
}

// ---------------------------------------------------------------------------
// MCP tools/call inspection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn denies_mcp_tools_call_for_denied_tool() {
    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
}

// ---------------------------------------------------------------------------
// Approval webhook
// ---------------------------------------------------------------------------

fn approval_config(endpoint: &str) -> Value {
    json!({
        "tools": { "deploy": { "action": "require_approval", "risk": "high" } },
        "approval": { "endpoint_url": endpoint, "cache_ttl_seconds": 300 }
    })
}

#[tokio::test]
async fn approval_allow_forwards() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "decision": "allow", "approval_id": "appr-1" })),
        )
        .mount(&server)
        .await;

    let plugin = make(approval_config(&format!("{}/approve", server.uri())));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("approved")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.approval_id")
            .map(String::as_str),
        Some("appr-1")
    );
}

#[tokio::test]
async fn correlation_id_composition_populates_generated_and_preserved_approval_request_ids() {
    let server = MockServer::start().await;
    let correlation = CorrelationId::new(&json!({})).expect("valid correlation config");
    let external_correlation = CorrelationId::new(&json!({
        "header_name": "x-external-correlation-id"
    }))
    .expect("valid external correlation config");

    let mut generated_ctx = create_test_context();
    generated_ctx.headers.insert(
        "x-external-correlation-id".to_string(),
        "attacker-controlled-alias".to_string(),
    );
    assert_continue(correlation.on_request_received(&mut generated_ctx).await);
    assert_continue(
        external_correlation
            .on_request_received(&mut generated_ctx)
            .await,
    );
    let generated_id = generated_ctx
        .metadata
        .get(ferrum_edge::plugins::REQUEST_ID_METADATA_KEY)
        .expect("generated canonical request ID")
        .clone();
    assert!(uuid::Uuid::parse_str(&generated_id).is_ok());
    assert_ne!(generated_id, "attacker-controlled-alias");

    let mut preserved_ctx = create_test_context();
    preserved_ctx.headers.insert(
        "x-request-id".to_string(),
        "approval-preserved-id".to_string(),
    );
    assert_continue(correlation.on_request_received(&mut preserved_ctx).await);

    for request_id in [&generated_id, "approval-preserved-id"] {
        Mock::given(method("POST"))
            .and(path("/approve"))
            .and(body_string_contains(format!(
                r#""request_id":"{request_id}""#
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "decision": "allow"
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    // Exercise both request IDs at the webhook boundary. Approval caching is
    // covered separately and would intentionally collapse these otherwise
    // identical tool calls before the second request reaches the mock server.
    let mut governor_config = approval_config(&format!("{}/approve", server.uri()));
    governor_config["approval"]["cache_ttl_seconds"] = json!(0);
    let governor = make(governor_config);
    let body = response_with_tool_call("deploy", r#"{"env":"prod"}"#);
    assert_continue(
        governor
            .on_response_body(&mut generated_ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_continue(
        governor
            .on_response_body(&mut preserved_ctx, 200, &mut json_headers(), &body)
            .await,
    );
    server.verify().await;
}

#[tokio::test]
async fn approval_request_ids_prefer_canonical_then_custom_request_id_metadata() {
    // Canonical correlation state wins; custom-only chains fall back to the
    // `request_id` metadata key only. The pre-rename `correlation_id`
    // metadata spelling is not read (#7303), so a context carrying only that
    // key sends an empty `request_id`.
    let server = MockServer::start().await;
    for request_id in ["canonical-approval-id", "custom-request-id", ""] {
        Mock::given(method("POST"))
            .and(path("/approve"))
            .and(body_string_contains(format!(
                r#""request_id":"{request_id}""#
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "decision": "allow"
            })))
            .expect(1)
            .mount(&server)
            .await;
    }

    let correlation = CorrelationId::new(&json!({})).expect("valid correlation config");
    let mut canonical_ctx = create_test_context();
    canonical_ctx.headers.insert(
        "x-request-id".to_string(),
        "canonical-approval-id".to_string(),
    );
    assert_continue(correlation.on_request_received(&mut canonical_ctx).await);
    canonical_ctx.metadata.insert(
        ferrum_edge::plugins::REQUEST_ID_METADATA_KEY.to_string(),
        "spoofed-custom-request-id".to_string(),
    );
    canonical_ctx.metadata.insert(
        "correlation_id".to_string(),
        "spoofed-custom-correlation-id".to_string(),
    );

    let mut request_id_ctx = create_test_context();
    request_id_ctx.metadata.insert(
        ferrum_edge::plugins::REQUEST_ID_METADATA_KEY.to_string(),
        "custom-request-id".to_string(),
    );
    request_id_ctx.metadata.insert(
        "correlation_id".to_string(),
        "ignored-custom-correlation-id".to_string(),
    );

    let mut correlation_id_ctx = create_test_context();
    correlation_id_ctx.metadata.insert(
        "correlation_id".to_string(),
        "ignored-custom-correlation-id".to_string(),
    );

    let mut governor_config = approval_config(&format!("{}/approve", server.uri()));
    governor_config["approval"]["cache_ttl_seconds"] = json!(0);
    let governor = make(governor_config);
    let body = response_with_tool_call("deploy", r#"{"env":"prod"}"#);
    for ctx in [
        &mut canonical_ctx,
        &mut request_id_ctx,
        &mut correlation_id_ctx,
    ] {
        assert_continue(
            governor
                .on_response_body(ctx, 200, &mut json_headers(), &body)
                .await,
        );
    }
    server.verify().await;
}

#[tokio::test]
async fn approval_include_arguments_opt_in_sends_raw_tool_arguments() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("sensitive-approval-value"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "include_arguments": true
        }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"value\":\"sensitive-approval-value\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    server.verify().await;
}

#[tokio::test]
async fn approval_deny_rejects() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "deny" })))
        .mount(&server)
        .await;

    let plugin = make(approval_config(&format!("{}/approve", server.uri())));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("approval_denied")
    );
}

#[tokio::test]
async fn approval_cache_avoids_second_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1) // verified on server drop: the cache must prevent a 2nd call
        .mount(&server)
        .await;

    let plugin = make(approval_config(&format!("{}/approve", server.uri())));
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");

    // Two identical requests → one webhook call (second served from cache).
    for _ in 0..2 {
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
    }
    // Explicit verification (also runs on drop).
    server.verify().await;
}

#[tokio::test]
async fn batch_denial_skips_approval_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(0)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": {
            "deploy": { "action": "require_approval" },
            "kubectl.apply": { "action": "deny" }
        },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "deploy", "arguments": { "env": "prod" } }
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
            }
        ])
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
    server.verify().await;
}

#[tokio::test]
async fn approval_endpoint_error_fails_closed_by_default() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let plugin = make(approval_config(&format!("{}/approve", server.uri())));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    // fail_on_error defaults to reject → a 5xx from the endpoint blocks the call.
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn approval_endpoint_error_fails_open_when_configured() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "fail_on_error": "allow" }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

#[tokio::test]
async fn approval_endpoint_error_warns_and_fails_open_when_configured() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "fail_on_error": "warn" }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("approved")
    );
}

#[tokio::test]
async fn oversized_approval_response_fails_closed_without_unbounded_buffering() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "decision": "allow",
            "padding": "x".repeat(128 * 1024)
        })))
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn approval_endpoint_with_credentials_and_query_still_calls_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .mount(&server)
        .await;

    let endpoint = server.uri().replacen("http://", "http://user:secret@", 1);
    let plugin = make(approval_config(&format!("{endpoint}/approve?token=secret")));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

// ---------------------------------------------------------------------------
// Streaming SSE tool-call inspection
// ---------------------------------------------------------------------------

fn streaming_config(tools: Value, default_action: &str) -> Value {
    json!({
        "default_action": default_action,
        "tools": tools,
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    })
}

#[tokio::test]
async fn streaming_allows_and_releases_held_frames() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"city\\\":\\\"NYC\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let bytes = body.as_bytes();
    // Split the byte stream mid-way to exercise cross-chunk event reassembly.
    let (first, second) = bytes.split_at(bytes.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;
    assert!(!terminated, "an allowed tool call must not cut the stream");
    // Every original frame is delivered (held frames were released).
    assert_eq!(out, bytes);
}

/// The live SSE inspector reads every complete event of a chunk in place and
/// drains the consumed prefix once per chunk (issue #7133). Many events per
/// chunk, a partial trailing event, and every two-chunk split must still
/// deliver an allowed stream byte for byte, in order.
#[tokio::test]
async fn streaming_many_events_per_chunk_are_delivered_in_order_at_every_split() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let mut body =
        String::from("data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n");
    for i in 0..40 {
        body.push_str(&format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i} \"}}}}]}}\n\n"
        ));
        if i % 10 == 0 {
            body.push_str(": keepalive\n\n");
        }
    }
    body.push_str(concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"held behind the batch\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"city\\\":\\\"NYC\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    ));
    let bytes = body.as_bytes();
    // Whole body in one chunk (split 0), then every two-chunk split.
    for split in 0..bytes.len() {
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let chunks: Vec<&[u8]> = if split == 0 {
            vec![bytes]
        } else {
            let (first, second) = bytes.split_at(split);
            vec![first, second]
        };
        let (out, terminated) = drive_stream(&mut inspector, &chunks).await;
        assert!(
            !terminated,
            "split {split}: an allowed stream must not be cut"
        );
        assert_eq!(out, bytes, "split {split}: output must equal the input");
    }

    // A denied call carried among many events in one chunk is still cut
    // without releasing its held frames.
    let denied = body.replace("get_weather", "drop_database");
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[denied.as_bytes()]).await;
    assert!(terminated, "a denied tool call must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("t39 "),
        "content before the call streams: {text}"
    );
    assert!(!text.contains("drop_database"), "held call leaked: {text}");
    assert!(
        !text.contains("held behind the batch"),
        "held frame leaked: {text}"
    );
}

#[tokio::test]
async fn streaming_reconstructs_split_arguments_and_denies_without_leaking() {
    // A blocked pattern that only matches once the argument fragments are
    // reassembled across frames — proves the accumulator stitches deltas.
    let plugin = make(streaming_config(
        json!({
            "run": {
                "action": "allow",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "(?i)sk-secret-[0-9]+" }]
            }
        }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"run\",\"arguments\":\"{\\\"k\\\":\\\"sk-sec\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"ret-123\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let bytes = body.as_bytes();
    let (first, second) = bytes.split_at(bytes.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;

    assert!(
        terminated,
        "a reassembled blocked secret must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    // The held tool-call frames (and the reassembled secret) must NOT leak.
    assert!(
        !text.contains("sk-sec"),
        "held tool-call fragment leaked: {text}"
    );
    assert!(
        !text.contains("secret-123"),
        "reassembled secret leaked: {text}"
    );
    // The terminal SSE error event is emitted.
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "no terminal error event: {text}"
    );
    // The pre-tool content frame (role) streamed through before the cut.
    assert!(
        text.contains("assistant"),
        "clean content should have streamed: {text}"
    );
}

#[tokio::test]
async fn streaming_denies_at_end_when_no_finish_reason() {
    let plugin = make(streaming_config(
        json!({ "safe": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    // A denied tool call with no finish_reason and no [DONE]: on_end must decide.
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n";
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "unfinished denied stream must terminate at end");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("danger"), "held frame leaked: {text}");
}

/// A later chained inspector that logs every chunk it receives, and `<end>`
/// when it is flushed, and forwards each chunk unchanged.
struct RecordingInspector {
    seen: Arc<std::sync::Mutex<Vec<u8>>>,
}

#[async_trait::async_trait]
impl ResponseStreamInspector for RecordingInspector {
    async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
        self.seen.lock().unwrap().extend_from_slice(chunk);
        ResponseStreamAction::Forward(chunk.clone())
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        self.seen.lock().unwrap().extend_from_slice(b"<end>");
        ResponseStreamAction::Forward(bytes::Bytes::new())
    }
}

/// A later chained inspector that cuts every chunk it receives.
struct CutEveryChunk;

const CUT_BY_LATER: &[u8] = b"event: error\ndata: later\n\n";

#[async_trait::async_trait]
impl ResponseStreamInspector for CutEveryChunk {
    async fn on_chunk(&mut self, _chunk: &bytes::Bytes) -> ResponseStreamAction {
        ResponseStreamAction::Terminate(Some(bytes::Bytes::from_static(CUT_BY_LATER)))
    }
}

/// A content frame the governor forwards live.
const CONTENT_FRAME: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n";

/// A denied tool call whose batch its finish frame completes.
const DENIED_TOOL_CALL: &str = concat!(
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n",
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
);

#[tokio::test]
async fn chained_governor_cut_sends_its_same_chunk_release_through_later_inspectors() {
    // Alone, the governor sends the content frame it cleared in the chunk
    // that also completes a denied tool call, then its deny event. Chained
    // ahead of another inspector, it forwards that frame and defers its cut:
    // the later inspector sees the frame exactly once, and is flushed, before
    // the chain sends it and then the deny event. A silent cut still sends the
    // frame, and a later inspector that cuts on the frame wins.
    use ferrum_edge::plugins::chain_response_stream_inspectors;
    use ferrum_edge::plugins::utils::sse::encode_sse_error_event;

    let content = CONTENT_FRAME;
    let chunk = format!("{content}{DENIED_TOOL_CALL}");
    let deny_event = encode_sse_error_event(
        "ai_tool_governor_tool_blocked",
        "Tool call blocked by ai_tool_governor policy.",
    );
    let config = streaming_config(json!({ "safe": { "action": "allow" } }), "deny");
    let mut silent_config = config.clone();
    silent_config["response"] = json!({ "streaming_deny_event": false });
    let with_event = [content.as_bytes(), &deny_event[..]].concat();
    let cases = [
        (config, with_event),
        (silent_config, content.as_bytes().to_vec()),
    ];

    for (config, expected) in cases {
        let plugin = make(config);
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let action = inspector
            .on_chunk(&bytes::Bytes::copy_from_slice(chunk.as_bytes()))
            .await;
        let ResponseStreamAction::Terminate(Some(final_bytes)) = action else {
            panic!("a lone governor sends the cleared frame before the cut");
        };
        assert_eq!(final_bytes, expected, "alone");

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let recorder: Box<dyn ResponseStreamInspector> = Box::new(RecordingInspector {
            seen: Arc::clone(&seen),
        });
        let mut chain = chain_response_stream_inspectors(vec![inspector, recorder]).expect("chain");
        let action = chain
            .on_chunk(&bytes::Bytes::copy_from_slice(chunk.as_bytes()))
            .await;
        let ResponseStreamAction::Terminate(Some(final_bytes)) = action else {
            panic!("a chained governor sends the cleared frame before the cut");
        };
        assert_eq!(final_bytes, expected, "chained");
        let expected_seen = [content.as_bytes(), &b"<end>"[..]].concat();
        assert_eq!(
            *seen.lock().unwrap(),
            expected_seen,
            "seen once, then flushed"
        );
        assert!(
            !String::from_utf8_lossy(&final_bytes).contains("danger"),
            "the denied tool call never leaves"
        );

        let inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let cutter: Box<dyn ResponseStreamInspector> = Box::new(CutEveryChunk);
        let mut chain = chain_response_stream_inspectors(vec![inspector, cutter]).expect("chain");
        let action = chain
            .on_chunk(&bytes::Bytes::copy_from_slice(chunk.as_bytes()))
            .await;
        let ResponseStreamAction::Terminate(Some(final_bytes)) = action else {
            panic!("the later inspector cuts the forwarded frame");
        };
        assert_eq!(final_bytes, CUT_BY_LATER, "the later cut wins");
    }
}

/// An earlier chained inspector that clears the bytes before a `!` and
/// defers its cut, as a chained `ai_semantic_firewall` does.
struct DeferCutAtBang {
    deferred: Option<Option<bytes::Bytes>>,
}

const CUT_BY_EARLIER: &[u8] = b"event: error\ndata: earlier\n\n";

#[async_trait::async_trait]
impl ResponseStreamInspector for DeferCutAtBang {
    async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
        let Some(at) = chunk.iter().position(|&byte| byte == b'!') else {
            return ResponseStreamAction::Forward(chunk.clone());
        };
        self.deferred = Some(Some(bytes::Bytes::from_static(CUT_BY_EARLIER)));
        ResponseStreamAction::Forward(bytes::Bytes::copy_from_slice(&chunk[..at]))
    }

    fn has_deferred_cut(&self) -> bool {
        self.deferred.is_some()
    }

    fn take_deferred_cut(&mut self, _client_line_open: bool) -> Option<bytes::Bytes> {
        self.deferred.take().flatten()
    }
}

#[tokio::test]
async fn governor_after_a_deferred_cut_drops_its_pending_batch_ungoverned() {
    // An earlier inspector clears a content frame and the start of an
    // approval-required tool call, then defers its cut in the same chunk. The
    // governor forwards the content frame and holds the call, which the cut
    // truncates: in the chain's flush for the cut it drops that call without
    // governing it, so no approval webhook runs and none of its frames leave.
    use ferrum_edge::plugins::chain_response_stream_inspectors;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(0)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "danger": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let governor = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let cutter: Box<dyn ResponseStreamInspector> = Box::new(DeferCutAtBang { deferred: None });
    let mut chain = chain_response_stream_inspectors(vec![cutter, governor]).expect("chain");

    // The tool call's frame is cleared; its finish frame is past the cut.
    let call_end = DENIED_TOOL_CALL.find("\n\n").expect("frame end") + 2;
    let (pending_call, finish) = DENIED_TOOL_CALL.split_at(call_end);
    let chunk = format!("{CONTENT_FRAME}{pending_call}!{finish}");
    let action = chain
        .on_chunk(&bytes::Bytes::copy_from_slice(chunk.as_bytes()))
        .await;
    let ResponseStreamAction::Terminate(Some(final_bytes)) = action else {
        panic!("the deferred cut ends the stream");
    };
    let expected = [CONTENT_FRAME.as_bytes(), CUT_BY_EARLIER].concat();
    assert_eq!(final_bytes, expected);
    assert!(
        !String::from_utf8_lossy(&final_bytes).contains("danger"),
        "the truncated tool call never leaves"
    );
    server.verify().await;
}

#[tokio::test]
async fn streaming_inspector_only_for_event_stream_2xx() {
    let plugin = make(streaming_config(
        json!({ "x": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    assert!(
        plugin
            .response_stream_inspector(&ctx, 200, Some("application/json"))
            .is_none(),
        "JSON responses go through the buffered path, not the stream inspector"
    );
    assert!(
        plugin
            .response_stream_inspector(&ctx, 500, Some("text/event-stream"))
            .is_none(),
        "non-2xx responses are not inspected"
    );
    assert!(
        plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .is_some()
    );
}

#[tokio::test]
async fn streaming_approval_cache_key_includes_streamed_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    for model in ["gpt-4o", "gpt-5"] {
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let tool_frame = json!({
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" }
                    }]
                }
            }]
        });
        let finish_frame = json!({
            "model": model,
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }]
        });
        let body = format!("data: {tool_frame}\n\ndata: {finish_frame}\n\ndata: [DONE]\n\n");
        let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
        assert!(!terminated);
    }

    server.verify().await;
}

#[tokio::test]
async fn streaming_approval_cache_key_includes_sse_provider() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    for provider_prelude in [
        json!({ "type": "message_start", "message": { "id": "msg_1" }, "model": "same-model" }),
        json!({ "object": "chat.completion.chunk", "model": "same-model" }),
    ] {
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let tool_frame = json!({
            "model": "same-model",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" }
                    }]
                }
            }]
        });
        let finish_frame = json!({
            "model": "same-model",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }]
        });
        let body = format!(
            "data: {provider_prelude}\n\ndata: {tool_frame}\n\ndata: {finish_frame}\n\ndata: [DONE]\n\n"
        );
        let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
        assert!(!terminated);
    }

    server.verify().await;
}

// ---------------------------------------------------------------------------
// Fail-closed request-body inspection (encoded / oversized / unparseable)
// ---------------------------------------------------------------------------

fn mcp_config(mode: &str) -> Value {
    json!({
        "mode": mode,
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    })
}

#[tokio::test]
async fn enforce_rejects_content_encoded_request_body() {
    // Request decompression runs in later body-transform hooks, so an encoded
    // body is opaque here: enforce mode must not forward it ungoverned.
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "64".to_string());
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn before_proxy_uses_live_header_argument_for_request_inspection() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
        })
        .to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
}

#[tokio::test]
async fn before_proxy_ignores_stale_ctx_headers_content_type() {
    // Per `.claude/rules/plugins.md`: `before_proxy` must read the live `headers`
    // argument, never `ctx.headers`. The handler may have moved headers out of
    // `ctx.headers` (leaving it empty), or an earlier hook may have rewritten
    // Content-Type. Here the live `headers` carries a native gRPC content-type
    // (a `grpc_web` translation) while the stale `ctx.headers` still claims
    // `application/json` over a body that WOULD be denied if parsed. The plugin
    // must treat the request as out of scope (Continue) and never parse/reject it
    // from the stale header.
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    // `json_post_ctx()` leaves `application/json` in `ctx.headers`; a denied
    // tools/call body sits behind it.
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
        })
        .to_string(),
    );
    // The live header argument reflects what the request actually is.
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc+proto".to_string(),
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !ctx.metadata.contains_key("ai_tool_governor.decision"),
        "out-of-scope request must not be governed from the stale ctx.headers"
    );

    // An absent live Content-Type leaves the decision to the body, which is a
    // denied tool call, whatever the stale value says.
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
        })
        .to_string(),
    );
    let mut headers = HashMap::new();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
}

#[tokio::test]
async fn dry_run_forwards_content_encoded_request_body() {
    let plugin = make(mcp_config("dry_run"));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "64".to_string());
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

#[tokio::test]
async fn enforce_rejects_oversized_request_body() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    // A syntactically valid JSON body padded past the 4 MiB parse limit.
    let body = format!("{{\"pad\":\"{}\"}}", "x".repeat(4 * 1024 * 1024));
    ctx.metadata.insert(
        "request_body_size_bytes".to_string(),
        body.len().to_string(),
    );
    ctx.metadata.insert("request_body".to_string(), body);
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

#[tokio::test]
async fn enforce_rejects_unparseable_json_request_body() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body".to_string(), "not-json{{{".to_string());
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

#[tokio::test]
async fn enforce_rejects_non_utf8_request_body() {
    // A non-UTF-8 (binary) body never reaches the `request_body` metadata slot;
    // only its size does. JSON must be UTF-8, so this is uninspectable.
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "12".to_string());
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

#[tokio::test]
async fn non_json_posts_are_not_rejected() {
    // The fail-closed rules are scoped to the JSON POSTs this plugin governs.
    let plugin = make(mcp_config("enforce"));
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "64".to_string());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

// ---------------------------------------------------------------------------
// JSON-RPC batch envelopes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn denies_mcp_tools_call_inside_json_rpc_batch() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!([
            { "jsonrpc": "2.0", "id": 1, "method": "tools/list" },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
            }
        ])
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
}

#[tokio::test]
async fn allows_json_rpc_batch_without_governed_calls() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!([{ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }]).to_string(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

// ---------------------------------------------------------------------------
// Streaming dispatch + JSON-fallback buffering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stream_true_request_forces_reqwest_dispatch() {
    let plugin = make(streaming_config(
        json!({ "x": { "action": "allow" } }),
        "deny",
    ));
    let mut headers = json_headers();

    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "model": "gpt-4o", "stream": true, "messages": [] }).to_string(),
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&ctx),
        "no marker before before_proxy runs"
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        plugin.forces_reqwest_dispatch(&ctx),
        "a detected stream:true body must pin the reqwest dispatch path"
    );

    // A non-streaming body never leaves the fast path.
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "model": "gpt-4o", "messages": [] }).to_string(),
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(!plugin.forces_reqwest_dispatch(&ctx));
}

#[tokio::test]
async fn stream_markers_are_excluded_from_transaction_log_metadata() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "x": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true },
        "observability": { "emit_metadata": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "model": "private-model", "stream": true, "messages": [] }).to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // The live lifecycle still needs these markers for dispatch/correlation.
    assert!(
        ctx.metadata
            .contains_key("ai_tool_governor.stream_requested")
    );
    assert!(ctx.metadata.contains_key("ai_tool_governor.stream_model"));

    // But disabling governor metadata must keep both out of every transaction
    // summary built through the shared logging boundary.
    let logged = clone_log_metadata(&ctx);
    assert!(!logged.contains_key("ai_tool_governor.stream_requested"));
    assert!(!logged.contains_key("ai_tool_governor.stream_model"));
    assert!(!logged.values().any(|value| value == "private-model"));
}

#[tokio::test]
async fn uninspectable_body_conservatively_forces_reqwest_when_streaming_only() {
    // Streaming-only configs never reject, but an uninspectable body may hide
    // `stream: true`, so the request must stay on the inspectable path.
    let plugin = make(streaming_config(
        json!({ "x": { "action": "allow" } }),
        "deny",
    ));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "64".to_string());
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "br".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(plugin.forces_reqwest_dispatch(&ctx));
}

#[tokio::test]
async fn enforce_streaming_only_ambiguity_does_not_claim_a_dry_run_decision() {
    // This plugin governs only streaming responses. It tentatively scans the
    // request to choose the inspectable dispatch path, but global mode is still
    // enforce and request calls are outside its governance surface. Ambiguity
    // must therefore preserve conservative dispatch without emitting the
    // dry-run-only observation label.
    let plugin = make(streaming_config(
        json!({ "x": { "action": "allow" } }),
        "deny",
    ));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"stream":true,"stream":false}"#.to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(plugin.forces_reqwest_dispatch(&ctx));
    assert!(
        !ctx.metadata.contains_key(AMBIGUITY_METADATA_KEY),
        "enforce-mode request triage must not claim a dry-run decision"
    );
    assert!(
        !ctx.metadata.contains_key(AMBIGUITY_REASON_KEY),
        "out-of-scope request triage must not emit an ambiguity policy reason"
    );
}

#[test]
fn streaming_marked_requests_still_buffer_json_fallbacks() {
    // An earlier plugin's `ai_request_streaming` marker (or an SSE Accept
    // header) must not opt the response out of buffering pre-header: the
    // backend may answer with plain JSON tool_calls. Content-type refinement
    // releases only genuine event streams — and only when streaming inspection
    // is enabled so a live inspector will govern them — back to the stream
    // path.
    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));

    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert!(plugin.should_buffer_response_body(&ctx));

    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    assert!(plugin.should_buffer_response_body(&ctx));

    let response_headers = HashMap::new();
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &response_headers
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &response_headers
    ));
}

// ---------------------------------------------------------------------------
// Oversized buffered responses
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enforce_rejects_oversized_json_response() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "deny" } } }));
    let mut ctx = create_test_context();
    let body = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn dry_run_forwards_oversized_json_response() {
    let plugin = make(json!({
        "mode": "dry_run",
        "tools": { "kubectl.apply": { "action": "deny" } }
    }));
    let mut ctx = create_test_context();
    let body = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

#[tokio::test]
async fn gateway_added_content_encoding_header_does_not_make_plain_json_uninspectable() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "allow" } } }));
    let mut ctx = create_test_context();
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let body = response_with_tool_call("kubectl.apply", "{}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
    );
}

#[tokio::test]
async fn enforce_rejects_opaque_content_encoded_json_response() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "deny" } } }));
    let mut ctx = create_test_context();
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, b"not-json-gzip-bytes")
            .await,
        Some(502),
    );
}

// ---------------------------------------------------------------------------
// Multi-choice streaming (per-choice finish tracking)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn streaming_governs_second_choice_tool_calls_after_first_choice_finishes() {
    // n=2 streaming: choice 0 finishes an ALLOWED call first; choice 1 then
    // streams a DENIED call. Finalizing on the first finish_reason would let
    // choice 1's deltas vanish ungoverned — they must still be evaluated.
    let plugin = make(streaming_config(
        json!({ "safe_tool": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"safe_tool\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;

    assert!(terminated, "choice 1's denied call must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("safe_tool"),
        "choice 0's allowed call should have been released: {text}"
    );
    assert!(!text.contains("danger"), "denied call leaked: {text}");
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "no terminal error event: {text}"
    );
}

#[tokio::test]
async fn streaming_multi_choice_releases_when_all_choices_allowed() {
    let plugin = make(streaming_config(
        json!({ "safe_tool": { "action": "allow" }, "other_tool": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    // Interleaved n=2 deltas; choice 0 finishes before choice 1's call arrives.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"safe_tool\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"function\":{\"name\":\"other_tool\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(
        !terminated,
        "all-allowed multi-choice stream must not be cut"
    );
    assert_eq!(out, bytes, "every frame must be delivered");
}

// ---------------------------------------------------------------------------
// Streaming hold cap
// ---------------------------------------------------------------------------

/// One ~1MiB SSE tool-call delta frame (arguments fragment only, no finish).
fn huge_tool_call_frame() -> Vec<u8> {
    let args = "A".repeat(1024 * 1024);
    let frame = json!({
        "choices": [{
            "index": 0,
            "delta": { "tool_calls": [{ "index": 0, "function": { "name": "held_tool", "arguments": args } }] }
        }]
    });
    let mut event = b"data: ".to_vec();
    event.extend_from_slice(frame.to_string().as_bytes());
    event.extend_from_slice(b"\n\n");
    event
}

#[tokio::test]
async fn streaming_hold_cap_terminates_in_enforce_mode() {
    let plugin = make(streaming_config(
        json!({ "held_tool": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    // Never-finishing tool-call deltas: held bytes must not grow unboundedly.
    let frame = huge_tool_call_frame();
    let mut out = Vec::new();
    let mut terminated = false;
    for _ in 0..6 {
        match inspector
            .on_chunk(&bytes::Bytes::copy_from_slice(&frame))
            .await
        {
            ResponseStreamAction::Forward(bytes) => out.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                if let Some(bytes) = bytes {
                    out.extend_from_slice(&bytes);
                }
                terminated = true;
                break;
            }
        }
    }
    assert!(terminated, "exceeding the hold cap must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("AAAA"), "held frames leaked: {text}");
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "no terminal error event: {text}"
    );
}

#[tokio::test]
async fn streaming_hold_cap_releases_uninspected_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "held_tool": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let frame = huge_tool_call_frame();
    let mut out = Vec::new();
    let mut terminated = false;
    for _ in 0..6 {
        match inspector
            .on_chunk(&bytes::Bytes::copy_from_slice(&frame))
            .await
        {
            ResponseStreamAction::Forward(bytes) => out.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                if let Some(bytes) = bytes {
                    out.extend_from_slice(&bytes);
                }
                terminated = true;
                break;
            }
        }
    }
    assert!(!terminated, "dry-run must never disrupt traffic");
    assert_eq!(
        out.len(),
        frame.len() * 6,
        "dry-run must release all bytes once the cap is exceeded"
    );
}

// ---------------------------------------------------------------------------
// Approval cache keying
// ---------------------------------------------------------------------------

/// Like `response_with_tool_call` but with an Anthropic-shaped `usage`, so
/// `detect_response_provider` reports a different provider.
fn anthropic_shaped_response_with_tool_call(name: &str, arguments: &str) -> Vec<u8> {
    json!({
        "id": "chatcmpl-2",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": Value::Null,
                "tool_calls": [{
                    "id": "call_2",
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "input_tokens": 1, "output_tokens": 1 }
    })
    .to_string()
    .into_bytes()
}

#[tokio::test]
async fn approval_cache_key_includes_provider() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2) // same tool+args from two providers → two webhook calls
        .mount(&server)
        .await;

    let plugin = make(approval_config(&format!("{}/approve", server.uri())));

    let mut ctx = create_test_context();
    let openai = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &openai)
            .await,
    );

    let mut ctx = create_test_context();
    let anthropic = anthropic_shaped_response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &anthropic)
            .await,
    );

    server.verify().await;
}

// ---------------------------------------------------------------------------
// Post-transform re-checks (on_final_request_body / on_final_response_body)
// ---------------------------------------------------------------------------

/// A `request_transformer`-style body rewrite after `before_proxy` that exposes
/// a denied tool definition must be caught on the final backend-visible body.
#[tokio::test]
async fn final_request_body_recheck_denies_transform_injected_definition() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "github.create_pr": { "action": "allow" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let allowed =
        json!({ "tools": [{ "type": "function", "function": { "name": "github.create_pr" } }] })
            .to_string();
    ctx.metadata.insert("request_body".to_string(), allowed);
    let mut headers = json_headers();
    // before_proxy clears the allowed body and records its hash.
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // A later transform rewrites the body to expose a denied tool.
    let injected =
        json!({ "tools": [{ "type": "function", "function": { "name": "kubectl.apply" } }] })
            .to_string();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, injected.as_bytes())
            .await,
        Some(403),
    );
}

/// The final request-body re-check catches a transform that rewrites an allowed
/// MCP `tools/call` into a denied one.
#[tokio::test]
async fn final_request_body_recheck_denies_transform_injected_mcp_call() {
    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let headers = json_headers();
    let injected = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
    })
    .to_string();
    // before_proxy never governed this body (no recorded hash); the final hook
    // still fails closed on the denied call.
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, injected.as_bytes())
            .await,
        Some(403),
    );
}

/// When the final body is byte-identical to what `before_proxy` governed, the
/// re-check must NOT invoke the approval webhook a second time, even with the
/// approval cache disabled (the skip is hash-based, not cache-based).
#[tokio::test]
async fn final_request_body_recheck_skips_unchanged_body_no_second_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "deploy", "arguments": { "env": "prod" } }
    })
    .to_string();
    ctx.metadata
        .insert("request_body".to_string(), body.clone());
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await); // webhook #1

    // Same final body → hash matches → no second webhook.
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
    server.verify().await;
}

/// A `response_transformer`-style injection after `on_response_body` must be
/// caught on the final client-visible body.
#[tokio::test]
async fn final_response_body_recheck_denies_transform_injected_tool_call() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    // Clean backend response with no tool calls: governed, hash recorded.
    let clean = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    // A later transform injects a denied tool call.
    let injected = response_with_tool_call("kubectl.apply", "{\"manifest\":\"kind: Pod\"}");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &injected)
            .await,
        Some(403),
    );
}

/// The final response-body re-check must not re-invoke the approval webhook when
/// the client-visible body is unchanged from what `on_response_body` governed.
#[tokio::test]
async fn final_response_body_recheck_skips_unchanged_body_no_second_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
    ); // hash match → skip
    server.verify().await;
}

/// A response a later transform (e.g. the compression plugin) made opaque must
/// be skipped, not falsely rejected: the plaintext backend body was already
/// governed in `on_response_body`.
#[tokio::test]
async fn final_response_body_recheck_skips_opaque_transformed_body() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );
    // A gzip-compressed (non-JSON) final body: opaque, must not fail closed.
    let opaque = vec![0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04];
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &opaque)
            .await,
    );
}

/// Approval cache keys must be unambiguous: two distinct (name, args) pairs that
/// differ only by where a `U+0001` byte falls must NOT share a cached decision.
#[tokio::test]
async fn approval_cache_key_is_unambiguous_across_delimiter_collisions() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2) // distinct inputs → two webhook calls, never one cached hit
        .mount(&server)
        .await;

    let plugin = make(json!({
        "default_action": "require_approval",
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 }
    }));

    // (name="report", args="b\u{1}c") and (name="report\u{1}b", args="c") collide
    // under a flat `name\u{1}args` join but are genuinely different calls.
    let a = response_with_tool_call("report", "b\u{1}c");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &a)
            .await,
    );

    let b = response_with_tool_call("report\u{1}b", "c");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &b)
            .await,
    );

    server.verify().await;
}

/// Enforce mode fails closed when a later transform leaves the final request
/// body encoded (opaque), oversized, or unparseable.
#[tokio::test]
async fn final_request_body_recheck_enforce_rejects_uninspectable_bodies() {
    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));

    // Content-encoding the governor cannot decode.
    let mut ctx = json_post_ctx();
    let mut encoded_headers = json_headers();
    encoded_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoded_headers, b"\x1f\x8b\x08rest")
            .await,
        Some(502),
    );

    // Oversized body over the parse limit.
    let mut ctx = json_post_ctx();
    let oversized = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), &oversized)
            .await,
        Some(502),
    );

    // Non-JSON despite a JSON content-type.
    let mut ctx = json_post_ctx();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), b"not json at all")
            .await,
        Some(502),
    );
}

/// Dry-run mode forwards an uninspectable final body instead of rejecting.
#[tokio::test]
async fn final_request_body_recheck_dry_run_forwards_uninspectable() {
    let plugin = make(json!({
        "mode": "dry_run",
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let mut encoded_headers = json_headers();
    encoded_headers.insert("content-encoding".to_string(), "br".to_string());
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoded_headers, b"opaque")
            .await,
    );
}

/// The request re-check ignores requests it does not govern: no request
/// inspection surface, a non-POST method, a non-JSON content type, or an empty
/// body all forward untouched.
#[tokio::test]
async fn final_request_body_recheck_ignores_out_of_scope_requests() {
    // No request inspection surface configured.
    let response_only = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "request_tool_definitions": false, "response_tool_calls": true }
    }));
    let mut ctx = json_post_ctx();
    assert_continue(
        response_only
            .on_final_request_body_with_context(&mut ctx, &json_headers(), b"{}")
            .await,
    );

    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));

    // Non-POST method.
    let mut ctx = json_post_ctx();
    ctx.method = "GET".to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), b"{}")
            .await,
    );

    // Non-JSON content type.
    let mut ctx = json_post_ctx();
    let mut text_headers = HashMap::new();
    text_headers.insert("content-type".to_string(), "text/plain".to_string());
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &text_headers, b"hello")
            .await,
    );

    // Empty body.
    let mut ctx = json_post_ctx();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), b"")
            .await,
    );
}

/// A transform that rewrites the response but leaves the tool call permitted is
/// forwarded by the final response-body re-check.
#[tokio::test]
async fn final_response_body_recheck_allows_permitted_transformed_call() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );
    // Transform injects a PERMITTED tool call: still forwarded.
    let permitted = response_with_tool_call("report.read", "{\"id\":1}");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &permitted)
            .await,
    );
}

/// The response re-check ignores responses out of scope: disabled response
/// inspection, non-2xx status, non-JSON content type, empty bodies, and
/// oversized bodies all forward untouched.
#[tokio::test]
async fn final_response_body_recheck_ignores_out_of_scope_responses() {
    // Response inspection disabled.
    let req_only = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = create_test_context();
    let denied = response_with_tool_call("kubectl.apply", "{}");
    assert_continue(
        req_only
            .on_final_response_body(&mut ctx, 200, &json_headers(), &denied)
            .await,
    );

    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));

    // Non-2xx status.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 500, &json_headers(), &denied)
            .await,
    );

    // Non-JSON content type with a genuinely non-JSON body.
    let mut ctx = create_test_context();
    let mut html = HashMap::new();
    html.insert("content-type".to_string(), "text/html".to_string());
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &html, b"<html>hi</html>")
            .await,
    );

    // A relabeled content type does NOT skip a JSON-shaped final body: a header
    // transform must not disable the re-check of an injected denied call.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &html, &denied)
            .await,
        Some(403),
    );

    // Empty body.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"")
            .await,
    );

    // Oversized final body (a transform grew it past the parse limit): fail
    // closed in enforce mode so padding cannot smuggle a denied call.
    let mut ctx = create_test_context();
    let oversized = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &oversized)
            .await,
        Some(502),
    );
}

/// Capability flags gate the buffering and post-transform hooks by inspection
/// surface.
#[test]
fn post_transform_capability_flags_track_inspection_surfaces() {
    let req = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(req.requires_request_body_buffering());
    assert!(req.needs_final_request_body_context());

    let resp_only = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "request_tool_definitions": false, "response_tool_calls": true }
    }));
    assert!(!resp_only.requires_request_body_buffering());
    assert!(!resp_only.needs_final_request_body_context());
    assert!(resp_only.requires_response_body_buffering());
}

/// Protocol support and approval-endpoint warmup surfaces.
#[test]
fn capabilities_and_warmup_hostnames() {
    let plain = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(!plain.supported_protocols().is_empty());
    assert!(plain.warmup_hostnames().is_empty());

    let with_approval = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": "https://approvals.example.com/approve" },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(
        with_approval
            .warmup_hostnames()
            .iter()
            .any(|h| h.contains("approvals.example.com"))
    );
}

/// Canonical A2A JSON-RPC methods and gateway-supported PascalCase aliases use
/// the same policy key, so an alias cannot bypass a canonical deny rule.
#[tokio::test]
async fn a2a_method_deny_rejects() {
    let plugin = make(json!({
        "tools": { "message/send": { "action": "deny" } },
        "inspect": { "a2a_methods": true, "response_tool_calls": false }
    }));
    for method in ["message/send", "SendMessage"] {
        let mut ctx = json_post_ctx();
        ctx.metadata.insert(
            "request_body".to_string(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": { "foo": "bar" } })
                .to_string(),
        );
        let mut headers = json_headers();
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
    }

    // The inverse spelling must work too: request extraction names the method
    // canonically, and an operator-provided alias policy still governs it.
    let alias_policy = make(json!({
        "default_action": "allow",
        "tools": { "SendMessage": { "action": "deny" } },
        "inspect": { "a2a_methods": true, "response_tool_calls": false }
    }));
    for method in ["message/send", "SendMessage"] {
        let mut ctx = json_post_ctx();
        ctx.metadata.insert(
            "request_body".to_string(),
            json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": {} }).to_string(),
        );
        let mut headers = json_headers();
        assert_reject(
            alias_policy.before_proxy(&mut ctx, &mut headers).await,
            Some(403),
        );
    }
}

/// Two exact keys for one method are refused, whichever of its names they use.
#[test]
fn rejects_conflicting_a2a_alias_and_canonical_policies() {
    for (denied, allowed) in [
        ("SendMessage", "message/send"),
        (
            "SetTaskPushNotificationConfig",
            "CreateTaskPushNotificationConfig",
        ),
    ] {
        let err = try_make(json!({
            "default_action": "allow",
            "tools": { denied: { "action": "deny" }, allowed: { "action": "allow" } },
            "inspect": { "a2a_methods": true, "response_tool_calls": false }
        }))
        .err()
        .unwrap();
        assert!(err.contains("conflicts with canonical method"), "{err}");
    }
}

/// Drive one A2A JSON-RPC request through the governor.
async fn govern_a2a(plugin: &AiToolGovernor, method: &str) -> (PluginResult, RequestContext) {
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": {} }).to_string(),
    );
    let result = plugin.before_proxy(&mut ctx, &mut json_headers()).await;
    (result, ctx)
}

fn a2a_governor(default_action: &str, tools: Value) -> AiToolGovernor {
    make(json!({
        "default_action": default_action,
        "tools": tools,
        "inspect": { "a2a_methods": true, "response_tool_calls": false }
    }))
}

/// An exact key and a glob key govern an A2A method by any of its names,
/// whichever of them the client sends. The metadata names the configured key.
#[tokio::test]
async fn a2a_keys_match_every_name_of_a_method() {
    let methods: [(&str, &[&str]); 12] = [
        ("message/send", &["SendMessage"]),
        ("message/stream", &["SendStreamingMessage"]),
        ("tasks/get", &["GetTask"]),
        ("tasks/list", &["ListTasks"]),
        ("tasks/cancel", &["CancelTask"]),
        (
            "tasks/resubscribe",
            &["SubscribeToTask", "TaskSubscription"],
        ),
        (
            "tasks/pushNotificationConfig/set",
            &[
                "SetTaskPushNotificationConfig",
                "CreateTaskPushNotificationConfig",
                "CreateTaskPushNotification",
            ],
        ),
        (
            "tasks/pushNotificationConfig/get",
            &["GetTaskPushNotificationConfig", "GetTaskPushNotification"],
        ),
        (
            "tasks/pushNotificationConfig/list",
            &[
                "ListTaskPushNotificationConfigs",
                "ListTaskPushNotificationConfig",
                "ListTaskPushNotification",
            ],
        ),
        (
            "tasks/pushNotificationConfig/delete",
            &[
                "DeleteTaskPushNotificationConfig",
                "DeleteTaskPushNotification",
            ],
        ),
        (
            "agent/getAuthenticatedExtendedCard",
            &["GetAgentCard", "GetAuthenticatedExtendedCard"],
        ),
        ("agent/getExtendedAgentCard", &["GetExtendedAgentCard"]),
    ];
    for (canonical, aliases) in methods {
        let names: Vec<&str> = std::iter::once(canonical)
            .chain(aliases.iter().copied())
            .collect();
        let keys = names
            .iter()
            .flat_map(|name| [name.to_string(), format!("{name}*")]);
        for key in keys {
            let deny = a2a_governor("allow", json!({ key.as_str(): { "action": "deny" } }));
            let allow = a2a_governor("deny", json!({ key.as_str(): { "action": "allow" } }));
            for sent in &names {
                let (result, ctx) = govern_a2a(&deny, sent).await;
                assert_reject(result, Some(403));
                assert_eq!(
                    ctx.metadata
                        .get("ai_tool_governor.policy_ids")
                        .map(String::as_str),
                    Some(key.as_str()),
                    "{sent}"
                );
                assert_continue(govern_a2a(&allow, sent).await.0);
            }
        }
    }
}

/// A method and a tool that is called like it can have policies with different
/// risks. The endpoint is told the risk, so it decides on each of them, in one
/// batch and in two requests. Calls that are equal in everything it is told share
/// one decision.
#[tokio::test]
async fn calls_with_different_risks_are_approved_separately() {
    let arguments = json!({ "text": "hello" });
    let tool_call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "message/send", "arguments": arguments }
    });
    let a2a_call =
        json!({ "jsonrpc": "2.0", "id": 2, "method": "SendMessage", "params": arguments });
    let a2a_call_by_its_other_name =
        json!({ "jsonrpc": "2.0", "id": 3, "method": "message/send", "params": arguments });

    for (label, requests, asked) in [
        (
            "one batch",
            vec![(json!([tool_call, a2a_call]), false)],
            vec!["high", "low"],
        ),
        (
            "two requests, the tool first",
            vec![(tool_call.clone(), true), (a2a_call.clone(), false)],
            vec!["high", "low"],
        ),
        (
            "two requests, the method first",
            vec![(a2a_call.clone(), false), (tool_call.clone(), true)],
            vec!["high", "low"],
        ),
        (
            "equal tool calls",
            vec![
                (json!([tool_call, tool_call]), true),
                (tool_call.clone(), true),
            ],
            vec!["low"],
        ),
        (
            "one method by both of its names",
            vec![
                (json!([a2a_call, a2a_call_by_its_other_name]), false),
                (a2a_call_by_its_other_name.clone(), false),
            ],
            vec!["high"],
        ),
    ] {
        let server = MockServer::start().await;
        for (risk, decision) in [("low", "allow"), ("high", "deny")] {
            Mock::given(method("POST"))
                .and(path("/approve"))
                .and(body_string_contains(format!(r#""risk":"{risk}""#)))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "decision": decision })),
                )
                .mount(&server)
                .await;
        }
        let plugin = make(json!({
            "default_action": "deny",
            "tools": {
                "message/*": { "action": "require_approval", "risk": "low" },
                "SendMessage*": { "action": "require_approval", "risk": "high" }
            },
            "approval": {
                "endpoint_url": format!("{}/approve", server.uri()),
                "cache_ttl_seconds": 300
            },
            "inspect": { "mcp_tool_calls": true, "a2a_methods": true, "response_tool_calls": false }
        }));

        for (request, allowed) in requests {
            let mut ctx = json_post_ctx();
            ctx.metadata
                .insert("request_body".to_string(), request.to_string());
            let result = plugin.before_proxy(&mut ctx, &mut json_headers()).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                allowed,
                "{label}: {result:?}"
            );
        }

        let mut risks: Vec<String> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|request| {
                let body = request.body_json::<Value>().expect("approval body is JSON");
                body["risk"].as_str().unwrap_or_default().to_string()
            })
            .collect();
        risks.sort();
        assert_eq!(risks, asked, "{label}");
    }
}

/// Precedence is that of every other name: an exact key, then the glob with the
/// most literal bytes, whichever name of the method each of them matches.
#[tokio::test]
async fn a2a_glob_keys_keep_the_usual_precedence() {
    let exact = a2a_governor(
        "deny",
        json!({ "Send*": { "action": "deny" }, "message/send": { "action": "allow" } }),
    );
    let exact_alias = a2a_governor(
        "deny",
        json!({ "message/*": { "action": "deny" }, "SendMessage": { "action": "allow" } }),
    );
    let catch_all = a2a_governor(
        "deny",
        json!({ "*": { "action": "deny" }, "message/se*": { "action": "allow" } }),
    );
    let more_literal = a2a_governor(
        "deny",
        json!({ "Send*": { "action": "deny" }, "message/send*": { "action": "allow" } }),
    );
    for plugin in [exact, exact_alias, catch_all, more_literal] {
        for sent in ["message/send", "SendMessage"] {
            assert_continue(govern_a2a(&plugin, sent).await.0);
        }
        for sent in ["message/stream", "SendStreamingMessage"] {
            assert_reject(govern_a2a(&plugin, sent).await.0, Some(403));
        }
    }
    // `Send*` does not reach a method that none of its names match.
    let send = a2a_governor("allow", json!({ "Send*": { "action": "deny" } }));
    for sent in ["tasks/get", "GetTask", "agent/getCard", "custom/send"] {
        assert_continue(govern_a2a(&send, sent).await.0);
    }
}

/// `agent/getCard` is the public card. No other name means it, and
/// `GetAgentCard` means the authenticated card.
#[tokio::test]
async fn a2a_method_without_another_name_is_governed_by_its_own() {
    let named = a2a_governor("allow", json!({ "agent/getC*": { "action": "deny" } }));
    assert_reject(govern_a2a(&named, "agent/getCard").await.0, Some(403));
    let authenticated = a2a_governor("allow", json!({ "GetAgentCard*": { "action": "deny" } }));
    assert_continue(govern_a2a(&authenticated, "agent/getCard").await.0);
    assert_reject(
        govern_a2a(&authenticated, "agent/getAuthenticatedExtendedCard")
            .await
            .0,
        Some(403),
    );
}

/// Two instances can judge a method and a tool that is called like it
/// differently, which one instance refuses at load. Each applies its keys and its
/// default only to the surfaces that it inspects.
#[tokio::test]
async fn separate_instances_govern_a_method_and_a_tool_of_the_same_name() {
    let methods = a2a_governor("deny", json!({ "SendMessage": { "action": "allow" } }));
    let tools = make(json!({
        "default_action": "deny",
        "tools": {
            "message/send": { "action": "deny" },
            "SendMessage": { "action": "allow" }
        },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));

    for sent in ["message/send", "SendMessage"] {
        assert_continue(govern_a2a(&methods, sent).await.0);
        assert_continue(govern_a2a(&tools, sent).await.0);
    }
    assert_reject(govern_a2a(&methods, "tasks/get").await.0, Some(403));
    assert_continue(govern_a2a(&tools, "tasks/get").await.0);

    for (name, allowed) in [("message/send", false), ("SendMessage", true)] {
        for (plugin, passes) in [(&methods, true), (&tools, allowed)] {
            let mut ctx = json_post_ctx();
            ctx.metadata.insert(
                "request_body".to_string(),
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": {} }
                })
                .to_string(),
            );
            let result = plugin.before_proxy(&mut ctx, &mut json_headers()).await;
            if passes {
                assert_continue(result);
            } else {
                assert_reject(result, Some(403));
            }
        }
    }
}

/// Only a call that arrives as an A2A method has several names. A tool of another
/// surface that happens to be called like a method is governed by its own name,
/// also when one instance inspects all of them. This holds for exact keys and for
/// globs.
#[tokio::test]
async fn a2a_names_do_not_reach_other_tools() {
    let mcp_call = |name: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": {} }
        })
    };
    let method = |name: &str| json!({ "jsonrpc": "2.0", "id": 2, "method": name, "params": {} });
    let request = |plugin: AiToolGovernor, body: Value| async move {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        plugin.before_proxy(&mut ctx, &mut json_headers()).await
    };

    for keys in [
        ["Get*", "Send*", "Set*"],
        ["GetTask", "SendMessage", "SetTaskPushNotificationConfig"],
    ] {
        let governor = |default_action: &str, action: &str| {
            let tools: serde_json::Map<String, Value> = keys
                .iter()
                .map(|key| (key.to_string(), json!({ "action": action })))
                .collect();
            make(json!({
                "default_action": default_action,
                "tools": tools,
                "inspect": {
                    "a2a_methods": true,
                    "mcp_tool_calls": true,
                    "response_tool_calls": true
                }
            }))
        };

        for name in [
            "tasks/get",
            "message/send",
            "tasks/pushNotificationConfig/set",
        ] {
            // The keys refuse the method and leave the tools to the default.
            assert_reject(
                govern_a2a(&governor("allow", "deny"), name).await.0,
                Some(403),
            );
            assert_continue(request(governor("allow", "deny"), mcp_call(name)).await);
            assert_continue(
                governor("allow", "deny")
                    .on_response_body(
                        &mut create_test_context(),
                        200,
                        &mut json_headers(),
                        &response_with_tool_call(name, "{}"),
                    )
                    .await,
            );

            // The keys permit the method and do not permit the tools.
            assert_continue(govern_a2a(&governor("deny", "allow"), name).await.0);
            assert_reject(
                request(governor("deny", "allow"), mcp_call(name)).await,
                Some(403),
            );
            assert_reject(
                governor("deny", "allow")
                    .on_response_body(
                        &mut create_test_context(),
                        200,
                        &mut json_headers(),
                        &response_with_tool_call(name, "{}"),
                    )
                    .await,
                Some(403),
            );
        }

        // A tool with a name that the keys spell is governed by them.
        assert_reject(
            request(governor("allow", "deny"), mcp_call("SendMessage")).await,
            Some(403),
        );
        assert_continue(request(governor("deny", "allow"), mcp_call("SendMessage")).await);

        // The two kinds of call keep their own names inside one JSON-RPC batch.
        assert_continue(
            request(
                governor("allow", "deny"),
                json!([mcp_call("tasks/get"), method("tasks/cancel")]),
            )
            .await,
        );
        assert_reject(
            request(
                governor("allow", "deny"),
                json!([mcp_call("tasks/get"), method("tasks/get")]),
            )
            .await,
            Some(403),
        );
        assert_reject(
            request(
                governor("deny", "allow"),
                json!([mcp_call("message/send"), method("message/send")]),
            )
            .await,
            Some(403),
        );
    }
}

/// A per-tool `dry_run` action forwards the call while recording a distinct
/// observational decision even when the plugin mode is `enforce`. A sibling
/// allow in the same batch must not erase that rollout signal.
#[tokio::test]
async fn per_tool_dry_run_action_allows_and_labels() {
    let plugin = make(json!({
        "default_action": "allow",
        "tools": {
            "report.read": { "action": "dry_run" },
            "status.read": { "action": "allow" }
        }
    }));
    let mut ctx = create_test_context();
    let body = json!({
        "choices": [{
            "message": {
                "tool_calls": [
                    { "function": { "name": "report.read", "arguments": "{}" } },
                    { "function": { "name": "status.read", "arguments": "{}" } }
                ]
            }
        }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("dry_run")
    );
}

/// Per-tool risk levels surface in aggregate decision metadata.
#[tokio::test]
async fn tool_risk_levels_surface_in_metadata() {
    for (risk, tool) in [("critical", "danger"), ("medium", "warn")] {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { tool: { "action": "deny", "risk": risk } }
        }));
        let mut ctx = create_test_context();
        let body = response_with_tool_call(tool, "{}");
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.risk")
                .map(String::as_str),
            Some(risk)
        );
    }
}

// ---------------------------------------------------------------------------
// Round 2 review fixes: buffering, redaction fail-closed, opaque decompress
// ---------------------------------------------------------------------------

fn gzip(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn brotli(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut compressed = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
        writer.write_all(data).expect("brotli write");
    }
    compressed
}

fn gzip_headers() -> HashMap<String, String> {
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    headers
}

fn response_tool_call_model(name: &str, arguments: &str, model: Option<&str>) -> Vec<u8> {
    let mut obj = json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": Value::Null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
    });
    if let Some(m) = model {
        obj["model"] = json!(m);
    }
    obj.to_string().into_bytes()
}

/// An absent correlation field (`null`) and an explicit empty string must hash
/// to different approval cache keys — the webhook may decide differently.
#[tokio::test]
async fn approval_cache_key_distinguishes_absent_vs_empty_fields() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2) // absent model vs empty-string model = distinct approvals
        .mount(&server)
        .await;

    let plugin = make(json!({
        "default_action": "require_approval",
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 }
    }));

    // Same tool + args, but model absent (None) then explicitly empty ("").
    let absent = response_tool_call_model("deploy", "{}", None);
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &absent)
            .await,
    );

    let empty = response_tool_call_model("deploy", "{}", Some(""));
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &empty)
            .await,
    );

    server.verify().await;
}

/// A streaming-only config must still advertise request AND response body
/// buffering so the proxy buffers the JSON body for `before_proxy` streaming
/// detection and for governing an SSE JSON fallback.
#[test]
fn streaming_only_config_advertises_buffering() {
    let plugin = make(json!({
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.requires_response_body_buffering());
    // Per-request pre-header gate stays enabled even for an unmarked request:
    // response headers are needed to distinguish raw SSE (release to the live
    // inspector) from encoded SSE (keep buffered for decode-and-govern).
    let mut streaming = create_test_context();
    streaming
        .metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert!(plugin.should_buffer_response_body(&streaming));
    assert!(plugin.should_buffer_response_body(&create_test_context()));
}

/// When a `stream: true` request's backend returns a plain JSON Chat Completions
/// body instead of SSE, the streaming-only config governs that fallback and
/// denies a disallowed tool call.
#[tokio::test]
async fn streaming_only_governs_json_fallback_response() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let denied = response_with_tool_call("kubectl.apply", "{}");

    // Streaming request (SSE fallback to JSON): the fallback is governed.
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &denied)
            .await,
        Some(403),
    );

    // Non-streaming request: buffered response inspection is disabled, so the
    // ordinary JSON response is not governed.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &denied)
            .await,
    );
}

/// An MCP/A2A request whose arguments match a `redact_args` policy fails closed
/// in enforce mode — there is no request-body transform to redact them.
#[tokio::test]
async fn request_redact_args_match_fails_closed() {
    let plugin = make(json!({
        "tools": { "search": { "action": "redact_args", "blocked_arg_patterns": [{ "name": "sk", "regex": "sk-[a-z0-9]+" }] } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "search", "arguments": { "q": "token sk-abc123" } }
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
    // The plugin's own metadata must not echo the raw secret (the seeded
    // `request_body` legitimately still holds it — that is the test's input).
    for (key, value) in &ctx.metadata {
        if key.starts_with("ai_tool_governor.") {
            assert!(
                !value.contains("sk-abc123"),
                "governor metadata {key:?} leaked secret"
            );
        }
    }
}

/// A `redact_args` match introduced into the FINAL response body (after the
/// redaction transform already ran) fails closed — it cannot be redacted here.
#[tokio::test]
async fn final_response_redact_args_match_fails_closed() {
    let plugin = make(json!({
        "tools": { "search": { "action": "redact_args", "blocked_arg_patterns": [{ "name": "sk", "regex": "sk-[a-z0-9]+" }] } }
    }));
    let mut ctx = create_test_context();
    // Clean backend body governed first (records hash).
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    // A transform injects a redact_args call carrying an unredacted secret.
    let injected = response_with_tool_call("search", "{\"q\":\"sk-deadbeef\"}");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &injected)
            .await,
        Some(502),
    );
    assert_no_metadata_contains(&ctx, "sk-deadbeef");
}

/// A denied tool call injected by a transform and then gzip-compressed by the
/// compression plugin must be decompressed and fail closed in the final re-check.
#[tokio::test]
async fn final_response_decompresses_and_denies_injected_compressed_call() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    let injected = response_with_tool_call("kubectl.apply", "{\"manifest\":\"kind: Pod\"}");
    let compressed = gzip(&injected);
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &gzip_headers(), &compressed)
            .await,
        Some(403),
    );
}

/// The same final-response decode path supports valid Brotli payloads emitted
/// by the gateway compression plugin, not only gzip.
#[tokio::test]
async fn final_response_decompresses_brotli_and_denies_injected_call() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    let injected = response_with_tool_call("kubectl.apply", "{\"manifest\":\"kind: Pod\"}");
    let compressed = brotli(&injected);
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "br".to_string());
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
        Some(403),
    );
}

/// A legitimately gzip-compressed final body with only permitted tool calls is
/// decompressed, found clean, and forwarded — no false rejection.
#[tokio::test]
async fn final_response_allows_legit_compressed_body() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    let permitted = response_with_tool_call("report.read", "{\"id\":1}");
    let compressed = gzip(&permitted);
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &gzip_headers(), &compressed)
            .await,
    );
}

// ---------------------------------------------------------------------------
// Round 18 fix (finding 1): the final re-check decodes an encoded body and runs
// the `looks_like_sse` check on the DECODED bytes BEFORE the JSON-fallback
// streaming-request gate, so a transform that injects an SSE `data:` frame AND
// compresses it (e.g. under a compressible `text/plain` relabel) is governed
// even under a streaming-ONLY config on a NON-streaming request.
// ---------------------------------------------------------------------------

/// A denied tool call injected as an SSE `data:` frame and then gzip-compressed
/// under a streaming-ONLY config (`response_tool_calls: false`) on a
/// NON-streaming request: the final re-check must DECODE and route the decoded
/// SSE bytes through buffered-SSE governance BEFORE the `governs_buffered_json`
/// gate (which is false here), so enforce mode fails closed. Without the fix the
/// gate returned `Continue` before the decoded `looks_like_sse` check ran and
/// the injected-then-compressed call escaped governance.
#[tokio::test]
async fn final_response_streaming_only_governs_encoded_injected_sse_enforce() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    // A plain, non-streaming request (no SSE Accept, no streaming marker):
    // `governs_buffered_json` is false for this request.
    let mut ctx = create_test_context();

    // A later transform injects a denied SSE frame and compresses it, relabeling
    // to a compressible `text/plain` (so `on_response_body` never governed it).
    let injected_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"kubectl.apply\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let compressed = gzip(injected_sse.as_bytes());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
        Some(403),
    );
}

/// Dry-run counterpart: the same encoded injected-SSE denied call under a
/// streaming-only config on a non-streaming request is FORWARDED (observation
/// never disrupts traffic), and the raw call name is not leaked to metadata.
#[tokio::test]
async fn final_response_streaming_only_encoded_injected_sse_dry_run_forwards() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let injected_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"kubectl.apply\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let compressed = gzip(injected_sse.as_bytes());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
    );
}

/// The narrow decode-before-gate must not re-govern (or re-call an approval
/// webhook for) an UNCHANGED already-governed encoded SSE body: the decoded
/// hash matches the recorded governed marker, so the final re-check hash-skips.
#[tokio::test]
async fn final_response_streaming_only_encoded_sse_unchanged_hash_skips() {
    let server = MockServer::start().await;
    // Exactly ONE approval call: the buffered-SSE governance in `on_response_body`.
    // The final re-check must hash-skip and not call it a second time.
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    // Streaming request so the buffered-SSE fallback is governed by
    // `on_response_body` (records the governed marker on the decoded bytes is
    // handled by `govern_buffered_sse`).
    let mut ctx = create_test_context();
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());

    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"report.read\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    // `on_response_body` sees an SSE-labeled (encoded) body and governs the
    // decoded SSE — one approval call — recording the decoded-body marker.
    let compressed = gzip(sse.as_bytes());
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    sse_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, &compressed)
            .await,
    );
    // The client-visible body is the SAME compressed bytes: the final re-check
    // decodes, matches the recorded hash, and skips — no second approval call.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse_headers, &compressed)
            .await,
    );
    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 3 review fixes: dry_run, federation provider, decompress skip, SSE
// ---------------------------------------------------------------------------

/// A per-tool `dry_run` action forwards (observes) even when an argument check
/// like `max_arg_bytes` would otherwise deny, in enforce mode.
#[tokio::test]
async fn per_tool_dry_run_forwards_despite_failing_arg_checks() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "big": { "action": "dry_run", "max_arg_bytes": 4 } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("big", "{\"x\":\"way past the four byte limit\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("dry_run")
    );
}

#[test]
fn rejects_redact_args_without_blocked_patterns() {
    for blocked_arg_patterns in [None, Some(json!([]))] {
        let mut policy = json!({ "action": "redact_args" });
        if let Some(patterns) = blocked_arg_patterns {
            policy
                .as_object_mut()
                .expect("policy should be an object")
                .insert("blocked_arg_patterns".to_string(), patterns);
        }
        let err = try_make(json!({ "tools": { "search": policy } }))
            .err()
            .expect("empty redact_args policy must be rejected");
        assert!(err.contains("requires at least one"), "{err}");
        assert!(err.contains("blocked_arg_patterns"), "{err}");
    }
}

/// Approval uses the real serving provider recorded by `ai_federation` in
/// metadata, not the OpenAI shape of the normalized body.
#[tokio::test]
async fn approval_prefers_federation_provider_metadata() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("\"provider\":\"anthropic\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "require_approval",
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) }
    }));
    let mut ctx = create_test_context();
    // ai_federation normalized an Anthropic response to OpenAI shape.
    ctx.metadata
        .insert("ai_provider".to_string(), "anthropic".to_string());
    let body = response_with_tool_call("deploy", "{}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    server.verify().await;
}

/// A compression-only rewrite of an already-governed body decodes to identical
/// bytes, so the final re-check skips it and does not fire a second approval.
#[tokio::test]
async fn compression_only_final_body_skips_duplicate_approval() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1
    // compression compressed the SAME governed body → decode matches hash → skip.
    let compressed = gzip(&body);
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &gzip_headers(), &compressed)
            .await,
    );
    server.verify().await;
}

/// A denied final body grown past the parse limit by a transform fails closed.
#[tokio::test]
async fn oversized_final_response_after_transform_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );
    let oversized = vec![b'x'; 4 * 1024 * 1024 + 1];
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &oversized)
            .await,
        Some(502),
    );
}

/// A `text/event-stream` response kept on the buffered path (stream inspector
/// did not attach) is still governed: a denied tool call is rejected, an
/// allowed one forwards.
#[tokio::test]
async fn buffered_sse_response_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());

    let denied = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"kubectl.apply\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, denied.as_bytes())
            .await,
        Some(403),
    );

    let allowed = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"report.read\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, allowed.as_bytes())
            .await,
    );
}

// ---------------------------------------------------------------------------
// Round 4 review fixes: provider name, streaming unnamed frames
// ---------------------------------------------------------------------------

/// Approval prefers the unique `ai_federation_provider` name over the coarse
/// `ai_provider` type, so two providers of the same type do not share a
/// decision.
#[tokio::test]
async fn approval_uses_unique_federation_provider_name() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("\"provider\":\"anthropic-secondary\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "require_approval",
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) }
    }));
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_provider".to_string(), "anthropic".to_string());
    ctx.metadata.insert(
        "ai_federation_provider".to_string(),
        "anthropic-secondary".to_string(),
    );
    let body = response_with_tool_call("deploy", "{}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    server.verify().await;
}

const SSE_UNNAMED_TOOL_FRAMES: &str = concat!(
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
    "\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n",
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
    "data: [DONE]\n\n"
);

/// Streamed tool-call frames that never carry a `function.name` cannot be
/// governed; enforce mode cuts the stream rather than forwarding them.
#[tokio::test]
async fn streaming_unnamed_tool_frames_fail_closed_in_enforce() {
    let plugin = Arc::new(make(streaming_config(json!({}), "deny")));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("inspector");
    let (_out, terminated) =
        drive_stream(&mut inspector, &[SSE_UNNAMED_TOOL_FRAMES.as_bytes()]).await;
    assert!(
        terminated,
        "ungovernable tool-call frames must cut the stream in enforce mode"
    );
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(0))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny"),
        "the fail-closed stream cut must be visible in transaction metadata"
    );
}

/// In dry-run the same ungovernable frames are released unchanged — dry-run
/// never disrupts traffic.
#[tokio::test]
async fn streaming_unnamed_tool_frames_released_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let bytes = SSE_UNNAMED_TOOL_FRAMES.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must not cut the stream");
    assert_eq!(out, bytes, "dry-run must release the held frames unchanged");
}

// ---------------------------------------------------------------------------
// Round 5 review fixes: ungovernable streamed calls, redaction re-check, stream
// ---------------------------------------------------------------------------

/// A `request_transformer` that adds `stream: true` after `before_proxy` must be
/// re-detected on the final request body so the reqwest streaming path is pinned.
#[tokio::test]
async fn final_request_body_redetects_transform_added_stream() {
    let plugin = make(json!({
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    // No streaming marker before this hook (the transform just added it).
    assert!(!plugin.forces_reqwest_dispatch(&ctx));
    let body = json!({ "stream": true, "model": "gpt-4o", "messages": [] }).to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
            .await,
    );
    assert!(
        plugin.forces_reqwest_dispatch(&ctx),
        "final-body stream:true must pin reqwest dispatch"
    );
}

/// A batch with one named allowed call AND one unnamed tool-call delta must fail
/// closed in enforce — the ungovernable sibling cannot ride out with the allowed
/// call.
#[tokio::test]
async fn streaming_mixed_named_and_unnamed_fails_closed() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{}\"}},",
        "{\"index\":1,\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "an ungovernable sibling call must cut the stream even alongside a named allowed call"
    );
}

/// A streamed tool call whose `function.arguments` arrive as a non-string JSON
/// value is ungovernable and fails closed in enforce.
#[tokio::test]
async fn streaming_non_string_arguments_fail_closed() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"get_weather\",\"arguments\":{\"city\":\"NYC\"}}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "non-string streamed arguments are ungovernable and must fail closed"
    );
}

/// Redacting one call must not re-invoke the approval webhook for a separate
/// already-approved call in the final re-check (the redaction updates the
/// governed hash so the final body is treated as already governed).
#[tokio::test]
async fn redaction_does_not_trigger_duplicate_approval_on_final() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": {
            "deploy": { "action": "require_approval" },
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let body = json!({
        "id": "1", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": Value::Null, "tool_calls": [
            { "id": "c1", "type": "function", "function": { "name": "deploy", "arguments": "{}" } },
            { "id": "c2", "type": "function", "function": { "name": "filesystem.write", "arguments": "{\"token\":\"sk-SECRET123\"}" } }
        ] }, "finish_reason": "tool_calls" }]
    })
    .to_string()
    .into_bytes();
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1 + marks redaction
    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("redacted body");
    assert!(!String::from_utf8_lossy(&transformed).contains("sk-SECRET123"));
    // Final re-check sees the redacted body → matches updated hash → skip.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &transformed)
            .await,
    );
    server.verify().await; // still exactly 1
}

/// A redaction placeholder that contains the pattern name must not be re-flagged
/// as a blocked-pattern match by the final re-check.
#[tokio::test]
async fn redaction_placeholder_not_reflagged_on_final() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "token" }]
            }
        }
    }));
    let body = response_with_tool_call("filesystem.write", "{\"data\":\"my token here\"}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("redacted body");
    // The placeholder embeds "token" but the final re-check must forward, not 502.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &transformed)
            .await,
    );
}

#[tokio::test]
async fn redact_args_findings_on_range_and_delta_responses_fail_closed() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let governed = response_with_tool_call("filesystem.write", "{\"token\":\"sk-SECRET123\"}");
    let clean = response_with_tool_call("filesystem.write", "{\"path\":\"/safe\"}");

    for status in [206, 226] {
        let mut governed_ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut governed_ctx, status, &mut json_headers(), &governed)
                .await,
            Some(502),
        );
        assert_eq!(
            governed_ctx
                .metadata
                .get("ai_tool_governor.decision")
                .map(String::as_str),
            Some("deny")
        );

        let mut clean_ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut clean_ctx, status, &mut json_headers(), &clean)
                .await,
        );
    }
}

// ---------------------------------------------------------------------------
// Round 6 review fixes: buffered-SSE ungovernable, header relabeling, placeholder
// ---------------------------------------------------------------------------

/// A buffered SSE tool call that cannot be policy-checked (missing name) fails
/// closed, like the live streaming path.
#[tokio::test]
async fn buffered_sse_ungovernable_call_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, body.as_bytes())
            .await,
        Some(502),
    );
}

/// An ungovernable buffered SSE body must not stage a skip hash: otherwise a
/// later `on_final_response_body` of the same bytes would hash-skip and
/// Continue past the uninspectable screen (even after the initial Reject).
#[tokio::test]
async fn buffered_sse_ungovernable_never_stages_final_skip_hash() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, body.as_bytes())
            .await,
        Some(502),
    );
    // Same context + same body: must still fail closed. Staging a hash before
    // the ungovernable screen would let this final re-check hash-skip.
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse_headers, body.as_bytes())
            .await,
        Some(502),
    );
}

/// Governable buffered SSE still stages a skip hash so an unchanged final body
/// does not re-fire a `require_approval` webhook.
#[tokio::test]
async fn buffered_sse_governable_still_hash_skips_unchanged_final() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"report.read\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, body.as_bytes())
            .await,
    );
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse_headers, body.as_bytes())
            .await,
    );
    server.verify().await;
}

/// A request whose `Content-Type` was stripped by a transform is still governed
/// when the body is JSON-shaped.
#[tokio::test]
async fn final_request_governs_json_body_despite_removed_content_type() {
    let plugin = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let headers = HashMap::new(); // Content-Type removed by a transform.
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
    })
    .to_string();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(403),
    );
}

/// A response whose `Content-Type` was relabeled to non-JSON is still governed
/// when the body is JSON-shaped Chat Completions.
#[tokio::test]
async fn response_governs_json_body_despite_relabeled_content_type() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let body = response_with_tool_call("kubectl.apply", "{}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        Some(403),
    );
}

/// A later transform that only adds an unrelated field (changing the body hash)
/// must not re-flag an already-redacted call as a blocked-pattern match.
#[tokio::test]
async fn later_transform_does_not_reflag_redacted_call() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "token" }]
            }
        }
    }));
    let body = response_with_tool_call("filesystem.write", "{\"data\":\"my token here\"}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let redacted = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("redacted body");
    // A later response_transformer adds an unrelated field, changing the body
    // hash but leaving the redacted call unchanged.
    let mut val: Value = serde_json::from_slice(&redacted).unwrap();
    val["ferrum_extra"] = json!("added-by-response-transformer");
    let later = serde_json::to_vec(&val).unwrap();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &later)
            .await,
    );
}

/// `redacted_tools` follows the winning decision like the other ledgers, also when
/// another transform changed the arguments after the first check.
#[tokio::test]
async fn transform_time_redaction_keeps_its_own_decision_rank() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "ticket", "regex": "TICKET-[0-9]+" }]
            }
        }
    }));
    let governed = response_with_tool_call("filesystem.write", "{\"data\":\"plain\"}");
    let changed = response_with_tool_call("filesystem.write", "{\"data\":\"see TICKET-7\"}");
    for (earlier, decision, listed) in [
        (None, "allow", Some("filesystem.write")),
        (Some("allow"), "allow", Some("filesystem.write")),
        (Some("dry_run"), "dry_run", None),
        (Some("approved"), "approved", None),
    ] {
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &governed)
                .await,
        );
        // The decision another surface or instance left behind.
        let key = "ai_tool_governor.decision".to_string();
        match earlier {
            Some(label) => ctx.metadata.insert(key, label.to_string()),
            None => ctx.metadata.remove(&key),
        };
        let redacted = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &changed,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect("redacted body");
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &redacted)
                .await,
        );
        let logged = |key: &str| ctx.metadata.get(key).map(String::as_str);
        assert_eq!(logged("ai_tool_governor.decision"), Some(decision));
        assert_eq!(
            logged("ai_tool_governor.redacted_tools"),
            listed,
            "after {earlier:?}"
        );
    }
}

/// A model-only rewrite is approval-relevant for `require_approval`, but not
/// for deterministic `redact_args`. The already-redacted placeholder must not
/// be re-evaluated and rejected merely because the top-level model changed.
#[tokio::test]
async fn model_only_transform_does_not_reflag_redacted_call() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "token" }]
            }
        }
    }));
    let body = response_with_tool_call("filesystem.write", "{\"data\":\"my token here\"}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let redacted = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("redacted body");

    let mut val: Value = serde_json::from_slice(&redacted).unwrap();
    val["model"] = json!("gpt-4o-mini");
    let model_rewritten = serde_json::to_vec(&val).unwrap();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &model_rewritten)
            .await,
    );
}

// ---------------------------------------------------------------------------
// Round 8 review fixes: decode-before-gate, keep-buffered posture, identity
// counts/correlation fields, marker-gated redaction transform
// ---------------------------------------------------------------------------

/// A denied tool call injected by a transform, relabeled away from JSON
/// (`text/html` is compressible), and THEN gzip-compressed must still be
/// decoded and fail closed: the compressed bytes do not look like JSON and the
/// header no longer says JSON, so the content gates must run against the
/// DECODED bytes, not the encoded ones.
#[tokio::test]
async fn final_response_decodes_before_content_gates_and_denies_relabeled_compressed_call() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    let clean = json!({
        "id": "x", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "hi" }, "finish_reason": "stop" }]
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    // A response_transformer injects a denied call and relabels Content-Type;
    // the compression plugin then gzips the (text/*, compressible) body.
    let injected = response_with_tool_call("kubectl.apply", "{\"manifest\":\"kind: Pod\"}");
    let compressed = gzip(&injected);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/html".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
        Some(403),
    );
}

/// A compression-only rewrite of an already-governed body is still skipped
/// when the content type was ALSO relabeled: the decoded bytes match the
/// governed hash, so no duplicate approval webhook and no false rejection.
#[tokio::test]
async fn relabeled_compressed_unchanged_body_still_skips_final_recheck() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1
    let compressed = gzip(&body);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
    );
    server.verify().await; // still exactly 1
}

/// Keep-buffered matrix for the proxy's header-time content-type refinement:
/// on a governed request, ambiguous labels stay buffered (FailClosed posture);
/// only genuine SSE and framed gRPC/gRPC-Web are released back to the
/// streaming path; instances/requests without response governance never force
/// buffering.
#[test]
fn content_type_hook_keeps_ambiguous_labels_buffered() {
    let plugin = make(json!({ "tools": { "kubectl.apply": { "action": "deny" } } }));
    let ctx = create_test_context();
    let response_headers = HashMap::new();
    let buffered = |ct: Option<&str>| {
        plugin.should_buffer_response_body_for_content_type(&ctx, ct, 200, &response_headers)
    };
    assert!(buffered(Some("application/json")));
    // Mislabeled/unlabeled 2xx bodies could still be Chat Completions JSON
    // carrying a denied call: keep them buffered for `on_response_body`.
    assert!(buffered(Some("text/html")));
    assert!(buffered(Some("text/plain")));
    assert!(buffered(None));
    // With streaming inspection DISABLED no live SSE inspector exists, so an
    // SSE label stays buffered too: buffered-SSE governance handles real SSE
    // and the JSON-shape fallback catches Chat Completions JSON a transform
    // relabeled `text/event-stream`.
    assert!(buffered(Some("text/event-stream")));
    // Framed gRPC / gRPC-Web wire frames are owned by other machinery.
    assert!(!buffered(Some("application/grpc")));
    assert!(!buffered(Some("application/grpc+proto")));
    assert!(!buffered(Some("application/grpc-web+json")));
    // Non-2xx never buffers.
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/html"),
        500,
        &response_headers
    ));

    // An instance that does not govern responses never forces buffering.
    let request_only = make(json!({
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(!request_only.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/html"),
        200,
        &response_headers
    ));
    assert!(!request_only.should_buffer_response_body_for_content_type(
        &ctx,
        None,
        200,
        &response_headers
    ));

    // A streaming-only config keeps the pre-header buffering candidate enabled
    // even for an unmarked/bodyless request. Header-time refinement releases
    // unencoded SSE to the live inspector, but keeps encoded or ambiguous
    // labels buffered so an unmarked `GET /events` cannot send gzip bytes into
    // the raw SSE parser.
    let streaming_only = make(json!({
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    assert!(streaming_only.should_buffer_response_body(&ctx));
    assert!(streaming_only.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/html"),
        200,
        &response_headers
    ));
    assert!(
        !streaming_only.should_buffer_response_body_for_content_type(
            &ctx,
            Some("text/event-stream"),
            200,
            &response_headers
        )
    );
    let mut encoded_sse_headers = sse_headers();
    encoded_sse_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert!(streaming_only.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &encoded_sse_headers
    ));
    let mut streaming_ctx = create_test_context();
    streaming_ctx
        .metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert!(streaming_only.should_buffer_response_body_for_content_type(
        &streaming_ctx,
        Some("text/html"),
        200,
        &response_headers
    ));
    // With streaming inspection ENABLED, a genuine SSE label is released to
    // the streaming path where the live inspector attaches and governs it.
    assert!(
        !streaming_only.should_buffer_response_body_for_content_type(
            &streaming_ctx,
            Some("text/event-stream"),
            200,
            &response_headers
        )
    );
}

/// A transform that changes only the top-level `model` while leaving an
/// approved `require_approval` call unchanged must RE-approve: approval
/// decisions are keyed per model/provider, so the recorded call identity
/// (which includes those fields) no longer matches.
#[tokio::test]
async fn model_change_forces_reapproval_of_unchanged_call() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("\"model\":\"gpt-4o\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("\"model\":\"gpt-4o-mini\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let body = response_tool_call_model("deploy", "{\"env\":\"prod\"}", Some("gpt-4o"));
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1, approved for model gpt-4o

    // A later transform rewrites ONLY the model; the call itself is unchanged.
    let relabeled = response_tool_call_model("deploy", "{\"env\":\"prod\"}", Some("gpt-4o-mini"));
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &relabeled)
            .await,
    ); // webhook #2, re-approved under the new model
    server.verify().await;
}

/// A transform that DUPLICATES an already-approved call (same name + args) must
/// have the copy re-evaluated: recorded identities are consumed as a multiset,
/// so with `cache_ttl_seconds: 0` one approval cannot cover two executions.
#[tokio::test]
async fn duplicated_approved_call_is_reevaluated() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(2) // one per execution, never one approval for two copies
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1 (records deploy with count 1)

    // A later transform duplicates the approved call verbatim.
    let duplicated = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": Value::Null, "tool_calls": [
            { "id": "call_1", "type": "function", "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" } },
            { "id": "call_2", "type": "function", "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" } }
        ] }, "finish_reason": "tool_calls" }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
    })
    .to_string()
    .into_bytes();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &duplicated)
            .await,
    ); // first copy consumes the recorded count; second copy → webhook #2
    server.verify().await;
}

/// A backend 4xx/5xx JSON error body whose shape happens to contain
/// `choices[].message.tool_calls[]` is out of scope (non-2xx) and must NOT be
/// rewritten by the redaction transform: redaction is gated on the
/// governed-response marker, which is only recorded for 2xx governed bodies.
#[tokio::test]
async fn non_2xx_json_error_body_is_not_rewritten_by_transform() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let body = response_with_tool_call("filesystem.write", "{\"token\":\"sk-ERRORSECRET123\"}");
    let mut ctx = create_test_context();
    // Backend error: `on_response_body` skips non-2xx and records no marker.
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 500, &mut json_headers(), &body)
            .await,
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers()
            )
            .await
            .is_none(),
        "non-2xx error body must not be silently modified"
    );
}

// ---------------------------------------------------------------------------
// Round 9 review fixes: legacy streaming function_call, framed gRPC requests,
// stream-router provider correlation
// ---------------------------------------------------------------------------

/// Frames for a legacy `functions`-API stream: one implicit call per choice as
/// `choices[].delta.function_call` `{name, arguments}` string deltas, with the
/// arguments split across frames.
fn legacy_function_call_stream(name_frames: &[&str], arg_frames: &[&str]) -> String {
    let mut body = String::from(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hi\"}}]}\n\n",
    );
    for name in name_frames {
        body.push_str(&format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": { "function_call": { "name": name, "arguments": "" } } }] })
        ));
    }
    for args in arg_frames {
        body.push_str(&format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": { "function_call": { "arguments": args } } }] })
        ));
    }
    body.push_str(
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"function_call\"}]}\n\n",
    );
    body.push_str("data: [DONE]\n\n");
    body
}

/// A denied legacy `delta.function_call` stream is HELD and terminated in
/// enforce mode: the accumulated implicit call rides the same machinery as
/// `delta.tool_calls`, and none of the held frames leak.
#[tokio::test]
async fn streaming_legacy_function_call_deltas_are_held_and_denied() {
    let plugin = make(streaming_config(
        json!({ "rm_rf": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    // Name and arguments split across frames: only the reassembled call matches.
    let body = legacy_function_call_stream(&["rm_", "rf"], &["{\"path\":\"/e", "tc\"}"]);
    let bytes = body.as_bytes();
    let (first, second) = bytes.split_at(bytes.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;
    assert!(
        terminated,
        "denied legacy function call must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("rm_"),
        "held function_call frame leaked: {text}"
    );
    assert!(!text.contains("/etc"), "held arguments leaked: {text}");
    // Clean content deltas released before the block still stream through.
    assert!(
        text.contains("\"content\":\"hi\""),
        "clean frame lost: {text}"
    );
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "terminal SSE error event missing: {text}"
    );
}

/// Dry-run releases the held legacy function-call frames unchanged.
#[tokio::test]
async fn streaming_legacy_function_call_released_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "tools": { "rm_rf": { "action": "deny" } },
        "default_action": "allow",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = legacy_function_call_stream(&["rm_rf"], &["{\"path\":\"/etc\"}"]);
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "dry-run must never cut the stream");
    assert_eq!(
        out,
        body.as_bytes(),
        "dry-run must release every held frame"
    );
}

#[tokio::test]
async fn streamed_dry_run_decision_writes_transaction_metadata_at_termination() {
    let plugin = Arc::new(make(json!({
        "mode": "dry_run",
        "tools": { "rm_rf": { "action": "deny" } },
        "default_action": "allow",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true },
        "observability": { "emit_metadata": true, "hash_arguments": true }
    })));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");

    let body = legacy_function_call_stream(&["rm_rf"], &["{\"path\":\"/etc\"}"]);
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "dry-run must forward the stream");
    assert_eq!(out, body.as_bytes());
    drop(inspector);

    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("rm_rf")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.arguments_hashes")
            .map(String::len),
        Some(64)
    );
    assert_no_metadata_contains(&ctx, "/etc");
}

#[tokio::test]
async fn streamed_metadata_honors_hash_arguments_false() {
    let plugin = Arc::new(make(json!({
        "mode": "dry_run",
        "tools": { "rm_rf": { "action": "deny" } },
        "default_action": "allow",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true },
        "observability": { "emit_metadata": true, "hash_arguments": false }
    })));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let body = legacy_function_call_stream(&["rm_rf"], &["{\"path\":\"/etc\"}"]);
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated);
    drop(inspector);

    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_tool_governor.arguments_hashes")
    );
    assert_no_metadata_contains(&ctx, "/etc");
}

#[test]
fn ineligible_stream_creates_no_governor_writeback_slot() {
    let plugin = Arc::new(make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    })));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();

    let inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 500, Some("text/event-stream"));
    assert!(inspector.is_none());
    assert!(
        ctx.response_stream_handoff().is_none(),
        "no inspector must mean no per-request write-back handoff"
    );
}

/// A legacy function call that never receives a `name` cannot be
/// policy-checked: enforce fails closed exactly like an unnamed
/// `delta.tool_calls` entry.
#[tokio::test]
async fn streaming_legacy_function_call_never_named_fails_closed() {
    let plugin = make(streaming_config(
        json!({ "safe": { "action": "allow" } }),
        "allow",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = legacy_function_call_stream(&[], &["{\"path\":\"/etc\"}"]);
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "a never-named legacy function call is ungovernable and must fail closed"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("/etc"), "held arguments leaked: {text}");
}

/// Streaming `redact_args` cannot rewrite held frames in place, so a matched
/// pattern on a legacy function call fails closed like everywhere else.
#[tokio::test]
async fn streaming_legacy_function_call_redact_args_fails_closed() {
    let plugin = make(streaming_config(
        json!({
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }),
        "allow",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = legacy_function_call_stream(
        &["filesystem.write"],
        &["{\"token\":\"sk-STREAM", "SECRET1\"}"],
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "streaming redact_args must fail closed");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("sk-STREAM"), "held secret leaked: {text}");
}

/// The buffered-SSE path shares the streaming accumulator, so a fully-buffered
/// `text/event-stream` body carrying legacy `delta.function_call` deltas is
/// governed too: denied calls reject, allowed calls forward.
#[tokio::test]
async fn buffered_sse_legacy_function_call_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut sse_headers = HashMap::new();
    sse_headers.insert("content-type".to_string(), "text/event-stream".to_string());

    let denied = legacy_function_call_stream(&["kubectl.apply"], &["{}"]);
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, denied.as_bytes())
            .await,
        Some(403),
    );

    let allowed = legacy_function_call_stream(&["report.read"], &["{}"]);
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, allowed.as_bytes())
            .await,
    );

    // A never-named buffered legacy call is ungovernable: fail closed.
    let unnamed = legacy_function_call_stream(&[], &["{}"]);
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers, unnamed.as_bytes())
            .await,
        Some(502),
    );
}

/// Framed gRPC / gRPC-Web request bodies (`application/grpc+json`,
/// `application/grpc-web+json`) are length-prefixed wire frames, not bare JSON:
/// genuine frames are never fail-closed as unparseable, while genuine `+json`
/// types stay governed. A native label is never buffered; an untranslated
/// gRPC-Web one is, because only its bytes say whether it carries frames.
#[tokio::test]
async fn framed_grpc_request_content_types_are_out_of_scope() {
    let plugin = make(mcp_config("enforce"));
    for (ct, buffered) in [
        ("application/grpc", false),
        ("application/grpc+json", false),
        ("application/grpc-web+json", true),
        ("application/grpc-web-text+proto", true),
    ] {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), ct.to_string());
        assert_eq!(plugin.should_buffer_request_body(&ctx), buffered, "{ct}");

        // `before_proxy` treats it as out of scope even with an opaque body
        // another plugin buffered (previously: fail-closed as unparseable).
        ctx.metadata
            .insert("request_body_size_bytes".to_string(), "12".to_string());
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), ct.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

        // The final-body re-check does not reject framed wire bytes either.
        let mut final_headers = HashMap::new();
        final_headers.insert("content-type".to_string(), ct.to_string());
        let framed: &[u8] = &[0, 0, 0, 0, 5, 1, 2, 3, 4, 5];
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &final_headers, framed)
                .await,
        );
    }

    // A genuine non-gRPC `+json` type is still in scope (buffered + governed).
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers.insert(
        "content-type".to_string(),
        "application/vnd.api+json".to_string(),
    );
    assert!(plugin.should_buffer_request_body(&ctx));
}

/// The request label does not decide whether a tool call is governed: a server
/// may read the body as JSON under any of them.
#[tokio::test]
async fn denied_tool_calls_are_refused_under_every_request_label() {
    let plugin = make(mcp_config("enforce"));
    let denied = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "kubectl.apply", "arguments": { "manifest": "kind: Pod" } }
    })
    .to_string();
    for label in [
        "text/plain",
        "text/plain; x=application/json",
        "application/octet-stream",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "text/plain, application/json",
        "application/grpc-web+json",
    ] {
        let labelled_ctx = |body: &str| {
            let mut ctx = create_test_context();
            ctx.method = "POST".to_string();
            ctx.headers
                .insert("content-type".to_string(), label.to_string());
            ctx.metadata
                .insert("request_body".to_string(), body.to_string());
            ctx.metadata.insert(
                "request_body_size_bytes".to_string(),
                body.len().to_string(),
            );
            ctx
        };
        let mut ctx = labelled_ctx(&denied);
        assert!(plugin.should_buffer_request_body(&ctx), "{label}");
        let mut headers = ctx.headers.clone();
        assert!(
            plugin.enforces_final_request_body_policy(&ctx, &headers, denied.as_bytes()),
            "{label}"
        );
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));

        // The final hook reaches the same decision on its own.
        let mut ctx = labelled_ctx("");
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, denied.as_bytes())
                .await,
            Some(403),
        );

        // A body that opens like JSON and is not one JSON document is
        // uninspectable, exactly as under a JSON label.
        let mut ctx = labelled_ctx(&format!("{denied},"));
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));

        // Everything that is not JSON passes.
        for released in ["note=tools/call", "kubectl.apply the pod"] {
            let mut ctx = labelled_ctx(released);
            assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
            assert_continue(
                plugin
                    .on_final_request_body_with_context(&mut ctx, &headers, released.as_bytes())
                    .await,
            );
        }
    }
}

/// JSON declared in another charset may be another document to the backend
/// (UTF-7 is plain ASCII and still parses), so an enforcing instance refuses it
/// under any label and in both hooks.
#[tokio::test]
async fn request_json_in_another_charset_is_uninspectable() {
    let allowed = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "report.read", "arguments": { "q": "+AGE-" } }
    })
    .to_string();
    let enforce = make(json!({
        "default_action": "allow",
        "tools": { "kubectl.apply": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    for (label, refused) in [
        ("application/json; charset=utf-7", true),
        ("application/json; charset*=utf-8''utf-7", true),
        ("application/json-rpc; charset=utf-16", true),
        ("text/plain; charset=utf-7", true),
        ("text/plain; charset=iso-8859-1", true),
        ("application/json; charset=\"UTF-8\"", false),
        ("text/plain; charset=utf8", false),
    ] {
        let mut headers = HashMap::from([("content-type".to_string(), label.to_string())]);
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), allowed.clone());
        let early = enforce.before_proxy(&mut ctx, &mut headers).await;

        // Governed under a readable label first, then relabelled by a header
        // rule: the identical bytes are no longer the text that was governed.
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), allowed.clone());
        assert_continue(enforce.before_proxy(&mut ctx, &mut json_headers()).await);
        let late = enforce
            .on_final_request_body_with_context(&mut ctx, &headers, allowed.as_bytes())
            .await;
        if refused {
            assert_reject(early, Some(502));
            assert_reject(late, Some(502));
        } else {
            assert_continue(early);
            assert_continue(late);
        }
    }
}

/// A coded body under a non-JSON label is governed from the plaintext the
/// representation gate decodes for an enforcing instance.
#[tokio::test]
async fn coded_bodies_under_other_labels_are_governed_from_their_plaintext() {
    let plugin = make(mcp_config("enforce"));
    let coded = b"\x1F\x8Bcoded";
    let denied = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "kubectl.apply", "arguments": {} }
    })
    .to_string();
    for (plaintext, expected) in [(denied.as_str(), Some(403)), ("a gzipped note", None)] {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.metadata.insert(
            "request_body_size_bytes".to_string(),
            coded.len().to_string(),
        );
        let mut headers = HashMap::from([
            ("content-type".to_string(), "text/plain".to_string()),
            ("content-encoding".to_string(), "gzip".to_string()),
        ]);
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(plugin.enforces_final_request_body_policy(&ctx, &headers, coded));
        ferrum_edge::_test_support::stage_final_request_body_plaintext(
            &mut ctx,
            plaintext.as_bytes().to_vec(),
        );
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, coded)
            .await;
        match expected {
            Some(status) => assert_reject(result, Some(status)),
            None => assert_continue(result),
        }
    }

    // Only an enforcing instance that inspects requests claims a body.
    let ctx = json_post_ctx();
    let headers = json_headers();
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &headers, b""));
    assert!(!make(mcp_config("dry_run")).enforces_final_request_body_policy(&ctx, &headers, coded));
    let grpc = HashMap::from([(
        "content-type".to_string(),
        "application/grpc+json".to_string(),
    )]);
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &grpc, coded));
    let mut get_ctx = json_post_ctx();
    get_ctx.method = "GET".to_string();
    assert!(!plugin.enforces_final_request_body_policy(&get_ctx, &headers, coded));
}

/// With `ai_stream_router`, the uniquely-configured provider name lives in
/// `ai_stream_router.provider`: two router providers of the same coarse type
/// must get DISTINCT approval decisions (and cache entries), keyed by that name.
#[tokio::test]
async fn streaming_approval_uses_stream_router_provider_name() {
    let server = MockServer::start().await;
    for provider in ["openai-primary", "openai-secondary"] {
        Mock::given(method("POST"))
            .and(path("/approve"))
            .and(body_string_contains(format!("\"provider\":\"{provider}\"")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(1)
            .mount(&server)
            .await;
    }

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    for provider in ["openai-primary", "openai-secondary"] {
        let mut ctx = create_test_context();
        // Same coarse type for both: without the router-provider precedence the
        // second call would reuse the first's cached decision.
        ctx.metadata
            .insert("ai_provider".to_string(), "openai".to_string());
        ctx.metadata.insert(
            "ai_stream_router.provider".to_string(),
            provider.to_string(),
        );
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let tool_frame = json!({
            "model": "same-model",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" }
                    }]
                }
            }]
        });
        let finish_frame = json!({
            "model": "same-model",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }]
        });
        let body = format!("data: {tool_frame}\n\ndata: {finish_frame}\n\ndata: [DONE]\n\n");
        let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
        assert!(!terminated);
    }

    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 10 review fixes: SSE shape fallback, held-batch ordering, cache cap
// race, unnamed buffered calls, final-body model refresh
// ---------------------------------------------------------------------------

const SSE_DENIED_TOOL_BODY: &str = concat!(
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
    "\"function\":{\"name\":\"kubectl.apply\",\"arguments\":\"{}\"}}]}}]}\n\n",
    "data: [DONE]\n\n"
);

const SSE_ALLOWED_TOOL_BODY: &str = concat!(
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
    "\"function\":{\"name\":\"report.read\",\"arguments\":\"{}\"}}]}}]}\n\n",
    "data: [DONE]\n\n"
);

/// A buffered SSE body whose `Content-Type: text/event-stream` was OMITTED by
/// the upstream must still be governed: the body is SSE-shaped (`data:` first
/// line), not JSON-shaped, so without the shape fallback it would forward a
/// denied tool call uninspected.
#[tokio::test]
async fn buffered_sse_without_content_type_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));

    let mut no_ct: HashMap<String, String> = HashMap::new();
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, SSE_DENIED_TOOL_BODY.as_bytes())
            .await,
        Some(403),
    );

    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, SSE_ALLOWED_TOOL_BODY.as_bytes())
            .await,
    );
}

/// A `response_transformer` header rule that RELABELS `text/event-stream`
/// (e.g. to `text/plain`) must not skip buffered-SSE governance; the same
/// shape fallback applies on the final re-check.
#[tokio::test]
async fn buffered_sse_with_relabeled_content_type_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": true }
    }));
    let mut plain_headers = HashMap::new();
    plain_headers.insert("content-type".to_string(), "text/plain".to_string());

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut plain_headers,
                SSE_DENIED_TOOL_BODY.as_bytes(),
            )
            .await,
        Some(403),
    );

    // Final re-check parity: a transform that rewrote the body into SSE (or
    // relabeled a governed SSE body) is re-governed on the final path too.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &plain_headers,
                SSE_DENIED_TOOL_BODY.as_bytes(),
            )
            .await,
        Some(403),
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &plain_headers,
                SSE_ALLOWED_TOOL_BODY.as_bytes(),
            )
            .await,
    );

    // A BOM/whitespace prefix must not defeat the shape detection.
    let mut bom_body = b"\xEF\xBB\xBF\n".to_vec();
    bom_body.extend_from_slice(SSE_DENIED_TOOL_BODY.as_bytes());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut plain_headers, &bom_body)
            .await,
        Some(403),
    );
}

/// While a governed tool-call batch is HELD, later non-tool frames (another
/// choice's content) must be held too: an allowed multi-choice stream is
/// delivered in original arrival order, never reordered around the released
/// tool frames.
#[tokio::test]
async fn streaming_holds_non_tool_frames_behind_pending_batch_and_releases_in_order() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let tool_frame = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"get_weather\",\"arguments\":\"{}\"}}]}}]}\n\n"
    );
    let content_after =
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"OTHER-CHOICE-TEXT\"}}]}\n\n";
    let finish_frame =
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";
    let done = "data: [DONE]\n\n";

    // First chunk: tool frame + trailing content frame. Nothing may be
    // forwarded yet — the content frame arrived while the batch was pending.
    let first = format!("{tool_frame}{content_after}");
    let forwarded = match inspector
        .on_chunk(&bytes::Bytes::copy_from_slice(first.as_bytes()))
        .await
    {
        ResponseStreamAction::Forward(bytes) => bytes,
        ResponseStreamAction::Terminate(_) => panic!("allowed batch must not terminate"),
    };
    assert!(
        forwarded.is_empty(),
        "content after a pending tool-call batch must be held, got: {}",
        String::from_utf8_lossy(&forwarded)
    );

    // Finish frame completes the batch: everything releases in arrival order.
    let rest = format!("{finish_frame}{done}");
    let (out, terminated) = drive_stream(&mut inspector, &[rest.as_bytes()]).await;
    assert!(!terminated);
    let mut full = forwarded.to_vec();
    full.extend_from_slice(&out);
    let expected = format!("{tool_frame}{content_after}{finish_frame}{done}");
    assert_eq!(
        String::from_utf8_lossy(&full),
        expected,
        "release must restore original arrival order"
    );
}

/// On a DENY, content frames that arrived after the held tool-call batch must
/// not leak ahead of (or after) the terminal error event.
#[tokio::test]
async fn streaming_denied_batch_does_not_leak_held_after_content() {
    let plugin = make(streaming_config(json!({}), "deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"BEFORE-TOOLS\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"AFTER-TOOLS-LEAK\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "denied batch must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("BEFORE-TOOLS"),
        "pre-batch content should have streamed: {text}"
    );
    assert!(
        !text.contains("AFTER-TOOLS-LEAK"),
        "content held behind a denied batch leaked: {text}"
    );
    assert!(!text.contains("danger"), "held tool frame leaked: {text}");
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "no terminal error event: {text}"
    );
}

/// The approval-cache entry cap must hold under CONCURRENT inserts: the
/// capacity check + eviction + insert path is serialized, so racing approval
/// resolutions cannot push the map past `MAX_APPROVAL_CACHE_ENTRIES`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn approval_cache_cap_holds_under_concurrent_inserts() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .mount(&server)
        .await;

    let plugin = std::sync::Arc::new(make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 300
        },
        "inspect": { "response_tool_calls": true }
    })));

    let max = AiToolGovernor::approval_cache_max_entries();
    let tasks = 16usize;
    // Enough distinct argument sets across all tasks to overshoot the cap.
    let per_task = max / tasks + 8;
    let mut handles = Vec::new();
    for task in 0..tasks {
        let plugin = std::sync::Arc::clone(&plugin);
        handles.push(tokio::spawn(async move {
            for i in 0..per_task {
                let args = format!("{{\"n\":{}}}", task * per_task + i);
                let body = response_with_tool_call("deploy", &args);
                let mut ctx = create_test_context();
                assert_continue(
                    plugin
                        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                        .await,
                );
            }
        }));
    }
    for handle in handles {
        handle.await.expect("insert task");
    }

    let len = plugin.approval_cache_len();
    assert!(
        len <= max,
        "approval cache exceeded its cap under concurrent inserts: {len} > {max}"
    );
    assert_eq!(
        len, max,
        "cache should be exactly full after overshooting the cap with live entries"
    );
}

/// Issue #8289: a full approval cache is purged only once an entry can have
/// expired. Live decisions still stay, an existing key is still replaced, and
/// the cache refills as soon as entries expire.
#[test]
fn approval_cache_purges_only_when_an_entry_can_have_expired() {
    let plugin = make(json!({ "tools": { "deploy": { "action": "deny" } } }));
    let max = AiToolGovernor::approval_cache_max_entries();
    let long = std::time::Duration::from_secs(300);
    let short = std::time::Duration::from_secs(2);

    for index in 0..max - 2 {
        plugin.cache_approval_for_tests(&format!("live-{index}"), true, long);
    }
    let short_lived_at = std::time::Instant::now();
    plugin.cache_approval_for_tests("short-a", true, short);
    plugin.cache_approval_for_tests("short-b", true, short);
    assert_eq!(plugin.approval_cache_len(), max);

    // Full of live decisions: nothing is visited, nothing new is cached.
    let mut visited = 0;
    for index in 0..128 {
        visited += plugin.cache_approval_for_tests(&format!("extra-{index}"), true, long);
    }
    // An existing key is replaced, and a longer lifetime for one of the two
    // short-lived keys must not postpone the purge the other one needs.
    visited += plugin.cache_approval_for_tests("live-0", false, long);
    visited += plugin.cache_approval_for_tests("short-b", true, long);
    if short_lived_at.elapsed() < short {
        assert_eq!(visited, 0);
        assert_eq!(plugin.cached_approval_for_tests("extra-0"), None);
    }
    assert_eq!(plugin.cached_approval_for_tests("live-0"), Some(false));
    assert!(plugin.approval_cache_len() <= max);

    // The first insert after the expiry purges and takes the freed place.
    std::thread::sleep(
        (short + std::time::Duration::from_millis(50)).saturating_sub(short_lived_at.elapsed()),
    );
    plugin.cache_approval_for_tests("refill", true, long);
    assert_eq!(plugin.cached_approval_for_tests("short-a"), None);
    assert_eq!(plugin.cached_approval_for_tests("refill"), Some(true));
    assert_eq!(plugin.approval_cache_len(), max);

    // Every entry left is long-lived, so the next purge is far away again.
    assert_eq!(plugin.cache_approval_for_tests("later", true, long), 0);
    assert_eq!(plugin.cached_approval_for_tests("later"), None);
}

/// Issue #8289: a skipped purge never extends a decision. A cached approval is
/// asked for again once it expires, though nothing purged it.
#[tokio::test]
async fn expired_approval_is_never_reused_without_a_purge() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "deny" })))
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 1
        },
        "inspect": { "response_tool_calls": true }
    }));
    let body = response_with_tool_call("deploy", "{\"n\":1}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(plugin.approval_cache_len(), 1);

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

/// A buffered `tool_calls[]` whose entries ALL lack `function.name` must not
/// slide past policy as "no calls": enforce mode fails closed even under
/// `default_action: deny` with an empty extract.
#[tokio::test]
async fn buffered_all_unnamed_tool_calls_fail_closed_in_enforce() {
    let plugin = make(json!({
        "default_action": "deny",
        "inspect": { "response_tool_calls": true }
    }));
    let body = json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "arguments": "{\"cmd\":\"rm -rf /\"}" }
                }]
            }
        }]
    })
    .to_string()
    .into_bytes();

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );

    // Final re-check parity: a transform that injects the unnamed call after
    // `on_response_body` cleared the original body fails closed too.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
        Some(502),
    );
}

/// The same all-unnamed shape is forwarded in dry-run — observation must not
/// disrupt traffic (streaming parity).
#[tokio::test]
async fn buffered_all_unnamed_tool_calls_forward_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "response_tool_calls": true }
    }));
    let body = json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "id": "call_1",
                    "function": { "arguments": "{}" }
                }]
            }
        }]
    })
    .to_string()
    .into_bytes();

    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
    );
}

/// A `null` `tool_calls` / `function_call` is OpenAI's documented content-only
/// shape and must NOT trip the ungovernable fail-closed path.
#[tokio::test]
async fn buffered_null_tool_calls_are_not_ungovernable() {
    let plugin = make(json!({
        "default_action": "deny",
        "inspect": { "response_tool_calls": true }
    }));
    let body = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "hello",
                "tool_calls": Value::Null,
                "function_call": Value::Null
            }
        }]
    })
    .to_string()
    .into_bytes();
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

/// A `request_transformer` that changes `model` after `before_proxy` marked the
/// request streaming must refresh the recorded stream model: the stream
/// inspector seeds correlation from it, and the approval webhook must key on
/// the BACKEND-VISIBLE model, not the stale pre-transform one.
#[tokio::test]
async fn final_request_body_refreshes_stream_model_for_approval() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .and(body_string_contains("\"model\":\"model-b\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()) },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "stream": true, "model": "model-a", "messages": [] }).to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.stream_model")
            .map(String::as_str),
        Some("model-a"),
        "before_proxy records the original model"
    );

    // The transformer changed the model; the request is ALREADY marked
    // streaming, and the final-body re-check must still refresh the model.
    let final_body = json!({ "stream": true, "model": "model-b", "messages": [] }).to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), final_body.as_bytes())
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.stream_model")
            .map(String::as_str),
        Some("model-b"),
        "final request body must refresh the stream model"
    );

    // The stream inspector's approval call keys on the refreshed model even
    // though the SSE frames carry no model of their own.
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"deploy\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "approved call must not cut the stream");
    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 11 review fixes: encoded buffered SSE, undecodable relabeled encoded
// bodies, mislabeled JSON under an SSE label, keepalive-prefixed SSE, buffered
// SSE approval identity/correlation
// ---------------------------------------------------------------------------

fn sse_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    headers
}

/// An SSE-labeled buffered body carrying `Content-Encoding: gzip` must be
/// DECODED before buffered-SSE governance: feeding compressed bytes into the
/// extractor would find zero calls and record the compressed hash, letting the
/// final re-check hash-skip denied deltas.
#[tokio::test]
async fn buffered_sse_gzip_encoded_denied_call_is_caught() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut headers = sse_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &gzip(SSE_DENIED_TOOL_BODY.as_bytes()),
            )
            .await,
        Some(403),
    );

    // Allowed calls decode and forward.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &gzip(SSE_ALLOWED_TOOL_BODY.as_bytes()),
            )
            .await,
    );
}

/// An SSE-labeled buffered body with an encoding the governor cannot decode
/// fails closed in enforce mode and forwards in dry-run (round-8 undecodable
/// semantics).
#[tokio::test]
async fn buffered_sse_undecodable_encoding_fails_closed_enforce_only() {
    let mut headers = sse_headers();
    headers.insert("content-encoding".to_string(), "zstd".to_string());
    let opaque = b"\x28\xb5\x2f\xfdopaque-zstd-bytes";

    let enforce = make(json!({
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        enforce
            .on_response_body(&mut ctx, 200, &mut headers, opaque)
            .await,
        Some(502),
    );

    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry_run
            .on_response_body(&mut ctx, 200, &mut headers, opaque)
            .await,
    );
}

/// Final re-check: an encoded governed 2xx that cannot be decoded for
/// inspection fails closed in enforce mode even when its `Content-Type` was
/// relabeled away from JSON (header-time buffering already treated that label
/// as governable) — and forwards in dry-run. Framed gRPC stays out of scope,
/// and a successfully-decoded non-JSON-shaped body still forwards.
#[tokio::test]
async fn final_response_undecodable_encoded_relabeled_body_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));

    // Unsupported encoding + relabeled content type.
    let mut zstd_headers = HashMap::new();
    zstd_headers.insert("content-type".to_string(), "text/plain".to_string());
    zstd_headers.insert("content-encoding".to_string(), "zstd".to_string());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &zstd_headers, b"\x28\xb5\x2f\xfdopaque")
            .await,
        Some(502),
    );

    // Corrupt gzip with a MISSING content type.
    let mut gz_headers = HashMap::new();
    gz_headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &gz_headers, b"\x1f\x8b\x08corrupt")
            .await,
        Some(502),
    );

    // Framed gRPC wire frames are out of this plugin's scope even when encoded.
    let mut grpc_headers = HashMap::new();
    grpc_headers.insert("content-type".to_string(), "application/grpc".to_string());
    grpc_headers.insert("content-encoding".to_string(), "zstd".to_string());
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &grpc_headers, b"\x28\xb5\x2f\xfdframe")
            .await,
    );

    // A successfully-decoded non-JSON-shaped body still forwards.
    let mut html_headers = HashMap::new();
    html_headers.insert("content-type".to_string(), "text/html".to_string());
    html_headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &html_headers, &gzip(b"<html>ok</html>"))
            .await,
    );

    // Dry-run forwards the undecodable body instead of rejecting.
    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry_run
            .on_final_response_body(&mut ctx, 200, &zstd_headers, b"\x28\xb5\x2f\xfdopaque")
            .await,
    );
}

/// With streaming inspection DISABLED (no inspector will attach), an SSE label
/// stays buffered and a Chat Completions JSON body relabeled
/// `text/event-stream` is caught by the JSON-shape fallback instead of
/// streaming past `on_response_body` ungoverned.
#[tokio::test]
async fn sse_labeled_json_body_with_streaming_disabled_is_buffered_and_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));

    // Fix: the SSE label is no longer released when no inspector exists.
    let ctx = create_test_context();
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new()
    ));

    let denied = response_with_tool_call("kubectl.apply", "{}");
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &denied)
            .await,
        Some(403),
    );

    let allowed = response_with_tool_call("report.read", "{}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &allowed)
            .await,
    );
}

/// With streaming inspection ENABLED and the inspector attached, a JSON-shaped
/// stream (mislabeled Chat Completions JSON under an SSE label) is held and
/// governed at end-of-stream: a denied call is never leaked, an allowed body
/// is released byte-for-byte.
#[tokio::test]
async fn streaming_inspector_governs_json_shaped_stream() {
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));

    // Denied: split the JSON body across chunks; nothing may be forwarded.
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let denied = response_with_tool_call("kubectl.apply", "{\"target\":\"prod\"}");
    let (first, rest) = denied.split_at(denied.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(terminated, "denied JSON-shaped stream must be cut");
    let out_str = String::from_utf8_lossy(&out);
    assert!(
        !out_str.contains("kubectl.apply"),
        "denied call leaked: {out_str}"
    );

    // Allowed: the held body is released unchanged at end-of-stream.
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let allowed = response_with_tool_call("report.read", "{}");
    let (first, rest) = allowed.split_at(allowed.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(!terminated, "allowed JSON-shaped stream must not be cut");
    assert_eq!(out, allowed, "allowed body must be released unchanged");
}

/// A `: ping` keepalive/comment prefix is a standard SSE prelude: the shape
/// fallback must still classify the body as SSE and govern its tool calls.
#[tokio::test]
async fn keepalive_prefixed_sse_body_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut no_ct: HashMap<String, String> = HashMap::new();

    let denied = format!(": ping\n\n{SSE_DENIED_TOOL_BODY}");
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, denied.as_bytes())
            .await,
        Some(403),
    );

    let allowed = format!(": ping\n\n{SSE_ALLOWED_TOOL_BODY}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, allowed.as_bytes())
            .await,
    );
}

/// A benign post-approval transform of a buffered SSE body (an appended
/// keepalive comment: hash changes, call identities do not) must NOT re-fire
/// the approval webhook for the unchanged approved call — with
/// `cache_ttl_seconds: 0` a re-fire could deny a one-shot approval.
#[tokio::test]
async fn buffered_sse_benign_transform_does_not_refire_approval() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    let body = concat!(
        "data: {\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"deploy\",\"arguments\":\"{\\\"env\\\":\\\"prod\\\"}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await,
    ); // webhook #1 (approved)

    // A later transform appends only a keepalive comment; the governed call
    // identities are unchanged, so the final re-check must skip one-for-one.
    let transformed = format!("{body}: keepalive\n\n");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse_headers(), transformed.as_bytes())
            .await,
    );
    server.verify().await;
}

/// Buffered-SSE approval correlation extracts the model the SSE FRAMES report
/// when request metadata is absent (parity with the live inspector), so a
/// decision for one model is never reused for another and the webhook payload
/// carries the served model.
#[tokio::test]
async fn buffered_sse_frame_model_keys_distinct_approvals() {
    let server = MockServer::start().await;
    for model in ["gpt-4o", "gpt-5"] {
        Mock::given(method("POST"))
            .and(path("/approve"))
            .and(body_string_contains(format!("\"model\":\"{model}\"")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(1)
            .mount(&server)
            .await;
    }
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));

    for model in ["gpt-4o", "gpt-5"] {
        let frame = json!({
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" }
                    }]
                }
            }]
        });
        let body = format!("data: {frame}\n\ndata: [DONE]\n\n");
        // No stream-model metadata: the frame-reported model must be used.
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                .await,
        );
    }
    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 12 review fixes: encoded SSE stays buffered under streaming configs,
// opaque stream shape fails closed, buffered multi-batch reset, BOM-prefixed
// SSE parsing
// ---------------------------------------------------------------------------

/// With streaming inspection ENABLED, an SSE label that carries a
/// `Content-Encoding` must stay BUFFERED: the live inspector reads the raw
/// (still-encoded) byte stream where compressed bytes parse as zero SSE
/// events, so releasing it would forward denied tool calls ungoverned. The
/// buffered path then decodes and governs (round-11 semantics), end to end.
#[tokio::test]
async fn encoded_sse_with_streaming_enabled_stays_buffered_and_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut streaming_ctx = create_test_context();
    streaming_ctx
        .metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());

    // Plain SSE label: released to the live inspector.
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &streaming_ctx,
        Some("text/event-stream"),
        200,
        &sse_headers()
    ));
    // Encoded SSE label: kept buffered so decode-then-govern runs.
    let mut encoded_headers = sse_headers();
    encoded_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert!(plugin.should_buffer_response_body_for_content_type(
        &streaming_ctx,
        Some("text/event-stream"),
        200,
        &encoded_headers
    ));
    // `identity` is not an encoding: still released.
    let mut identity_headers = sse_headers();
    identity_headers.insert("content-encoding".to_string(), "identity".to_string());
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &streaming_ctx,
        Some("text/event-stream"),
        200,
        &identity_headers
    ));

    // End to end on the buffered path the hook now selects: denied call in a
    // gzip'd SSE body rejects; allowed call forwards.
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut encoded_headers,
                &gzip(SSE_DENIED_TOOL_BODY.as_bytes()),
            )
            .await,
        Some(403),
    );
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut encoded_headers,
                &gzip(SSE_ALLOWED_TOOL_BODY.as_bytes()),
            )
            .await,
    );
}

/// Defense in depth for the live inspector: a stream whose leading bytes are
/// neither SSE-shaped nor JSON-shaped (e.g. gzip bytes whose
/// `Content-Encoding` header a transform stripped) is opaque — it must be
/// held in full and cut at end-of-stream in enforce mode rather than parsed
/// as zero SSE events and forwarded ungoverned. Dry-run releases it
/// unchanged.
#[tokio::test]
async fn opaque_stream_is_held_and_fails_closed_in_enforce() {
    let compressed = gzip(SSE_DENIED_TOOL_BODY.as_bytes());
    let (first, second) = compressed.split_at(2); // gzip magic alone resolves the sniff

    let enforce = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = enforce
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;
    assert!(terminated, "opaque stream must be cut in enforce mode");
    assert!(
        !out.windows(2).any(|w| w == [0x1f, 0x8b]),
        "held opaque bytes leaked"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("ai_tool_governor_tool_blocked"),
        "no terminal error event: {text}"
    );

    // Dry-run: held until end-of-stream, then released byte-for-byte.
    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let ctx = create_test_context();
    let mut inspector = dry_run
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;
    assert!(!terminated, "dry-run must not cut an opaque stream");
    assert_eq!(out, compressed, "dry-run must release the bytes unchanged");
}

/// Two sequential tool-call batches in a buffered SSE body (same choice and
/// tool indices, separated by a `finish_reason` boundary) must be governed as
/// SEPARATE batches under their true names — without the batch reset the
/// accumulator concatenates them (`safe` + `danger` -> `safedanger`) and a
/// denied second call slides past `default_action: allow`.
#[tokio::test]
async fn buffered_multi_batch_sse_governs_second_batch_under_true_name() {
    let plugin = make(json!({
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } }
    }));
    let two_batches = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",",
        "\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), two_batches.as_bytes())
            .await,
        Some(403),
    );

    // Both batches allowed: forwarded, and each batch's call kept its true
    // name (a concatenated `safesafe2` would be denied by an exact-name-only
    // allowlist under default deny).
    let strict = make(json!({
        "default_action": "deny",
        "tools": { "safe": { "action": "allow" }, "safe2": { "action": "allow" } }
    }));
    let allowed_batches = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",",
        "\"function\":{\"name\":\"safe2\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context();
    assert_continue(
        strict
            .on_response_body(
                &mut ctx,
                200,
                &mut sse_headers(),
                allowed_batches.as_bytes(),
            )
            .await,
    );

    // `[DONE]` alone (no finish_reason) is also a batch boundary.
    let done_separated = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: [DONE]\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",",
        "\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]}}]}\n\n"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), done_separated.as_bytes())
            .await,
        Some(403),
    );
}

/// A UTF-8 BOM at the very start of an SSE body makes the first line
/// `\u{feff}data: ...`; the parser must strip it so the FIRST event's denied
/// call is not classified NoData and forwarded — on both the live streaming
/// path and the buffered fallback.
#[tokio::test]
async fn bom_prefixed_sse_denied_call_is_caught_on_both_paths() {
    let mut bom_body = b"\xEF\xBB\xBF".to_vec();
    bom_body.extend_from_slice(SSE_DENIED_TOOL_BODY.as_bytes());

    // Live streaming path.
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[&bom_body]).await;
    assert!(terminated, "BOM-prefixed denied call must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("kubectl.apply"), "held frame leaked: {text}");

    // Live path, allowed call: the BOM must not break release either.
    let mut bom_allowed = b"\xEF\xBB\xBF".to_vec();
    bom_allowed.extend_from_slice(SSE_ALLOWED_TOOL_BODY.as_bytes());
    let allow_plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = allow_plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[&bom_allowed]).await;
    assert!(!terminated, "allowed BOM-prefixed stream must not be cut");
    assert_eq!(out, bom_allowed, "released bytes must be unchanged");

    // Buffered fallback (streaming inspection disabled: SSE label buffered).
    let buffered = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        buffered
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &bom_body)
            .await,
        Some(403),
    );
    let mut ctx = create_test_context();
    assert_continue(
        buffered
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &bom_allowed)
            .await,
    );
}

// ---------------------------------------------------------------------------
// Round 13 review fixes: decode-first for encoded buffered JSON, buffered
// invalid-UTF-8 SSE fails closed, unknown-field SSE preludes are not opaque
// ---------------------------------------------------------------------------

/// A perfectly valid upstream-compressed `application/json` Chat Completions
/// response must be DECODED and governed, not rejected as uninspectable
/// before the decode is even tried: allowed calls forward, denied calls
/// reject, dry-run forwards.
#[tokio::test]
async fn buffered_json_gzip_encoded_body_is_decoded_and_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());

    // Allowed call: decoded, governed, forwarded — no false 502.
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &gzip(&response_with_tool_call("report.read", "{}")),
            )
            .await,
    );

    // Denied call inside the compressed body still rejects.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &gzip(&response_with_tool_call("kubectl.apply", "{}")),
            )
            .await,
        Some(403),
    );

    // Dry-run is unaffected either way.
    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry_run
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &gzip(&response_with_tool_call("kubectl.apply", "{}")),
            )
            .await,
    );
}

/// The decoded-governed encoded JSON body records the DECODED hash, so the
/// final re-check's own decode hash-skips the unchanged body instead of
/// re-firing the approval webhook (a one-shot approval service could deny the
/// duplicate and turn an approved response into a 502).
#[tokio::test]
async fn buffered_json_gzip_encoded_governed_hash_skips_final_recheck() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let compressed = gzip(&response_with_tool_call("deploy", "{\"env\":\"prod\"}"));

    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &compressed)
            .await,
    ); // webhook #1 (approved)

    // Unchanged compressed body at the final re-check: decoded hash matches
    // the one recorded by the decode-first governance pass — skipped.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &compressed)
            .await,
    );
    server.verify().await;
}

/// An encoded body cannot be rewritten by the in-place redaction transform
/// (it sees the still-encoded bytes), so a `redact_args` match inside a
/// decoded-governed gzip'd JSON body keeps the redaction-unavailable
/// fail-closed semantics rather than forwarding the matched secret.
#[tokio::test]
async fn buffered_json_gzip_encoded_redact_args_match_fails_closed() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let body = response_with_tool_call("filesystem.write", "{\"token\":\"sk-GZSECRET1\"}");

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &gzip(&body))
            .await,
        Some(502),
    );
    assert_no_metadata_contains(&ctx, "sk-GZSECRET1");
}

/// An SSE-labeled buffered body WITHOUT a `Content-Encoding` whose bytes are
/// invalid UTF-8 (opaque/binary — e.g. a transform stripped the encoding
/// header) is ungovernable: zero extractable frames must not slide past
/// `default_action: deny` as `calls.is_empty()`. Fail closed in enforce,
/// forward in dry-run (opaque parity with the live inspector).
#[tokio::test]
async fn buffered_sse_labeled_invalid_utf8_fails_closed_enforce_only() {
    // Compressed-looking bytes with no encoding header: not valid UTF-8.
    let opaque = b"\x1f\x8b\x08\x00binary-without-encoding-header\xff\xfe";

    let enforce = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        enforce
            .on_response_body(&mut ctx, 200, &mut sse_headers(), opaque)
            .await,
        Some(502),
    );

    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry_run
            .on_response_body(&mut ctx, 200, &mut sse_headers(), opaque)
            .await,
    );
}

/// A legit SSE stream opening with an extension/heartbeat field line
/// (`ping: 1`) is valid SSE per spec (unknown field names are ignored) and
/// must be governed as SSE — not misclassified opaque, held in full, and
/// terminated at EOF: denied tool calls are still cut (with the live prelude
/// already forwarded), allowed streams pass through byte-for-byte.
#[tokio::test]
async fn ping_field_prefixed_sse_stream_is_governed_not_opaque() {
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));

    // Denied call after the ping prelude: governed (cut at the batch, prelude
    // forwarded live — an opaque hold would have swallowed it).
    let denied = format!("ping: 1\n\n{SSE_DENIED_TOOL_BODY}");
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[denied.as_bytes()]).await;
    assert!(terminated, "denied call must still cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("ping: 1"),
        "SSE prelude must be forwarded live, not opaque-held: {text}"
    );
    assert!(
        !text.contains("kubectl.apply"),
        "denied call leaked: {text}"
    );

    // Allowed call: the whole stream (prelude included) passes through.
    let allowed = format!("ping: 1\n\n{SSE_ALLOWED_TOOL_BODY}");
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[allowed.as_bytes()]).await;
    assert!(!terminated, "allowed ping-prefixed stream must not be cut");
    assert_eq!(
        out,
        allowed.as_bytes(),
        "stream must pass through unchanged"
    );
}

/// The widened SSE-shape check still treats genuinely binary starts (control
/// bytes) as opaque: held in full and cut at end-of-stream in enforce mode.
#[tokio::test]
async fn binary_starts_remain_opaque_cut() {
    let body = format!("\x01\x02binary{SSE_DENIED_TOOL_BODY}").into_bytes();
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[&body]).await;
    assert!(terminated, "opaque stream must be cut in enforce mode");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("kubectl.apply"), "held bytes leaked: {text}");
}

/// `looks_like_sse` (the buffered fallback) agrees with the widened live
/// sniff: an unlabeled buffered SSE body opening with a `ping: 1` extension
/// field is still routed through buffered-SSE governance.
#[tokio::test]
async fn ping_field_prefixed_unlabeled_buffered_sse_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut no_ct: HashMap<String, String> = HashMap::new();

    let denied = format!("ping: 1\n\n{SSE_DENIED_TOOL_BODY}");
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, denied.as_bytes())
            .await,
        Some(403),
    );

    let allowed = format!("ping: 1\n\n{SSE_ALLOWED_TOOL_BODY}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut no_ct, allowed.as_bytes())
            .await,
    );
}

/// A colonless line is a valid SSE field with an empty value. An unknown
/// colonless extension field must therefore be skipped while sniffing rather
/// than making a missing/relabelled Content-Type bypass buffered governance.
#[tokio::test]
async fn colonless_prefixed_unlabeled_buffered_sse_is_governed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let denied = format!("x\n\n{SSE_DENIED_TOOL_BODY}");
    let allowed = format!("x\n\n{SSE_ALLOWED_TOOL_BODY}");

    // The live classifier shares the same shape detector. An allowed call
    // distinguishes SSE classification from the enforce-mode opaque cutoff.
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[allowed.as_bytes()]).await;
    assert!(!terminated, "valid colonless-prefixed SSE must not be cut");
    assert_eq!(out, allowed.as_bytes());

    for mut headers in [
        HashMap::new(),
        HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
    ] {
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, denied.as_bytes())
                .await,
            Some(403),
        );

        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, allowed.as_bytes())
                .await,
        );
    }
}

// ---------------------------------------------------------------------------
// Round 18 fix (finding 2): the SSE-shape acceptance (live sniff + buffered
// fallback) requires the prefix line UP TO the first `:` to be ASCII. A
// first line with a HIGH-BIT (invalid-UTF-8/binary) byte BEFORE a colon is now
// OPAQUE, not SSE — a `Content-Encoding`-stripped compressed/binary stream that
// happens to carry a `:` early no longer passes uninspected in enforce.
// ---------------------------------------------------------------------------

/// Live inspector: a first line with a high-bit non-ASCII byte before a colon
/// (invalid UTF-8) must be classified opaque and held/cut in enforce, NOT
/// forwarded as an `Sse`-shaped stream whose "events" parse as `NoData`. Before
/// the fix, `sniff_stream_shape` let bytes >=0x80 fall through as "text" and
/// returned `Sse` on the first colon, so the denied call rode the stream
/// uninspected.
#[tokio::test]
async fn high_bit_colon_prefix_stream_is_opaque_cut_in_enforce() {
    // Leading high-bit bytes (0xFF/0xFE — the UTF-16 BOM / gzip-adjacent binary)
    // then a colon before any newline: NOT valid SSE, must be opaque.
    let mut body: Vec<u8> = vec![0xFF, 0xFE, b'x', b':', b' ', b'1', b'\n', b'\n'];
    body.extend_from_slice(SSE_DENIED_TOOL_BODY.as_bytes());

    let enforce = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = enforce
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[&body]).await;
    assert!(
        terminated,
        "high-bit colon-prefix stream must be cut (opaque) in enforce mode"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("kubectl.apply"), "held bytes leaked: {text}");

    // Dry-run releases the same bytes unchanged (observation never disrupts).
    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let ctx = create_test_context();
    let mut inspector = dry_run
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[&body]).await;
    assert!(!terminated, "dry-run must not cut an opaque stream");
    assert_eq!(out, body, "dry-run must release the bytes unchanged");
}

/// Buffered fallback: `looks_like_sse` must agree with the live sniff — an
/// SSE-labeled buffered body whose first line carries a high-bit byte before a
/// colon is NOT SSE-shaped, so it is treated as ungovernable (not valid UTF-8)
/// and fails closed in enforce / forwards in dry-run rather than routing through
/// the SSE extractor as zero frames.
#[tokio::test]
async fn high_bit_colon_prefix_buffered_body_fails_closed_enforce_only() {
    let mut body: Vec<u8> = vec![0xC0, 0x80, b'a', b':', b' ', b'1', b'\n', b'\n'];
    body.extend_from_slice(SSE_DENIED_TOOL_BODY.as_bytes());

    let enforce = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        enforce
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        Some(502),
    );
    assert_no_metadata_contains(&ctx, "kubectl.apply");

    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry_run
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
    );
}

/// Regression guard: the tightening must NOT reject legitimate ASCII SSE
/// preludes. A `: ka` comment keepalive and a `ping: 1` extension field (both
/// pure ASCII before the colon) still classify as SSE and govern their tool
/// calls, live and buffered.
#[tokio::test]
async fn ascii_keepalive_and_ping_prefixes_still_sse_after_high_bit_tightening() {
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let mut no_ct: HashMap<String, String> = HashMap::new();

    for prelude in [": ka", "ping: 1"] {
        // Live inspector: an allowed call after the ASCII prelude passes through
        // (opaque would have cut/held it).
        let allowed = format!("{prelude}\n\n{SSE_ALLOWED_TOOL_BODY}");
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let (out, terminated) = drive_stream(&mut inspector, &[allowed.as_bytes()]).await;
        assert!(!terminated, "ASCII `{prelude}` stream must not be cut");
        assert_eq!(out, allowed.as_bytes(), "`{prelude}` stream altered");

        // Live inspector: a denied call after the ASCII prelude IS governed.
        let denied = format!("{prelude}\n\n{SSE_DENIED_TOOL_BODY}");
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let (out, terminated) = drive_stream(&mut inspector, &[denied.as_bytes()]).await;
        assert!(terminated, "denied call after `{prelude}` must cut");
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains("kubectl.apply"),
            "`{prelude}` leaked: {text}"
        );

        // Buffered fallback: same denied body under no content type is governed.
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut no_ct, denied.as_bytes())
                .await,
            Some(403),
        );
    }
}

// ---------------------------------------------------------------------------
// Round 18 fix (finding 4): the plugin's internal correlation markers (the
// governed-body hashes and the per-call identity multiset, both derived from
// raw tool arguments) live on non-serialized `RequestContext` fields, NOT in
// `ctx.metadata`, so they never reach transaction logs — even with
// `hash_arguments: false` — while the plugin's own re-check dedup still works.
// ---------------------------------------------------------------------------

/// With `observability.hash_arguments: false`, a governed response with tool
/// calls must NOT put `governed_call_hashes` / `governed_response_hash` (or any
/// raw-argument-derived value) into logged metadata — and the plugin's own
/// final re-check must still hash-skip the unchanged body (no duplicate
/// approval webhook).
#[tokio::test]
async fn governed_markers_absent_from_metadata_when_hash_arguments_disabled() {
    let server = MockServer::start().await;
    // Exactly ONE approval call: the re-check must dedup the unchanged body.
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "observability": { "emit_metadata": true, "hash_arguments": false }
    }));
    let mut ctx = create_test_context();
    // A distinctive raw-argument secret whose hash would be correlatable.
    let body = response_with_tool_call("deploy", "{\"token\":\"sk-CORRELATABLE-SECRET-123\"}");
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );

    // No internal correlation markers in metadata (they moved to non-serialized
    // request fields), and no raw-argument-derived value of any kind.
    assert!(
        !ctx.metadata
            .contains_key("ai_tool_governor.governed_call_hashes"),
        "governed_call_hashes leaked into metadata: {:?}",
        ctx.metadata
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_tool_governor.governed_response_hash"),
        "governed_response_hash leaked into metadata: {:?}",
        ctx.metadata
    );
    // Any key whose name mentions a governed-hash marker is a leak.
    for key in ctx.metadata.keys() {
        assert!(
            !(key.contains("governed_response_hash") || key.contains("governed_call_hashes")),
            "internal marker key leaked into metadata: {key}"
        );
    }
    // `hash_arguments: false` also means no per-call argument hashes are emitted.
    assert!(
        !ctx.metadata
            .contains_key("ai_tool_governor.arguments_hashes"),
        "arguments_hashes emitted despite hash_arguments: false"
    );
    // The raw secret must never appear anywhere in metadata.
    assert_no_metadata_contains(&ctx, "sk-CORRELATABLE-SECRET-123");

    // Dedup still works: the unchanged final body must NOT re-fire the webhook.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
    );
    server.verify().await;
}

/// The governed-request marker (a hash over the raw request body) is likewise
/// off metadata, so a governed request never leaks it — and the final-request
/// re-check still dedups the unchanged body.
#[tokio::test]
async fn governed_request_marker_absent_from_metadata_and_dedups() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "default_action": "require_approval",
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false },
        "observability": { "emit_metadata": true, "hash_arguments": false }
    }));
    let mut ctx = json_post_ctx();
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "deploy", "arguments": { "token": "sk-REQSECRET-456" } }
    })
    .to_string();
    ctx.metadata
        .insert("request_body".to_string(), call.clone());
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    for key in ctx.metadata.keys() {
        assert!(
            !key.contains("governed_request_hash"),
            "governed_request_hash leaked into metadata: {key}"
        );
    }
    // No raw-argument-derived value in any key this plugin WROTE. (`request_body`
    // is the test's own input, not a plugin-written key, and the proxy strips it
    // from log metadata before serialization — so it is excluded here.)
    for (key, value) in &ctx.metadata {
        if key == "request_body" {
            continue;
        }
        assert!(
            !value.contains("sk-REQSECRET-456"),
            "raw request-arg secret leaked in metadata key {key}: {value}"
        );
    }

    // Unchanged final request body: the re-check must hash-skip (no 2nd webhook).
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), call.as_bytes())
            .await,
    );
    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 14 review fixes: stream-marked JSON-fallback inspector attach,
// EOF-unresolved non-UTF-8 opaque semantics, CR/CRLF SSE line terminators,
// encoded wire-size cap, framed-gRPC buffered-hook exclusion
// ---------------------------------------------------------------------------

/// A `request_transformer` can add `"stream": true` AFTER the proxy's
/// buffer/dispatch decisions, so the backend's plain `application/json` SSE
/// fallback rides the STREAMING path where the buffered hooks never run. The
/// inspector must therefore attach for a stream-marked governed request
/// regardless of the response content type: the shape sniff holds a
/// JSON-shaped stream and governs it at EOF (denied cut, allowed released),
/// and a real SSE body still gets normal streaming governance. Non-marked
/// requests and framed gRPC labels never get an inspector.
#[tokio::test]
async fn stream_marked_json_fallback_is_governed_via_inspector() {
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let mut ctx = create_test_context();
    ctx.metadata.insert(
        "ai_tool_governor.stream_requested".to_string(),
        "true".to_string(),
    );

    // Denied JSON fallback: held in full, cut at EOF, nothing leaked.
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("application/json"))
        .expect("inspector must attach for a stream-marked request");
    let denied = response_with_tool_call("kubectl.apply", "{}");
    let (first, rest) = denied.split_at(denied.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(terminated, "denied JSON fallback must be cut");
    assert!(
        !String::from_utf8_lossy(&out).contains("kubectl.apply"),
        "denied call leaked"
    );

    // Allowed JSON fallback: released unchanged at EOF.
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("application/json"))
        .expect("inspector");
    let allowed = response_with_tool_call("report.read", "{}");
    let (first, rest) = allowed.split_at(allowed.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(!terminated, "allowed JSON fallback must not be cut");
    assert_eq!(out, allowed, "allowed body must be released unchanged");

    // A real SSE body under a stripped/absent content type on the same
    // stream-marked request: normal streaming governance still applies.
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, None)
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[SSE_ALLOWED_TOOL_BODY.as_bytes()]).await;
    assert!(!terminated, "allowed SSE stream must not be cut");
    assert_eq!(out, SSE_ALLOWED_TOOL_BODY.as_bytes());

    // No stream marker: ordinary non-streaming traffic gets no inspector.
    let plain = create_test_context();
    assert!(
        plugin
            .response_stream_inspector(&plain, 200, Some("application/json"))
            .is_none(),
        "non-stream-marked JSON responses stay on the buffered path"
    );

    // Framed gRPC stays out of scope even for a stream-marked request.
    assert!(
        plugin
            .response_stream_inspector(&ctx, 200, Some("application/grpc+json"))
            .is_none(),
        "framed gRPC must never get an inspector"
    );
}

/// A stream whose shape never resolves before EOF (no colon, line terminator,
/// or control byte) is resolved conservatively at end-of-stream: bytes that
/// are NOT valid UTF-8 can never be classified as SSE/JSON and get Opaque
/// semantics (cut in enforce, released in dry-run) instead of the SSE flush
/// (where they would classify `NoData` and forward). A colon-less printable
/// UTF-8 fragment provably contains no `data:` frame and is still released.
#[tokio::test]
async fn eof_unresolved_non_utf8_stream_gets_opaque_semantics() {
    // High-bit bytes: no colon/terminator/control byte (sniff stays
    // inconclusive), and not valid UTF-8.
    let opaque: &[u8] = b"\x80\x81\x82\x83\xfe\xff";

    let enforce = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = enforce
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[opaque]).await;
    assert!(
        terminated,
        "unresolved non-UTF-8 stream must be cut at EOF in enforce"
    );
    assert!(
        !out.windows(2).any(|w| w == [0x80, 0x81]),
        "held bytes leaked"
    );

    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let ctx = create_test_context();
    let mut inspector = dry_run
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[opaque]).await;
    assert!(!terminated, "dry-run must not cut an unresolved stream");
    assert_eq!(out, opaque, "dry-run must release the bytes unchanged");

    // Colon-less printable UTF-8 with no terminator: provably no `data:`
    // frame inside — released unchanged even in enforce.
    let printable: &[u8] = b"printable fragment with no colon or terminator";
    let ctx = create_test_context();
    let mut inspector = enforce
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[printable]).await;
    assert!(
        !terminated,
        "printable colon-less fragment must be released"
    );
    assert_eq!(out, printable);
}

/// The SSE spec allows `\r`, `\n`, or `\r\n` line terminators. A CR-only
/// stream must parse into events (an LF-only splitter sees one unparsed line
/// and forwards denied deltas) on BOTH the live and buffered paths.
#[tokio::test]
async fn cr_only_sse_denied_call_is_caught_live_and_buffered() {
    let denied_cr = SSE_DENIED_TOOL_BODY.replace('\n', "\r");
    let allowed_cr = SSE_ALLOWED_TOOL_BODY.replace('\n', "\r");

    // Live path: denied call cut, nothing leaked.
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[denied_cr.as_bytes()]).await;
    assert!(terminated, "CR-only denied deltas must cut the stream");
    assert!(
        !String::from_utf8_lossy(&out).contains("kubectl.apply"),
        "denied call leaked"
    );

    // Live path: allowed CR-only stream released byte-for-byte.
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[allowed_cr.as_bytes()]).await;
    assert!(!terminated, "allowed CR-only stream must not be cut");
    assert_eq!(out, allowed_cr.as_bytes());

    // Buffered path (streaming inspection disabled: SSE label buffered).
    let buffered = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        buffered
            .on_response_body(&mut ctx, 200, &mut sse_headers(), denied_cr.as_bytes())
            .await,
        Some(403),
    );
    let mut ctx = create_test_context();
    assert_continue(
        buffered
            .on_response_body(&mut ctx, 200, &mut sse_headers(), allowed_cr.as_bytes())
            .await,
    );
}

/// A `\r\n` (or `\r\n\r\n` event boundary) can straddle a chunk boundary. A
/// chunk ending in `\r` is ambiguous — lone-CR terminator or half of `\r\n` —
/// so the live inspector must hold it until the next chunk disambiguates
/// rather than splitting an event inside one terminator.
#[tokio::test]
async fn crlf_terminator_straddling_chunks_is_not_mis_split() {
    let plugin = make(streaming_config(
        json!({ "report.read": { "action": "allow" } }),
        "deny",
    ));

    // Allowed CRLF stream split right after the FIRST `\r` of the boundary:
    // passes through byte-for-byte.
    let allowed = SSE_ALLOWED_TOOL_BODY.replace("\n\n", "\r\n\r\n");
    let split = allowed.find("\r\n\r\n").expect("boundary") + 1;
    let (first, rest) = allowed.as_bytes().split_at(split);
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(!terminated, "allowed straddled stream must not be cut");
    assert_eq!(out, allowed.as_bytes());

    // Denied CRLF stream split between `\r` and `\n` of the SECOND
    // terminator: still parsed as one event and caught.
    let denied = SSE_DENIED_TOOL_BODY.replace("\n\n", "\r\n\r\n");
    let split = denied.find("\r\n\r\n").expect("boundary") + 3;
    let (first, rest) = denied.as_bytes().split_at(split);
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[first, rest]).await;
    assert!(
        terminated,
        "straddled denied deltas must still cut the stream"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("kubectl.apply"),
        "denied call leaked"
    );
}

/// Wrap `data` in a gzip stream with STORED (uncompressed) deflate blocks so
/// the wire size slightly EXCEEDS the payload — models an incompressible
/// upstream payload whose wire bytes exceed the parse cap while the decoded
/// JSON is within it.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

/// A JSON tool-call response padded with a `padding` field to exactly
/// `target_len` bytes.
fn padded_tool_call_json(name: &str, target_len: usize) -> Vec<u8> {
    let mut body = json!({
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": name, "arguments": "{}" }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "padding": ""
    });
    let overhead = body.to_string().len();
    body["padding"] = Value::String("x".repeat(target_len - overhead));
    let bytes = body.to_string().into_bytes();
    assert_eq!(bytes.len(), target_len, "padding math");
    bytes
}

/// The 4 MiB parse cap must bound the DECODED size for an encoded body, not
/// the compressed wire bytes: an incompressible >4 MiB-wire payload whose
/// decoded JSON is within the cap is decoded and governed normally (allowed
/// forwards, denied rejects), while a decoded-over-cap body still fails
/// closed. The wire cap continues to apply to identity/plaintext bodies.
#[tokio::test]
async fn oversized_wire_encoded_json_within_decoded_cap_is_governed() {
    let cap = 4 * 1024 * 1024;
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));

    // Decoded exactly at the cap; stored-gzip wire is slightly larger.
    let denied = padded_tool_call_json("kubectl.apply", cap);
    let wire = gzip_stored(&denied);
    assert!(wire.len() > cap, "test premise: wire must exceed the cap");
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut gzip_headers(), &wire)
            .await,
        Some(403),
    );

    let allowed = padded_tool_call_json("report.read", cap);
    let wire = gzip_stored(&allowed);
    assert!(wire.len() > cap, "test premise: wire must exceed the cap");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut gzip_headers(), &wire)
            .await,
    );

    // Decoded past the cap: the decoded-size bound still fails closed.
    let too_big = padded_tool_call_json("report.read", cap + 1);
    let wire = gzip_stored(&too_big);
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut gzip_headers(), &wire)
            .await,
        Some(502),
    );
}

/// Framed gRPC / gRPC-Web (`+json` variants included) is out of scope on the
/// buffered response hooks: when a response is buffered for reasons outside
/// this plugin, an oversized framed body must NOT trip the fail-closed size
/// check via its `+json` suffix, and the redaction transform must never
/// rewrite framed wire bytes.
#[tokio::test]
async fn oversized_framed_grpc_buffered_response_is_untouched() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    for ct in ["application/grpc+json", "application/grpc-web+json"] {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), ct.to_string());
        let oversized = vec![0u8; 4 * 1024 * 1024 + 1];
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, &oversized)
                .await,
        );
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers, &oversized)
                .await,
        );
    }

    // Redaction transform: even with the governed-hash marker present, a
    // framed gRPC label is never rewritten. The marker now lives on a
    // non-serialized request field, so establish it the real way — govern a
    // genuine JSON body first (which records the marker) — instead of poking it
    // into metadata.
    let redact = make(json!({
        "default_action": "allow",
        "tools": {
            "deploy": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "s", "regex": "secret" }]
            }
        }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", "{\"k\":\"secret\"}");
    // Govern the body as JSON: records the governed-response marker on the
    // request so the marker gate in the transform is satisfied.
    assert_continue(
        redact
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    // With the marker present, the framed-gRPC gate (which precedes the marker
    // gate) is what declines the rewrite.
    let rewritten = redact
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc+json"),
            &HashMap::new(),
        )
        .await;
    assert!(rewritten.is_none(), "framed gRPC must never be rewritten");
}

// ---------------------------------------------------------------------------
// Round 15 review fixes:
//   1. final-body stream re-detection CLEARS a stale stream marker when a
//      transformer reverts `stream: true` -> `false` (round-14 regression).
//   2. an SSE frame with a MALFORMED (non-array) `delta.tool_calls` fails
//      closed like the buffered non-array case, not forwarded.
//   3. a UTF-8 BOM before a buffered JSON body no longer bypasses governance.
// ---------------------------------------------------------------------------

/// Fix 1: a `request_transformer` that rewrites an initially-`stream: true`
/// request back to `stream: false` on the FINAL backend-visible body must CLEAR
/// the stale `stream_requested` marker `before_proxy` set. Otherwise the
/// response mode stays "streaming", so a plain non-streaming JSON response is
/// misrouted through the SSE inspector (held-in-full, governed as an SSE
/// fallback) instead of the buffered JSON path. After clearing, the SSE
/// inspector no longer attaches to a plain-JSON response and the buffered path
/// governs it — a denied call is still rejected. The round-14 case (transformer
/// ADDS `stream: true`) must still pin streaming.
#[tokio::test]
async fn final_request_body_clears_stale_stream_marker_when_transform_disables_stream() {
    // Both response and streaming inspection enabled so the buffered path
    // governs regardless of the marker; the marker only decides SSE-vs-buffered
    // routing of the response.
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));

    let mut ctx = json_post_ctx();
    // before_proxy sees the ORIGINAL streaming request and marks it.
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "stream": true, "model": "gpt-4o", "messages": [] }).to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.stream_requested")
            .map(String::as_str),
        Some("true"),
        "before_proxy marks the streaming request"
    );
    // With the stale marker, a plain-JSON response would get the SSE inspector.
    assert!(
        plugin
            .response_stream_inspector(&ctx, 200, Some("application/json"))
            .is_some(),
        "test premise: stale marker misroutes plain JSON to the SSE inspector"
    );

    // The transformer rewrote `stream: true` -> `false` on the final body.
    let final_body = json!({ "stream": false, "model": "gpt-4o", "messages": [] }).to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), final_body.as_bytes())
            .await,
    );
    assert_eq!(
        ctx.metadata.get("ai_tool_governor.stream_requested"),
        None,
        "a parsed non-streaming final body must CLEAR the stale stream marker"
    );
    assert_eq!(
        ctx.metadata.get("ai_tool_governor.stream_model"),
        None,
        "the dependent stream model must be cleared too"
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&ctx),
        "cleared marker must no longer force reqwest dispatch"
    );
    // The plain-JSON response now stays on the buffered path (no SSE inspector).
    assert!(
        plugin
            .response_stream_inspector(&ctx, 200, Some("application/json"))
            .is_none(),
        "cleared marker: plain JSON response governed as buffered JSON, not SSE"
    );
    // A denied call in that non-streaming JSON response is still rejected via
    // the buffered path.
    let denied = response_with_tool_call("kubectl.apply", "{}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &denied)
            .await,
        Some(403),
    );
}

/// Fix 1 (round-14 regression guard): a transformer that ADDS `stream: true` on
/// the final body still pins streaming — clearing must be strictly one-way
/// (only a parsed non-streaming body clears).
#[tokio::test]
async fn final_request_body_still_pins_stream_when_transform_adds_stream() {
    let plugin = make(json!({
        "default_action": "deny",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let mut ctx = json_post_ctx();
    assert!(!plugin.forces_reqwest_dispatch(&ctx));
    let body = json!({ "stream": true, "model": "gpt-4o", "messages": [] }).to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
            .await,
    );
    assert!(
        plugin.forces_reqwest_dispatch(&ctx),
        "transform-added stream:true must still pin reqwest dispatch"
    );

    // An UNPARSEABLE final body must NOT clear a marker either (conservative):
    // seed the marker, then feed a non-JSON body.
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "ai_tool_governor.stream_requested".to_string(),
        "true".to_string(),
    );
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), b"not json at all")
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.stream_requested")
            .map(String::as_str),
        Some("true"),
        "an unparseable final body must not clear the conservative stream marker"
    );
}

/// Fix 2: an SSE frame whose `choices[].delta.tool_calls` is present but NOT a
/// JSON array is ungovernable (its entries cannot be accumulated) — the live
/// inspector must fail closed in enforce (cut the stream, no leak) and release
/// unchanged in dry-run, mirroring the buffered non-array case.
#[tokio::test]
async fn streaming_non_array_tool_calls_frame_fails_closed_in_enforce() {
    let plugin = make(streaming_config(json!({}), "deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    // `tool_calls` is an OBJECT, not an array.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":",
        "{\"name\":\"kubectl.apply\"}}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "a malformed non-array tool_calls frame must cut the stream in enforce"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("kubectl.apply"),
        "malformed frame must not be forwarded before the cut: {}",
        String::from_utf8_lossy(&out)
    );
}

/// Fix 2 (dry-run): the same malformed non-array `tool_calls` frame is released
/// unchanged — dry-run never disrupts traffic.
#[tokio::test]
async fn streaming_non_array_tool_calls_frame_released_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":",
        "{\"name\":\"kubectl.apply\"}}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must not cut the stream");
    assert_eq!(
        out, bytes,
        "dry-run must release the malformed frame unchanged"
    );
}

/// Fix 2 (buffered-SSE parity): the buffered-SSE extractor must also treat a
/// non-array `delta.tool_calls` frame as ungovernable — enforce reject,
/// dry-run forward — so the two SSE paths agree with the buffered JSON path.
#[tokio::test]
async fn buffered_sse_non_array_tool_calls_frame_fails_closed() {
    let malformed = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":",
        "{\"name\":\"kubectl.apply\"}}}]}\n\n",
        "data: [DONE]\n\n"
    );
    // Enforce (streaming disabled -> SSE label buffered): reject.
    let enforce = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        enforce
            .on_response_body(&mut ctx, 200, &mut sse_headers(), malformed.as_bytes())
            .await,
        Some(502),
    );
    // Dry-run: forward unchanged.
    let dry = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry.on_response_body(&mut ctx, 200, &mut sse_headers(), malformed.as_bytes())
            .await,
    );
}

/// Fix 3: a UTF-8 BOM before an `application/json` Chat Completions body must
/// not let a denied `choices[].message.tool_calls[]` bypass policy —
/// `serde_json` rejects a BOM-prefixed body, so the un-stripped path forwarded
/// it ungoverned. A denied call is now rejected, an allowed call forwarded, on
/// both `on_response_body` and `on_final_response_body`.
#[tokio::test]
async fn bom_prefixed_json_response_denied_call_is_caught() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));

    let mut denied = b"\xEF\xBB\xBF".to_vec();
    denied.extend_from_slice(&response_with_tool_call("kubectl.apply", "{}"));
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &denied)
            .await,
        Some(403),
    );
    // Final re-check path also strips the BOM.
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &denied)
            .await,
        Some(403),
    );

    // An allowed call with a BOM still forwards on both paths.
    let mut allowed = b"\xEF\xBB\xBF".to_vec();
    allowed.extend_from_slice(&response_with_tool_call("report.read", "{}"));
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &allowed)
            .await,
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &allowed)
            .await,
    );
}

/// Fix 3 (hash consistency): the governed-response hash is recorded over the
/// RAW (BOM-included) bytes on BOTH `on_response_body` and the final re-check,
/// so an unchanged BOM-prefixed body governed once is hash-skipped on the final
/// pass — no duplicate approval webhook.
#[tokio::test]
async fn bom_prefixed_json_governed_hash_skips_final_recheck() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
    }));
    let mut ctx = create_test_context();
    let mut body = b"\xEF\xBB\xBF".to_vec();
    body.extend_from_slice(&response_with_tool_call("deploy", "{\"env\":\"prod\"}"));
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    ); // webhook #1
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
    ); // unchanged raw bytes -> hash match -> skip, no webhook #2
    server.verify().await;
}

// ---------------------------------------------------------------------------
// Round 17 review fixes
// ---------------------------------------------------------------------------

/// P2 (:2326): a streaming-only config (`response_tool_calls: false`,
/// `streaming_response_tool_calls: true`) with a NON-streaming request buffers
/// an SSE body OUTSIDE this plugin. `on_response_body` governs it via the
/// SSE-shape branch regardless of `request_is_streaming`; the final re-check
/// must agree. Previously the `governs_buffered_json` gate ran BEFORE the SSE
/// branch and early-returned, so a later transform that injected/rewrote an SSE
/// `data:` frame with a denied tool call escaped the final re-check. It is now
/// re-governed: enforce rejects, dry-run forwards, and an UNCHANGED SSE body
/// still hash-skips (no duplicate webhook).
#[tokio::test]
async fn final_recheck_governs_externally_buffered_sse_for_streaming_only_config() {
    // Enforce: the raw backend SSE body is allowed (governed by
    // `on_response_body`), then a transform rewrites its frame into a DENIED
    // call. The final re-check must reject instead of early-returning.
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = create_test_context(); // non-streaming request (no stream markers)
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut sse_headers(),
                SSE_ALLOWED_TOOL_BODY.as_bytes(),
            )
            .await,
    );
    // A later `response_transformer` body rule rewrote the SSE frame to a denied
    // tool call (hash changed): the final re-check re-governs and fails closed.
    assert_reject(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &sse_headers(),
                SSE_DENIED_TOOL_BODY.as_bytes(),
            )
            .await,
        Some(403),
    );

    // Dry-run: the same injection is recorded but forwarded, never rejected.
    let dry = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        dry.on_response_body(
            &mut ctx,
            200,
            &mut sse_headers(),
            SSE_ALLOWED_TOOL_BODY.as_bytes(),
        )
        .await,
    );
    assert_continue(
        dry.on_final_response_body(
            &mut ctx,
            200,
            &sse_headers(),
            SSE_DENIED_TOOL_BODY.as_bytes(),
        )
        .await,
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny"),
        "dry-run must record the would-be denial from the final SSE re-check"
    );
}

/// P2 (:2326): an UNCHANGED externally-buffered SSE body — a streaming-only
/// config, non-streaming request, `require_approval` tool — is governed once in
/// `on_response_body` and hash-skipped by the final re-check, so the approval
/// webhook fires exactly once even though the final re-check now runs (it did
/// not before the gate reorder). Guards against a duplicate webhook regression.
#[tokio::test]
async fn final_recheck_unchanged_buffered_sse_skips_second_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let body = concat!(
        "data: {\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"deploy\",\"arguments\":\"{\\\"env\\\":\\\"prod\\\"}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = create_test_context(); // non-streaming request
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await,
    ); // webhook #1 (approved)
    // Identical bytes: the recorded SSE hash matches, so the final re-check
    // hash-skips before re-governing — no webhook #2.
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse_headers(), body.as_bytes())
            .await,
    );
    server.verify().await;
}

/// P3 (:1272): in `dry_run` with request tool-definition inspection AND MCP/A2A
/// request inspection, a request JSON exposing a DISALLOWED `tools[]` definition
/// records `decision=deny`, then execution continues and a later ALLOWED MCP
/// (or A2A) method in the same object must NOT clobber the metadata back to
/// `allow`. The recorded aggregate decision is sticky-deny so dry-run rollout
/// logs do not under-report would-be-rejected requests.
#[tokio::test]
async fn dry_run_request_decision_is_sticky_deny_across_surfaces() {
    // Disallowed tool DEFINITION (default deny) + allowed MCP `tools/call` in
    // one JSON object.
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "safe_mcp_tool": { "action": "allow" } },
        "inspect": {
            "request_tool_definitions": true,
            "mcp_tool_calls": true,
            "response_tool_calls": false
        }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "tools": [
                { "type": "function", "function": { "name": "dangerous_tool" } }
            ],
            "method": "tools/call",
            "params": { "name": "safe_mcp_tool", "arguments": {} }
        })
        .to_string(),
    );
    let mut headers = json_headers();
    // Dry-run never rejects, but the definition deny is recorded first...
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    // ...and the later allowed MCP call must not downgrade it.
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny"),
        "an allowed MCP call must not clobber an earlier definition deny in dry-run"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("dangerous_tool"),
        "the allowed MCP call must not hide the denied definition name"
    );

    // Same guarantee for an allowed A2A method after a denied definition.
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "safe.a2a": { "action": "allow" } },
        "inspect": {
            "request_tool_definitions": true,
            "a2a_methods": true,
            "response_tool_calls": false
        }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "tools": [
                { "type": "function", "function": { "name": "dangerous_tool" } }
            ],
            "method": "safe.a2a",
            "params": {}
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny"),
        "an allowed A2A method must not clobber an earlier definition deny in dry-run"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("dangerous_tool"),
        "the allowed A2A call must not hide the denied definition name"
    );
}

// ---------------------------------------------------------------------------
// Round 19 review fixes
// ---------------------------------------------------------------------------

/// P3 (:1032): definition-only policies never invoke the approval webhook — a
/// bare tool definition has no arguments to approve, so `require_approval` is
/// deliberately treated as a blocked definition. Both an explicit tool action
/// and the default action must therefore be valid without an endpoint when no
/// concrete-call inspection surface is enabled.
#[tokio::test]
async fn definition_only_approval_policies_do_not_require_webhook() {
    let configs = [
        json!({
            "default_action": "allow",
            "tools": { "deploy": { "action": "require_approval" } },
            "inspect": {
                "request_tool_definitions": true,
                "response_tool_calls": false
            }
        }),
        json!({
            "default_action": "require_approval",
            "tools": {},
            "inspect": {
                "request_tool_definitions": true,
                "response_tool_calls": false
            }
        }),
    ];

    for config in configs {
        let plugin = try_make(config).expect("definition-only policy must not need a webhook");
        let mut ctx = json_post_ctx();
        ctx.metadata.insert(
            "request_body".to_string(),
            json!({
                "model": "gpt-4o",
                "tools": [{ "type": "function", "function": { "name": "deploy" } }]
            })
            .to_string(),
        );
        let mut headers = json_headers();
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
    }
}

/// P2 (:2406, round 21 follow-up): an externally-buffered final encoded body
/// remains governed even for a non-streaming request under a streaming-only
/// config. If its encoding is unsupported/corrupt, enforce must fail closed
/// before the later JSON-only request gate even after an SSE body was relabeled;
/// dry-run continues without disrupting traffic.
#[tokio::test]
async fn final_undecodable_encoded_sse_fails_closed_for_streaming_only_config() {
    let opaque = b"\x28\xb5\x2f\xfdopaque-zstd-sse";

    let enforce = make(json!({
        "default_action": "deny",
        "inspect": {
            "response_tool_calls": false,
            "streaming_response_tool_calls": true
        }
    }));
    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": {
            "response_tool_calls": false,
            "streaming_response_tool_calls": true
        }
    }));

    for content_type in ["text/event-stream", "text/plain"] {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), content_type.to_string());
        headers.insert("content-encoding".to_string(), "zstd".to_string());

        let mut ctx = create_test_context(); // deliberately non-streaming request
        assert_reject(
            enforce
                .on_final_response_body(&mut ctx, 200, &headers, opaque)
                .await,
            Some(502),
        );

        let mut ctx = create_test_context();
        assert_continue(
            dry_run
                .on_final_response_body(&mut ctx, 200, &headers, opaque)
                .await,
        );
    }
}

/// One complete SSE event larger than the retained-byte cap must be handled
/// before `classify_event` can copy/parse it. A non-JSON `data:` payload makes
/// the behavioral regression observable: the old classify-first path forwarded
/// it and emptied `carry`, so the post-loop retained-byte check never fired.
#[tokio::test]
async fn complete_oversized_sse_event_is_capped_before_parsing() {
    let mut event = b"data: ".to_vec();
    event.extend(std::iter::repeat_n(b'A', 4 * 1024 * 1024 + 1));
    event.extend_from_slice(b"\n\n");

    let enforce = make(streaming_config(json!({}), "deny"));
    let ctx = create_test_context();
    let mut inspector = enforce
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[event.as_slice()]).await;
    assert!(
        terminated,
        "one over-cap complete event must cut enforce mode"
    );
    assert!(
        out.len() < 1024,
        "oversized event bytes must not be forwarded before termination"
    );

    let dry_run = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": {
            "response_tool_calls": false,
            "streaming_response_tool_calls": true
        }
    }));
    let ctx = create_test_context();
    let mut inspector = dry_run
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[event.as_slice()]).await;
    assert!(!terminated, "dry-run must not disrupt an over-cap event");
    assert_eq!(out, event, "dry-run must forward the event unchanged");
}

// ---------------------------------------------------------------------------
// Round 20 review fixes
// ---------------------------------------------------------------------------

/// P2 (:1462): private body/call dedup ledgers are scoped to one governor
/// instance. A permissive instance that clears a transform-injected call must
/// not let a stricter later instance consume that identity and skip policy.
#[tokio::test]
async fn multiple_governor_instances_do_not_share_final_recheck_ledgers() {
    let permissive = make(json!({
        "default_action": "allow",
        "tools": { "kubectl.apply": { "action": "allow" } }
    }));
    let strict = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } }
    }));
    let original = json!({
        "model": "gpt-4o",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "ok" } }]
    })
    .to_string()
    .into_bytes();
    let injected = response_with_tool_call("kubectl.apply", "{}");
    let mut ctx = create_test_context();

    // Both instances see and clear the original call-free backend body.
    assert_continue(
        permissive
            .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
            .await,
    );
    assert_continue(
        strict
            .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
            .await,
    );

    // A later transform injects a call. The first instance allows and records
    // it, but that record belongs only to the first instance; the strict one
    // must still evaluate and reject it.
    assert_continue(
        permissive
            .on_final_response_body(&mut ctx, 200, &json_headers(), &injected)
            .await,
    );
    assert_reject(
        strict
            .on_final_response_body(&mut ctx, 200, &json_headers(), &injected)
            .await,
        Some(403),
    );
}

// ---------------------------------------------------------------------------
// Round 21 review fixes
// ---------------------------------------------------------------------------

/// P2 (:2107): gateway compression commits `Content-Encoding` in `after_proxy`
/// before body transforms run. The governor therefore still receives plaintext
/// here and must parse a JSON-shaped SSE fallback before attempting to decode
/// bytes that compression has not transformed yet.
#[tokio::test]
async fn pre_transform_gateway_compression_keeps_plaintext_json_inspectable() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "report.read": { "action": "allow" } },
        "inspect": {
            "response_tool_calls": false,
            "streaming_response_tool_calls": true
        }
    }));
    let mut headers = sse_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());

    let mut ctx = create_test_context();
    ctx.metadata.insert(
        "ai_tool_governor.stream_requested".to_string(),
        "true".to_string(),
    );
    ctx.metadata
        .insert("compression:algorithm".to_string(), "gzip".to_string());
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &response_with_tool_call("report.read", "{}"),
            )
            .await,
    );

    let mut ctx = create_test_context();
    ctx.metadata.insert(
        "ai_tool_governor.stream_requested".to_string(),
        "true".to_string(),
    );
    ctx.metadata
        .insert("compression:algorithm".to_string(), "gzip".to_string());
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                &response_with_tool_call("kubectl.apply", "{}"),
            )
            .await,
        Some(403),
    );
}

/// P3 (:1208): later lower-risk inspection cannot downgrade the maximum risk
/// associated with a sticky dry-run denial.
#[tokio::test]
async fn dry_run_metadata_preserves_max_risk_across_governor_instances() {
    let high_risk = make(json!({
        "mode": "dry_run",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny", "risk": "critical" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let low_risk = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "safe.a2a": { "action": "allow", "risk": "low" } },
        "inspect": { "a2a_methods": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "danger", "arguments": { "scope": "denied" } }
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_continue(high_risk.before_proxy(&mut ctx, &mut headers).await);
    let denied_hashes = ctx
        .metadata
        .get("ai_tool_governor.arguments_hashes")
        .cloned()
        .expect("denied call hash");

    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "safe.a2a",
            "params": { "scope": "allowed" }
        })
        .to_string(),
    );
    assert_continue(low_risk.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.risk")
            .map(String::as_str),
        Some("critical")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.policy_ids")
            .map(String::as_str),
        Some("danger"),
        "the later allowed policy must not replace the sticky denial's policy ID"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.arguments_hashes")
            .map(String::as_str),
        Some(denied_hashes.as_str()),
        "the later allowed call must not replace the sticky denial's argument hash"
    );
}

/// P3 (:1419): equal-severity definition denials from separate governor
/// instances merge their names rather than replacing the earlier finding.
#[tokio::test]
async fn dry_run_definition_denials_merge_across_governor_instances() {
    let first = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let second = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let mut headers = json_headers();

    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "tools": [{ "type": "function", "function": { "name": "first_denied" } }] })
            .to_string(),
    );
    assert_continue(first.before_proxy(&mut ctx, &mut headers).await);

    ctx.metadata.insert(
        "request_body".to_string(),
        json!({ "tools": [{ "type": "function", "function": { "name": "second_denied" } }] })
            .to_string(),
    );
    assert_continue(second.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("first_denied,second_denied")
    );
}

/// A definition-only denial that upgrades an earlier allowed concrete call
/// replaces every decision-aligned metadata field rather than retaining hashes
/// or correlation details from the weaker call.
#[tokio::test]
async fn definition_denial_clears_lower_rank_concrete_call_metadata() {
    let earlier_call = make(json!({
        "mode": "dry_run",
        "default_action": "allow",
        "tools": { "safe": { "action": "allow", "risk": "critical" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let definition_guard = make(json!({
        "mode": "dry_run",
        "default_action": "allow",
        "tools": { "blocked_definition": { "action": "deny", "risk": "high" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    let mut headers = json_headers();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "safe", "arguments": { "scope": "earlier" } }
        })
        .to_string(),
    );
    assert_continue(earlier_call.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        ctx.metadata
            .contains_key("ai_tool_governor.arguments_hashes")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.risk")
            .map(String::as_str),
        Some("critical")
    );
    // Seed the other decision-aligned shapes an approval/redaction surface can
    // add; the stronger definition denial must clear all of them consistently.
    ctx.metadata.insert(
        "ai_tool_governor.approval_id".to_string(),
        "stale-approval".to_string(),
    );
    ctx.metadata.insert(
        "ai_tool_governor.redacted_tools".to_string(),
        "stale-redaction".to_string(),
    );

    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "tools": [{
                "type": "function",
                "function": { "name": "blocked_definition" }
            }]
        })
        .to_string(),
    );
    assert_continue(definition_guard.before_proxy(&mut ctx, &mut headers).await);

    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("blocked_definition")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.risk")
            .map(String::as_str),
        Some("high"),
        "the stronger definition decision replaces the earlier call risk"
    );
    for key in [
        "ai_tool_governor.policy_ids",
        "ai_tool_governor.approval_id",
        "ai_tool_governor.arguments_hashes",
        "ai_tool_governor.redacted_tools",
    ] {
        assert!(!ctx.metadata.contains_key(key), "stale metadata: {key}");
    }
}

// ---------------------------------------------------------------------------
// Round 22 review fixes
// ---------------------------------------------------------------------------

/// P2 (:3974): a JSON-RPC `tools/call` with no checkable `params.name` is a
/// malformed governed call, not an absent call. Enforce fails closed for both
/// direct and batch envelopes; dry-run remains non-disruptive.
#[tokio::test]
async fn malformed_mcp_tool_call_names_fail_closed_in_enforce() {
    let enforce = make(mcp_config("enforce"));
    let malformed = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {}
        }),
        json!([{
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": 42, "arguments": {} }
        }]),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "", "arguments": {} }
        }),
    ];

    for body in &malformed {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let mut headers = json_headers();
        assert_reject(
            enforce.before_proxy(&mut ctx, &mut headers).await,
            Some(502),
        );
    }

    let dry_run = make(mcp_config("dry_run"));
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body".to_string(), malformed[0].to_string());
    let mut headers = json_headers();
    assert_continue(dry_run.before_proxy(&mut ctx, &mut headers).await);
}

/// P2 (:1999): JSON shape, not only a trusted Content-Type or an earlier hash,
/// keeps an oversized relabeled final request in fail-closed scope.
#[tokio::test]
async fn oversized_relabeled_json_request_fails_closed() {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "kubectl.apply", "arguments": {} },
        "padding": "x".repeat(4 * 1024 * 1024)
    })
    .to_string();
    assert!(body.len() > 4 * 1024 * 1024);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    let enforce = make(mcp_config("enforce"));
    let mut ctx = json_post_ctx();
    assert_reject(
        enforce
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(502),
    );

    let dry_run = make(mcp_config("dry_run"));
    let mut ctx = json_post_ctx();
    assert_continue(
        dry_run
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
}

// ---------------------------------------------------------------------------
// Round 23 review fixes
// ---------------------------------------------------------------------------

/// P2 (:3980): empty names are not matchable because configuration rejects
/// empty policy keys. Buffered modern and legacy calls therefore fail closed
/// as ungovernable even under a default-allow denylist.
#[tokio::test]
async fn empty_buffered_tool_call_names_fail_closed() {
    let plugin = make(json!({
        "default_action": "allow",
        "tools": { "blocked": { "action": "deny" } }
    }));
    let bodies = [
        response_with_tool_call("", "{}"),
        json!({
            "choices": [{
                "message": { "function_call": { "name": "", "arguments": "{}" } }
            }]
        })
        .to_string()
        .into_bytes(),
    ];

    for body in &bodies {
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), body)
                .await,
            Some(502),
        );
    }
}

/// P1 (:1835): match the MCP/A2A gateways' JSON-RPC media-type handling so a
/// denied call cannot bypass `before_proxy` via `application/json-rpc` or an
/// absent Content-Type.
#[tokio::test]
async fn json_rpc_media_types_are_governed_for_mcp_and_a2a() {
    let cases = [
        (
            make(mcp_config("enforce")),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "kubectl.apply", "arguments": {} }
            }),
        ),
        (
            make(json!({
                "default_action": "allow",
                "tools": { "danger.a2a": { "action": "deny" } },
                "inspect": { "a2a_methods": true, "response_tool_calls": false }
            })),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "danger.a2a",
                "params": {}
            }),
        ),
    ];

    for (plugin, body) in cases {
        for (content_type, method) in [
            (Some("application/json-rpc; charset=utf-8"), "post"),
            (None, "PoSt"),
        ] {
            let mut ctx = create_test_context();
            ctx.method = method.to_string();
            ctx.headers.remove("content-type");
            if let Some(content_type) = content_type {
                ctx.headers
                    .insert("content-type".to_string(), content_type.to_string());
            }
            ctx.metadata
                .insert("request_body".to_string(), body.to_string());
            assert!(plugin.should_buffer_request_body(&ctx));

            let mut headers = ctx.headers.clone();
            assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(403));
        }

        let mut final_ctx = create_test_context();
        final_ctx.method = "pOsT".to_string();
        let final_headers = HashMap::new();
        let final_body = body.to_string();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut final_ctx,
                    &final_headers,
                    final_body.as_bytes(),
                )
                .await,
            Some(403),
        );
    }
}

/// Missing Content-Type is only a tentative JSON-RPC buffering signal. Once
/// the body is available, unrelated no-type form/binary POSTs remain out of
/// scope instead of failing closed as malformed JSON.
#[tokio::test]
async fn absent_content_type_non_json_posts_are_out_of_scope() {
    let plugin = make(mcp_config("enforce"));
    let mut ctx = create_test_context();
    ctx.method = "post".to_string();
    ctx.headers.remove("content-type");
    ctx.metadata.insert(
        "request_body".to_string(),
        "file=not-json&mode=upload".to_string(),
    );
    ctx.metadata
        .insert("request_body_size_bytes".to_string(), "25".to_string());

    // The pre-body hook must buffer to classify absent-type traffic.
    assert!(plugin.should_buffer_request_body(&ctx));
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let mut final_ctx = create_test_context();
    final_ctx.method = "PoSt".to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut final_ctx, &headers, b"\x00\x01binary upload")
            .await,
    );
}

// ---------------------------------------------------------------------------
// Audit residuals: #2258, #2260, GHSA-5j2p / GHSA-pcv8 / GHSA-6h6w
// ---------------------------------------------------------------------------

/// `redact_args` rewrite must invalidate origin representation validators so
/// clients never validate against pre-redaction bytes (#2258).
#[tokio::test]
async fn redact_args_transform_invalidates_stale_response_validators() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let validators = [
        "etag",
        "ETag",
        "last-modified",
        "content-digest",
        "repr-digest",
        "RePr-DiGeSt",
        "digest",
        "content-md5",
        "x-amz-checksum-sha256",
    ];
    let mut original_headers = HashMap::from([
        ("cache-control".to_string(), "private".to_string()),
        ("content-length".to_string(), "999".to_string()),
    ]);
    for validator in validators {
        original_headers.insert(validator.to_string(), "upstream-value".to_string());
    }

    let clean = response_with_tool_call("filesystem.write", r#"{"path":"/ok"}"#);
    let clean_headers = original_headers.clone();
    let mut clean_ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut clean_ctx, 200, &mut json_headers(), &clean)
            .await,
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut clean_ctx,
                &clean,
                Some("application/json"),
                &clean_headers,
            )
            .await
            .is_none()
    );
    assert_eq!(clean_headers, original_headers);

    let secret_body = response_with_tool_call(
        "filesystem.write",
        r#"{"token":"sk-secret123","path":"/tmp/a"}"#,
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &secret_body)
            .await,
    );
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &secret_body,
            Some("application/json"),
            &original_headers,
        )
        .await
        .expect("redact_args must rewrite the body");
    assert!(
        !String::from_utf8_lossy(&rewritten).contains("sk-secret123"),
        "secret must be redacted from the rewritten body"
    );

    let mut rewritten_headers = original_headers.clone();
    plugin.on_response_body_transformed(&mut ctx, &mut rewritten_headers);
    for validator in validators {
        assert!(
            rewritten_headers
                .keys()
                .all(|key| !key.eq_ignore_ascii_case(validator)),
            "mixed-case {validator} survived a redact_args rewrite"
        );
    }
    assert_eq!(
        rewritten_headers.get("cache-control").map(String::as_str),
        Some("private")
    );
}

/// MCP omitted `params.arguments` normalizes to `{}` for schema evaluation
/// (#2260). Provider response omissions keep distinct semantics.
#[tokio::test]
async fn mcp_omitted_arguments_normalize_to_empty_object_for_schema() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": {
            "github.ping_tool": {
                "action": "allow",
                "json_schema": {
                    "type": "object",
                    "additionalProperties": false
                }
            }
        },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 29,
            "method": "tools/call",
            "params": { "name": "github.ping_tool" }
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // Explicit {} is equivalent.
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": { "name": "github.ping_tool", "arguments": {} }
        })
        .to_string(),
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // Required properties still fail after normalization to {}.
    let required = make(json!({
        "default_action": "deny",
        "tools": {
            "github.ping_tool": {
                "action": "allow",
                "json_schema": {
                    "type": "object",
                    "required": ["repo"],
                    "additionalProperties": false,
                    "properties": { "repo": { "type": "string" } }
                }
            }
        },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": { "name": "github.ping_tool" }
        })
        .to_string(),
    );
    assert_reject(
        required.before_proxy(&mut ctx, &mut headers).await,
        Some(403),
    );

    // Provider response shapes must NOT coerce a missing function.arguments
    // into {} — an allowlisted tool with a required object schema still fails
    // when the response omits arguments entirely.
    let response_plugin = make(json!({
        "default_action": "deny",
        "tools": {
            "github.ping_tool": {
                "action": "allow",
                "json_schema": {
                    "type": "object",
                    "additionalProperties": false
                }
            }
        }
    }));
    let body = serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": "github.ping_tool" }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();
    let mut ctx = create_test_context();
    assert_reject(
        response_plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
}

#[test]
fn rejects_zero_width_redaction_regex_and_oversized_placeholder() {
    // Use `.err().expect(...)` (not `Result::expect_err`) so these negative
    // construction checks do not require `AiToolGovernor: Debug`.
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "any", "regex": ".*" }]
            }
        }
    }))
    .err()
    .expect("zero-width regex must be rejected");
    assert!(
        err.contains("must not match the empty string"),
        "unexpected error: {err}"
    );

    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "any", "regex": "a*" }]
            }
        }
    }))
    .err()
    .expect("a* is zero-width");
    assert!(err.contains("must not match the empty string"));

    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "allow",
                "blocked_arg_patterns": [{ "name": "any", "regex": ".*?" }]
            }
        }
    }))
    .err()
    .expect("zero-width deny patterns are also rejected");
    assert!(err.contains("must not match the empty string"));

    let long = "X".repeat(257);
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "sk-[a-z0-9]+" }]
            }
        },
        "response": { "redaction_placeholder": long }
    }))
    .err()
    .expect("placeholder length must be bounded");
    assert!(err.contains("redaction_placeholder"));

    // OpenAPI maxLength counts Unicode characters; runtime counts UTF-8 bytes.
    let multibyte_placeholder = "é".repeat(129); // 258 bytes, 129 chars
    assert_eq!(multibyte_placeholder.chars().count(), 129);
    assert!(multibyte_placeholder.len() > 256);
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "sk-[a-z0-9]+" }]
            }
        },
        "response": { "redaction_placeholder": multibyte_placeholder }
    }))
    .err()
    .expect("multibyte placeholder over 256 UTF-8 bytes must be rejected");
    assert!(err.contains("redaction_placeholder") && err.contains("UTF-8 bytes"));

    assert!(
        try_make(json!({
            "tools": {
                "search": {
                    "action": "redact_args",
                    "blocked_arg_patterns": [{ "name": "X".repeat(256), "regex": "tok" }]
                }
            }
        }))
        .is_ok(),
        "256 ASCII-byte pattern names are admitted"
    );
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "X".repeat(257), "regex": "tok" }]
            }
        }
    }))
    .err()
    .expect("257 ASCII-byte pattern names must be rejected");
    assert!(err.contains("blocked_arg_patterns") && err.contains("name"));

    let multibyte_name = "é".repeat(129); // 258 bytes, 129 chars
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": multibyte_name, "regex": "tok" }]
            }
        }
    }))
    .err()
    .expect("multibyte pattern names over 256 UTF-8 bytes must be rejected");
    assert!(err.contains("blocked_arg_patterns") && err.contains("UTF-8 bytes"));

    let too_many: Vec<Value> = (0..33)
        .map(|i| json!({ "name": format!("p{i}"), "regex": format!("token{i}") }))
        .collect();
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": too_many
            }
        }
    }))
    .err()
    .expect("pattern count must be bounded");
    assert!(err.contains("at most 32"));
}

#[tokio::test]
async fn contextual_zero_length_redaction_match_fails_closed() {
    // A word boundary does not match empty input, but it does yield empty spans
    // beside words. Runtime construction must reject the span before appending
    // any placeholder bytes rather than amplifying the response.
    let plugin = make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "boundary", "regex": "\\b" }]
            }
        }
    }));
    let body = response_with_tool_call("search", r#"{"query":"secret"}"#);
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

#[test]
fn rejects_oversized_approval_timeout() {
    let err = try_make(json!({
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": {
            "endpoint_url": "https://approval.example/decide",
            "timeout_ms": 30001
        }
    }))
    .err()
    .expect("timeout_ms must be capped");
    assert!(err.contains("timeout_ms"));
}

/// More than 64 concrete calls in one batch fail closed before approval fan-out.
#[tokio::test]
async fn governable_call_limit_fails_closed_before_approvals() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(0)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "default_action": "require_approval",
        "tools": {},
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 0,
            "timeout_ms": 500
        }
    }));

    let tool_calls: Vec<Value> = (0..65)
        .map(|i| {
            json!({
                "id": format!("call_{i}"),
                "type": "function",
                "function": {
                    "name": "deploy",
                    "arguments": format!(r#"{{"n":{i}}}"#)
                }
            })
        })
        .collect();
    let body = serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

/// After an enforce-mode approval denial, remaining unique calls must not each
/// wait out another webhook timeout (GHSA-pcv8). Approvals resolve with bounded
/// concurrency, so the first wave (`max_concurrent_approvals`) is already in
/// flight when the denial arrives; no further webhook call is started.
#[tokio::test]
async fn approval_stops_fanout_after_enforce_block() {
    let wave = AiToolGovernor::max_concurrent_approvals();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "decision": "deny" }))
                .set_delay(std::time::Duration::from_millis(50)),
        )
        .expect(wave as u64)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "default_action": "require_approval",
        "tools": {},
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 0,
            "timeout_ms": 1500
        }
    }));

    let tool_calls: Vec<Value> = (0..wave + 4)
        .map(|i| {
            json!({
                "id": format!("call_{i}"),
                "type": "function",
                "function": {
                    "name": "deploy",
                    "arguments": format!(r#"{{"n":{i}}}"#)
                }
            })
        })
        .collect();
    let body = serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
    server.verify().await;
}

/// Unique approvals share one cumulative 30s batch budget
/// (GHSA-pcv8-f48c-mppw). Later webhook calls must not dispatch after the
/// budget is exhausted. The test-only approval clock advances by the
/// production ceiling on the first webhook response so hosted CI never sleeps
/// 30 seconds; public config / OpenAPI stay unchanged. The first concurrent
/// wave started inside the budget; every call started after it is refused
/// without a webhook dispatch.
#[tokio::test]
async fn approval_batch_deadline_stops_later_webhook_fanout() {
    let wave = AiToolGovernor::max_concurrent_approvals();
    let server = MockServer::start().await;
    let plugin = std::sync::Arc::new(make(json!({
        "default_action": "require_approval",
        "tools": {},
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 0,
            "timeout_ms": 5000
        }
    })));
    assert_eq!(
        AiToolGovernor::max_approval_batch_deadline(),
        std::time::Duration::from_secs(30),
        "production approval batch ceiling must remain exactly 30s"
    );

    let clock = std::sync::Arc::clone(&plugin);
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(move |_req: &wiremock::Request| {
            // Simulate the first unique approval consuming the whole batch
            // budget. Subsequent unique calls must fail closed without another
            // webhook dispatch.
            clock.advance_approval_clock_for_tests(AiToolGovernor::max_approval_batch_deadline());
            ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" }))
        })
        .expect(wave as u64)
        .mount(&server)
        .await;

    let tool_calls: Vec<Value> = (0..wave + 3)
        .map(|i| {
            json!({
                "id": format!("call_{i}"),
                "type": "function",
                "function": {
                    "name": "deploy",
                    "arguments": format!(r#"{{"n":{i}}}"#)
                }
            })
        })
        .collect();
    let body = serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();

    let mut ctx = create_test_context();
    match plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502, "deadline exhaustion is fail-closed");
            assert!(
                body.contains("approval batch deadline exceeded"),
                "unexpected reject body: {body}"
            );
            assert!(
                body.contains("approval_denied"),
                "unexpected reject body: {body}"
            );
        }
        other => panic!("expected reject after batch deadline, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("approval_denied")
    );
    server.verify().await;
}

/// Duplicate streamed indexes with distinct ids must fail closed instead of
/// merging a denied call into an allowed synthetic name (GHSA-6h6w).
#[tokio::test]
async fn duplicate_stream_index_with_conflicting_ids_fails_closed() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    // One held frame carries two same-index entries with distinct ids/names.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"c_safe\",\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}},",
        "{\"index\":0,\"id\":\"c_danger\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "ambiguous streamed identity must fail closed");
    assert!(
        !String::from_utf8_lossy(&out).contains("danger"),
        "denied call must not be released"
    );

    // Buffered SSE path shares the accumulator and must fail closed too.
    let buffered = make(json!({
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } }
    }));
    let mut ctx = create_test_context();
    assert_reject(
        buffered
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await,
        Some(502),
    );
}

/// Conflicting ids across split frames for the same slot are ungovernable.
#[tokio::test]
async fn stream_id_change_within_slot_fails_closed() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    let chunks: &[&[u8]] = &[
        br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"safe","arguments":""}}]}}]}"#,
        b"\n\n",
        br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c2","function":{"name":"danger","arguments":"{}"}}]}}]}"#,
        b"\n\n",
        br#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        b"\n\n",
        b"data: [DONE]\n\n",
    ];
    let (out, terminated) = drive_stream(&mut inspector, chunks).await;
    assert!(terminated, "id change within a slot must fail closed");
    assert!(!String::from_utf8_lossy(&out).contains("danger"));
}

/// Introducing an id only after an untagged fragment is ambiguous: the first
/// bytes may belong to an independently addressed call rather than a
/// continuation. Both live and buffered-SSE paths must fail closed, while an
/// omitted id after a stable initial id remains a valid continuation.
#[tokio::test]
async fn stream_late_id_introduction_fails_closed_but_missing_continuation_id_is_valid() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();
    let ambiguous = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"function\":{\"name\":\"safe\",\"arguments\":\"\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"late-id\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[ambiguous.as_bytes()]).await;
    assert!(terminated, "late id introduction must fail closed");
    assert!(!String::from_utf8_lossy(&out).contains("danger"));

    let buffered = make(json!({
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } }
    }));
    let mut buffered_ctx = create_test_context();
    assert_reject(
        buffered
            .on_response_body(
                &mut buffered_ctx,
                200,
                &mut sse_headers(),
                ambiguous.as_bytes(),
            )
            .await,
        Some(502),
    );

    let valid_chunks: &[&[u8]] = &[
        br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"stable-id","function":{"name":"safe","arguments":"{"}}]}}]}"#,
        b"\n\n",
        br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]}}]}"#,
        b"\n\n",
        br#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        b"\n\n",
        b"data: [DONE]\n\n",
    ];
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (_out, terminated) = drive_stream(&mut inspector, valid_chunks).await;
    assert!(
        !terminated,
        "missing id on a continuation after a stable id must remain valid"
    );
}

#[tokio::test]
async fn duplicate_choice_index_and_malformed_call_id_fail_closed() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();

    let duplicate_choice = concat!(
        "data: {\"choices\":[",
        "{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"same\",\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}}]}},",
        "{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"same\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}",
        "]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[duplicate_choice.as_bytes()]).await;
    assert!(terminated, "duplicate choice identity must fail closed");
    assert!(!String::from_utf8_lossy(&out).contains("danger"));

    let malformed_id = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":42,\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}",
        "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[malformed_id.as_bytes()]).await;
    assert!(terminated, "non-string call id must fail closed");
    assert!(!String::from_utf8_lossy(&out).contains("danger"));
}

/// JSON `null` for `tool_calls[].id` is omission (like a missing field), while
/// empty-string and non-string ids remain malformed. Live stream and buffered
/// SSE must agree.
#[tokio::test]
async fn stream_null_call_id_is_omission_but_empty_string_fails_closed() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" } }),
        "allow",
    ));
    let ctx = create_test_context();

    let null_id = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":null,\"function\":{\"name\":\"safe\",\"arguments\":\"{\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"function\":{\"arguments\":\"}\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (_out, terminated) = drive_stream(&mut inspector, &[null_id.as_bytes()]).await;
    assert!(
        !terminated,
        "null call id must be treated as omitted continuation, not malformed"
    );

    let buffered = make(json!({
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } }
    }));
    let mut buffered_ctx = create_test_context();
    assert_continue(
        buffered
            .on_response_body(
                &mut buffered_ctx,
                200,
                &mut sse_headers(),
                null_id.as_bytes(),
            )
            .await,
    );

    let empty_id = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}",
        "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[empty_id.as_bytes()]).await;
    assert!(terminated, "empty-string call id must fail closed");
    assert!(!String::from_utf8_lossy(&out).contains("danger"));

    let mut buffered_ctx = create_test_context();
    assert_reject(
        buffered
            .on_response_body(
                &mut buffered_ctx,
                200,
                &mut sse_headers(),
                empty_id.as_bytes(),
            )
            .await,
        Some(502),
    );
}

/// Dry-run still evaluates ambiguous stream identity without cutting traffic
/// when mode is dry_run — but the held bytes of an enforce cut must not leak.
#[tokio::test]
async fn duplicate_stream_index_dry_run_releases_without_cut() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
        "{\"index\":0,\"id\":\"c_safe\",\"function\":{\"name\":\"safe\",\"arguments\":\"{}\"}},",
        "{\"index\":0,\"id\":\"c_danger\",\"function\":{\"name\":\"danger\",\"arguments\":\"{}\"}}",
        "]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (_out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "dry-run must not cut on ungovernable identity");
}

// ---------------------------------------------------------------------------
// Coverage residuals: amplification fail-closed + admission edge cases
// (hosted Coverage run 29753983615: 142/172 = 82.56% < 84.98%)
// ---------------------------------------------------------------------------

/// Long placeholder × many matches must fail closed in enforce before the
/// redaction transform can emit an amplified body.
fn amplifying_redact_config(mode: &str) -> Value {
    json!({
        "mode": mode,
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "a", "regex": "a" }]
            }
        },
        "response": { "redaction_placeholder": "X".repeat(256) }
    })
}

fn amplifying_argument_blob() -> String {
    // 17_000 × 256-byte placeholder exceeds MAX_PARSE_BYTES (4 MiB).
    "a".repeat(17_000)
}

/// A deterministic amplification failure anywhere in an enforce-mode batch
/// must suppress all approval fan-out, including require_approval calls that
/// appear earlier in the response array.
#[tokio::test]
async fn redaction_amplification_block_skips_earlier_approval_webhook() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
        .expect(0)
        .mount(&server)
        .await;

    let plugin = make(json!({
        "tools": {
            "deploy": { "action": "require_approval" },
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "a", "regex": "a" }]
            }
        },
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 0
        },
        "response": { "redaction_placeholder": "X".repeat(256) }
    }));
    let body = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "tool_calls": [
                    {
                        "id": "approval-first",
                        "type": "function",
                        "function": { "name": "deploy", "arguments": "{}" }
                    },
                    {
                        "id": "amplification-second",
                        "type": "function",
                        "function": {
                            "name": "search",
                            "arguments": amplifying_argument_blob()
                        }
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .expect("serialize response");
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
    server.verify().await;
}

fn response_with_function_call(name: &str, arguments: &str) -> Vec<u8> {
    json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": Value::Null,
                "function_call": { "name": name, "arguments": arguments }
            },
            "finish_reason": "function_call"
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 }
    })
    .to_string()
    .into_bytes()
}

#[tokio::test]
async fn redact_args_amplification_fails_closed_in_enforce() {
    let plugin = make(amplifying_redact_config("enforce"));
    let body = response_with_tool_call("search", &amplifying_argument_blob());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
}

/// Amplifying redaction must clear the governed-response hash so the final
/// re-check cannot hash-skip an unredacted secret.
#[tokio::test]
async fn redact_args_amplification_clears_hash_on_transform() {
    let plugin = make(amplifying_redact_config("enforce"));
    let body = response_with_tool_call("search", &amplifying_argument_blob());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none(),
        "amplifying redact must decline the rewrite"
    );

    // Hash cleared: the final re-check cannot hash-skip the raw body and fails
    // closed because redaction is no longer available on that lifecycle hook.
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
        Some(502),
    );
}

/// Context-bearing response transform screens ambiguity through the shared
/// per-request memo (exact BOM-stripped bytes), clears skip ledgers, and lets
/// the final re-check fail closed — the same recovery as amplification failure.
#[tokio::test]
async fn transform_response_ambiguous_body_clears_hash_via_memo_screen() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "token" }]
            }
        }
    }));
    let clean = response_with_tool_call("filesystem.write", "{\"data\":\"my token here\"}");
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &clean)
            .await,
    );

    // Large enough for the digest-keyed memo path; leading BOM is stripped
    // before the screen (same bytes-as-key semantics as other context sites).
    let padding = "x".repeat(8192);
    let ambiguous = format!(
        "\u{feff}{{\"pad\":\"{padding}\",\"choices\":[{{\"message\":{{\"tool_calls\":[\
{{\"id\":\"c1\",\"type\":\"function\",\"function\":{{\
\"name\":\"filesystem.write\",\"name\":\"other\",\"arguments\":\"{{}}\"}}}}]}}}}]}}"
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                ambiguous.as_bytes(),
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none(),
        "ambiguous transform body must decline rewrite"
    );

    // Skip ledgers cleared: final re-check must not hash-skip the ambiguous
    // client-visible bytes. A second screen of the same BOM-stripped payload on
    // this context reuses the memo entry rather than inheriting a stale pass.
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), ambiguous.as_bytes())
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn aggregate_redacted_arguments_cannot_exceed_response_limit() {
    let plugin = make(amplifying_redact_config("enforce"));
    // Each call expands to ~2.3 MiB and therefore passes the per-call preflight;
    // their aggregate must still be rejected before both strings are retained.
    let arguments = "a".repeat(9_000);
    let body = serde_json::to_vec(&json!({
        "id": "chatcmpl-aggregate",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "search", "arguments": arguments.clone()}},
                    {"id": "call_2", "type": "function", "function": {"name": "search", "arguments": arguments}}
                ]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none(),
        "aggregate redaction past 4 MiB must not be emitted"
    );
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn serialized_redaction_overhead_cannot_exceed_response_limit() {
    let plugin = make(amplifying_redact_config("enforce"));
    // 16,384 replacements produce exactly 4 MiB of argument text. JSON framing
    // necessarily exceeds the cap, so the bounded serializer must fail closed
    // without allocating the complete oversized representation.
    let body = response_with_tool_call("search", &"a".repeat(16_384));
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none(),
        "serialized body past 4 MiB must not be emitted"
    );
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
            .await,
        Some(502),
    );
}

/// Legacy `function_call` redaction must rewrite arguments in place (not only
/// modern `tool_calls[]`).
#[tokio::test]
async fn buffered_legacy_function_call_redact_args_rewrites() {
    let plugin = make(json!({
        "tools": {
            "filesystem.write": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let body = response_with_function_call(
        "filesystem.write",
        r#"{"token":"sk-legacysecret99","path":"/tmp"}"#,
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_headers(),
        )
        .await
        .expect("legacy function_call redact must rewrite");
    let text = String::from_utf8(rewritten).unwrap();
    assert!(!text.contains("sk-legacysecret99"), "secret leaked: {text}");
    assert!(text.contains("[REDACTED_TOOL_ARG:secret]"), "{text}");
}

/// Amplifying redaction on a legacy `function_call` also fails closed.
#[tokio::test]
async fn buffered_legacy_function_call_redact_amplification_fails_closed() {
    let plugin = make(amplifying_redact_config("enforce"));
    let body = response_with_function_call("search", &amplifying_argument_blob());
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );
    // Transform after a reject still hits AmplificationFailed and clears the
    // governed hash recorded before the deny.
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none()
    );
}

/// Pattern names used in `{name}` expansion are admission-capped at 256 UTF-8
/// bytes so a hostile config cannot stage multi-MiB substitutions.
#[test]
fn blocked_arg_pattern_name_admission_rejects_oversized_names() {
    let err = try_make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "N".repeat(4 * 1024 * 1024 + 1), "regex": "tok" }]
            }
        },
        "response": { "redaction_placeholder": "{name}" }
    }))
    .err()
    .expect("multi-MiB pattern names must fail at admission");
    assert!(
        err.contains("blocked_arg_patterns") && err.contains("UTF-8 bytes"),
        "unexpected admission error: {err}"
    );
}

#[test]
fn rejects_non_positive_approval_timeout() {
    for timeout_ms in [json!(0), json!(-1), json!("fast"), json!(1.5)] {
        let result = try_make(json!({
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": {
                "endpoint_url": "https://approval.example/decide",
                "timeout_ms": timeout_ms.clone()
            }
        }));
        let err = match result {
            Ok(_) => panic!("non-positive timeout_ms must be rejected"),
            Err(err) => err,
        };
        assert!(
            err.contains("timeout_ms") && err.contains("positive"),
            "unexpected error for {timeout_ms}: {err}"
        );
    }
}

/// Transform no-ops for shapes that are not redactable in place, without
/// clearing a previously recorded governed hash.
#[tokio::test]
async fn redact_transform_leaves_non_redactable_shapes_unchanged() {
    let plugin = make(json!({
        "tools": {
            "search": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "sk-[A-Za-z0-9]+" }]
            },
            "other": { "action": "allow" }
        }
    }));
    // Record a governed hash via an allowlisted sibling call.
    let seed = response_with_tool_call("other", r#"{"ok":true}"#);
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &seed)
            .await,
    );

    let probes: &[Value] = &[
        // No choices array.
        json!({ "id": "x" }),
        // Function object present but name missing.
        json!({
            "choices": [{
                "message": {
                    "tool_calls": [{ "function": { "arguments": "{}" } }]
                }
            }]
        }),
        // Name not in the redact_args tool set.
        json!({
            "choices": [{
                "message": {
                    "tool_calls": [{
                        "function": { "name": "other", "arguments": r#"{"token":"sk-abc"}"# }
                    }]
                }
            }]
        }),
        // redact_args tool but arguments omitted.
        json!({
            "choices": [{
                "message": {
                    "tool_calls": [{ "function": { "name": "search" } }]
                }
            }]
        }),
    ];
    for probe in probes {
        let body = serde_json::to_vec(probe).unwrap();
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &body,
                    Some("application/json"),
                    &json_headers(),
                )
                .await
                .is_none(),
            "probe should be a no-op: {probe}"
        );
    }
}

// ---------------------------------------------------------------------------
// GHSA-c78j-5w9p-cpq6 — duplicate JSON object member names
//
// `serde_json` collapses duplicate members to the LAST value; many parsers keep
// the FIRST. This plugin governs the collapsed view and forwards the ORIGINAL
// bytes, so a duplicated tool name or argument member lets a first-key-wins
// consumer execute something policy never saw. Governed JSON is therefore
// screened for duplicate members on every surface, and ambiguity joins the
// uninspectable class: fail closed in enforce, observe in dry-run.
// ---------------------------------------------------------------------------

const AMBIGUITY_METADATA_KEY: &str = "ai_tool_governor.decision";
const AMBIGUITY_REASON_KEY: &str = "ai_tool_governor.uninspectable_reason";
const AMBIGUITY_REASON_VALUE: &str = "ambiguous_json";

/// Positive dry-run ambiguity contract: forward unchanged, record
/// `decision=dry_run` + fixed `uninspectable_reason`, never claim deny.
fn assert_dry_run_ambiguity_observation(ctx: &RequestContext) {
    assert_eq!(
        ctx.metadata.get(AMBIGUITY_METADATA_KEY).map(String::as_str),
        Some("dry_run"),
        "dry-run ambiguity must record decision=dry_run, got {:?}",
        ctx.metadata.get(AMBIGUITY_METADATA_KEY)
    );
    assert_eq!(
        ctx.metadata.get(AMBIGUITY_REASON_KEY).map(String::as_str),
        Some(AMBIGUITY_REASON_VALUE),
        "dry-run ambiguity must record the fixed reason, got {:?}",
        ctx.metadata.get(AMBIGUITY_REASON_KEY)
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.mode")
            .map(String::as_str),
        Some("dry_run")
    );
}

/// A raw JSON-RPC `tools/call` body whose `params` carries an earlier `danger`
/// name and a later `safe` one. Built as raw text because `serde_json::json!`
/// cannot express a duplicated member.
const MCP_DUPLICATE_TOOL_NAME: &str = concat!(
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"#,
    r#"{"name":"danger","name":"safe","arguments":{}}}"#
);

fn mcp_governor(mode: &str) -> AiToolGovernor {
    make(json!({
        "mode": mode,
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" }, "safe": { "action": "allow" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }))
}

/// Advisory reproduction 3: the governor evaluates `safe` and would forward the
/// original bytes, which a first-key-wins consumer reads as `danger`.
#[tokio::test]
async fn mcp_duplicate_tool_name_fails_closed_in_enforce() {
    // The differential is real: serde only ever sees the safe name.
    let parsed: Value = serde_json::from_str(MCP_DUPLICATE_TOOL_NAME).expect("valid JSON");
    assert_eq!(parsed["params"]["name"], "safe");

    let plugin = mcp_governor("enforce");
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        MCP_DUPLICATE_TOOL_NAME.to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

/// Dry-run observes without disrupting traffic and without claiming
/// enforcement.
#[tokio::test]
async fn mcp_duplicate_tool_name_is_observed_in_dry_run() {
    let plugin = mcp_governor("dry_run");
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        MCP_DUPLICATE_TOOL_NAME.to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_governor_metadata_contains(&ctx, "danger");
    assert_no_governor_metadata_contains(&ctx, "safe");
}

/// The rejection detail is a fixed reason that never echoes the governed body.
#[tokio::test]
async fn mcp_duplicate_rejection_detail_echoes_no_body_bytes() {
    let plugin = mcp_governor("enforce");
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"method":"tools/call","params":{"name":"danger","name":"safe","secret":"SHIBBOLETH"}}"#
            .to_string(),
    );
    let mut headers = json_headers();
    let body = match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject { body, .. } => body,
        other => panic!("expected Reject, got {other:?}"),
    };
    assert!(
        body.contains("duplicate JSON object member names"),
        "detail should name the cause: {body}"
    );
    assert!(
        !body.contains("SHIBBOLETH"),
        "detail leaked body bytes: {body}"
    );
    // The plugin's own metadata must not echo the body either. `request_body`
    // is the proxy's own buffered copy, not something this plugin wrote.
    for (key, value) in &ctx.metadata {
        if key == "request_body" {
            continue;
        }
        assert!(
            !value.contains("SHIBBOLETH"),
            "metadata key {key:?} leaked body bytes: {value:?}"
        );
    }
}

/// A duplicate ANYWHERE in the governed request document is caught, including
/// inside nested `arguments` objects and JSON-RPC batch array entries.
#[tokio::test]
async fn duplicate_members_nested_in_request_are_rejected() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } },
        "inspect": { "mcp_tool_calls": true, "response_tool_calls": false }
    }));
    for body in [
        r#"{"method":"tools/call","params":{"name":"safe","arguments":{"cmd":"rm","cmd":"ls"}}}"#,
        r#"[{"method":"tools/call","params":{"name":"safe","arguments":{}}},{"method":"tools/call","params":{"name":"danger","name":"safe","arguments":{}}}]"#,
        r#"{"method":"tools/call","params":{"name":"safe","arguments":{"a":[[{"k":1,"k":2}]]}}}"#,
    ] {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let mut headers = json_headers();
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
    }
}

/// Unambiguous governed requests still flow — including a document that reuses
/// the same member name in sibling objects.
#[tokio::test]
async fn unambiguous_governed_requests_still_flow() {
    let plugin = mcp_governor("enforce");
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"method":"tools/call","params":{"name":"safe","arguments":{"items":[{"k":1},{"k":2}]}}}"#
            .to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

/// The FINAL backend-visible request body is screened too, so a request
/// transform cannot re-introduce ambiguity after `before_proxy` cleared it.
#[tokio::test]
async fn duplicate_members_in_final_request_body_fail_closed() {
    let plugin = mcp_governor("enforce");
    let mut ctx = json_post_ctx();
    let result = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &json_headers(),
            MCP_DUPLICATE_TOOL_NAME.as_bytes(),
        )
        .await;
    assert_reject(result, Some(502));
}

/// A member name in another letter case makes a governed request ambiguous too,
/// because some servers accept it.
#[tokio::test]
async fn member_names_in_another_letter_case_fail_closed() {
    let a2a = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } },
        "inspect": {
            "a2a_methods": true, "mcp_tool_calls": false, "response_tool_calls": false
        }
    }));
    let definitions = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let mcp = mcp_governor("enforce");
    for (plugin, body) in [
        (
            &mcp,
            r#"{"method":"tools/call","params":{"name":"safe","Name":"danger"}}"#,
        ),
        (
            &mcp,
            r#"{"Method":"tools/call","params":{"name":"danger"}}"#,
        ),
        (
            &mcp,
            r#"[{"method":"tools/call","Params":{"name":"danger"}}]"#,
        ),
        (&a2a, r#"{"method":"run","Method":"danger","params":{}}"#),
        (
            &definitions,
            r#"{"messages":[],"Tools":[{"type":"function","function":{"name":"danger"}}]}"#,
        ),
        (
            &definitions,
            r#"{"messages":[],"tools":[{"type":"function","function":{"Name":"danger"}}]}"#,
        ),
    ] {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let mut headers = json_headers();
        let refused = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(&refused, PluginResult::Reject { body, .. }
                if body.contains("another letter case") && !body.contains("danger")),
            "{body}: {refused:?}"
        );
        assert_reject(refused, Some(502));

        let mut ctx = json_post_ctx();
        let refused = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        assert_reject(refused, Some(502));
    }

    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"Method":"tools/call","params":{"name":"danger"}}"#.to_string(),
    );
    let mut headers = json_headers();
    assert_continue(
        mcp_governor("dry_run")
            .before_proxy(&mut ctx, &mut headers)
            .await,
    );
    assert_dry_run_ambiguity_observation(&ctx);
}

/// A JSON-RPC method that the plugin does not govern, the names of a tool's own
/// arguments, and those of its schema decide nothing.
#[tokio::test]
async fn ungoverned_member_names_keep_their_letter_case() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } },
        "inspect": {
            "mcp_tool_calls": true,
            "request_tool_definitions": true,
            "response_tool_calls": false
        }
    }));
    for body in [
        r#"{"method":"tools/list","Id":1}"#,
        r#"{"method":"tools/call","params":{"name":"safe","arguments":{"Name":"danger"}}}"#,
        r#"{"messages":[],"tools":[{"type":"function","function":{"name":"safe","parameters":{"properties":{"Name":{"type":"string"}}}}}]}"#,
    ] {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let mut headers = json_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{body}: {result:?}"
        );
    }
}

/// A tool call whose `arguments` arrive as a JSON STRING is a second document
/// the enclosing screen cannot see into. An ambiguous one makes the call
/// ungovernable rather than being evaluated on a last-wins collapse.
#[tokio::test]
async fn ambiguous_tool_argument_string_makes_a_request_call_ungovernable() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "run": { "action": "allow", "required_args": ["cmd"] } },
        "inspect": { "a2a_methods": true, "mcp_tool_calls": false, "response_tool_calls": false }
    }));
    let mut ctx = json_post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "run",
            "params": r#"{"cmd":"rm -rf /","cmd":"ls"}"#
        })
        .to_string(),
    );
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

/// A response body whose objects carry duplicate members cannot be governed:
/// the CLIENT is the first-key-wins parser here.
#[tokio::test]
async fn duplicate_members_in_buffered_response_fail_closed() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" } }
    }));
    let body = concat!(
        r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
        r#""tool_calls":[{"id":"c1","type":"function","function":"#,
        r#"{"name":"danger","name":"safe","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
            .await,
        Some(502),
    );
}

/// The duplicate-key verdict cannot depend on `serde_json::Value` accepting the
/// entire body. A valid document can exceed serde's recursive materialization
/// limit while remaining acceptable to a downstream parser; extra nesting must
/// not turn a root duplicate tool name into an unparseable-response bypass.
#[tokio::test]
async fn duplicate_response_stays_fail_closed_past_serde_value_depth_limit() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" }, "safe": { "action": "allow" } }
    }));
    let depth = 200usize;
    let mut body = String::from(concat!(
        r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
        r#""tool_calls":[{"id":"c1","type":"function","function":"#,
        r#"{"name":"danger","name":"safe","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"padding":"#
    ));
    for _ in 0..depth {
        body.push('[');
    }
    for _ in 0..depth {
        body.push(']');
    }
    body.push('}');

    assert!(
        serde_json::from_str::<Value>(&body).is_err(),
        "fixture must exceed serde_json::Value's recursive depth limit"
    );
    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
            .await,
        Some(502),
    );
}

/// Dry-run forwards the same body untouched.
#[tokio::test]
async fn duplicate_members_in_buffered_response_are_forwarded_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "danger": { "action": "deny" } }
    }));
    let body = concat!(
        r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
        r#""tool_calls":[{"id":"c1","type":"function","function":"#,
        r#"{"name":"danger","name":"safe","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
    );
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
            .await,
    );
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
    assert_no_metadata_contains(&ctx, "safe");
}

/// A response tool call whose `arguments` STRING is ambiguous joins the
/// ungovernable class, exactly like a missing `function.name`.
#[tokio::test]
async fn ambiguous_response_tool_argument_string_fails_closed() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "deploy": { "action": "allow", "required_args": ["env"] } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("deploy", r#"{"env":"prod","env":"dev"}"#);
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(502),
    );

    // The unambiguous equivalent still passes.
    let mut clean_ctx = create_test_context();
    let clean = response_with_tool_call("deploy", r#"{"env":"prod"}"#);
    assert_continue(
        plugin
            .on_response_body(&mut clean_ctx, 200, &mut json_headers(), &clean)
            .await,
    );
}

const SSE_DUPLICATE_MEMBER_FRAMES: &str = concat!(
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
    "\"function\":{\"name\":\"danger\",\"name\":\"get_weather\",\"arguments\":\"{}\"}}]}}]}\n\n",
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
    "data: [DONE]\n\n"
);

/// A LIVE SSE `data:` payload with duplicate members cuts the stream in enforce
/// mode, and no held frame reaches the client.
#[tokio::test]
async fn live_sse_duplicate_member_frame_cuts_the_stream_in_enforce() {
    let plugin = make(streaming_config(
        json!({ "get_weather": { "action": "allow" }, "danger": { "action": "deny" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let bytes = SSE_DUPLICATE_MEMBER_FRAMES.as_bytes();
    let (first, second) = bytes.split_at(bytes.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;

    assert!(
        terminated,
        "an ambiguous SSE data payload must cut the stream in enforce mode"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("danger"),
        "the ambiguous frame must not be released: {text}"
    );
    assert!(
        !text.contains("get_weather"),
        "held tool-call bytes must not be released: {text}"
    );
}

/// Dry-run releases the same stream unchanged.
#[tokio::test]
async fn live_sse_duplicate_member_frame_is_released_in_dry_run() {
    let mut config = streaming_config(
        json!({ "get_weather": { "action": "allow" }, "danger": { "action": "deny" } }),
        "deny",
    );
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = SSE_DUPLICATE_MEMBER_FRAMES.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must not disrupt the stream");
    assert_eq!(out, bytes, "dry-run must forward the body unchanged");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
    assert_no_metadata_contains(&ctx, "get_weather");
}

/// The BUFFERED SSE path mirrors the live inspector: the same body delivered
/// buffered is equally ungovernable.
#[tokio::test]
async fn buffered_sse_duplicate_member_frame_fails_closed() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" }, "danger": { "action": "deny" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                SSE_DUPLICATE_MEMBER_FRAMES.as_bytes(),
            )
            .await,
        Some(502),
    );
}

/// A JSON-shaped body under an SSE label AND a `Content-Encoding` takes the
/// decode-then-govern branch of `on_response_body`. The DECODED bytes must be
/// screened for duplicate members before they are governed (and before their
/// hash is staged for the terminal re-check): otherwise the plugin evaluates
/// the `serde_json` last-wins view, forwards bytes a first-key-wins client
/// reads as the denied call, and the terminal hook hash-skips them.
#[tokio::test]
async fn encoded_sse_labeled_json_with_duplicate_members_fails_closed() {
    let plugin = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "danger": { "action": "deny" }, "safe": { "action": "allow" } }
    }));
    // The differential is real: serde only ever sees the ALLOWED name.
    let parsed: Value = serde_json::from_str(ENCODED_SSE_AMBIGUOUS_JSON).expect("valid JSON");
    assert_eq!(
        parsed["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
        "safe"
    );

    let mut ctx = create_test_context();
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut encoded_sse_headers(),
                &gzip(ENCODED_SSE_AMBIGUOUS_JSON.as_bytes()),
            )
            .await,
        Some(502),
    );

    // Control: the same branch still governs normally — the unambiguous
    // equivalent with the allowed call is forwarded, so the rejection above is
    // the duplicate-member screen and not a blanket refusal of this route.
    let clean = ENCODED_SSE_AMBIGUOUS_JSON.replace(r#""name":"danger","#, "");
    let mut clean_ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(
                &mut clean_ctx,
                200,
                &mut encoded_sse_headers(),
                &gzip(clean.as_bytes()),
            )
            .await,
    );
}

/// Dry-run parity on the same encoded, SSE-labeled, JSON-shaped branch: observe
/// without disrupting the response.
#[tokio::test]
async fn encoded_sse_labeled_json_with_duplicate_members_forwards_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "danger": { "action": "deny" }, "safe": { "action": "allow" } }
    }));
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut encoded_sse_headers(),
                &gzip(ENCODED_SSE_AMBIGUOUS_JSON.as_bytes()),
            )
            .await,
    );
    assert_dry_run_ambiguity_observation(&ctx);
}

/// Chat Completions JSON carrying a duplicated `function.name`, mislabeled
/// `text/event-stream` and compressed.
const ENCODED_SSE_AMBIGUOUS_JSON: &str = concat!(
    r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
    r#""tool_calls":[{"id":"c1","type":"function","function":"#,
    r#"{"name":"danger","name":"safe","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
);

fn encoded_sse_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    headers
}

/// Streaming argument deltas reassemble into an ambiguous arguments document:
/// the accumulated string is screened, so the batch is ungovernable and the
/// stream is cut before the held frames are released.
#[tokio::test]
async fn streaming_reassembled_ambiguous_arguments_cut_the_stream() {
    let plugin = make(streaming_config(
        json!({ "run": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"run\",\"arguments\":\"{\\\"cmd\\\":\\\"rm\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"function\":{\"arguments\":\"\\\",\\\"cmd\\\":\\\"ls\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(
        terminated,
        "reassembled ambiguous arguments must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("rm"),
        "held ambiguous argument bytes leaked: {text}"
    );
}

/// A JSON-shaped body delivered under an SSE label is held in full and governed
/// at end-of-stream; ambiguity there also cuts the stream rather than releasing
/// the held bytes.
#[tokio::test]
async fn json_shaped_stream_with_duplicate_members_cuts_the_stream() {
    let plugin = make(streaming_config(
        json!({ "danger": { "action": "deny" }, "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = concat!(
        r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
        r#""tool_calls":[{"id":"c1","type":"function","function":"#,
        r#"{"name":"danger","name":"get_weather","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
    );
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "an ambiguous JSON-shaped stream must cut the stream in enforce mode"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("danger"),
        "held JSON body must not be released"
    );
}

/// Two governor instances inspecting the SAME body in the same phase both fail
/// closed. The shared per-request screen memo is a cache, never a decision: it
/// must not let a second plugin inherit a pass.
#[tokio::test]
async fn shared_screen_memo_does_not_let_a_second_plugin_inherit_a_pass() {
    let first = mcp_governor("enforce");
    let second = mcp_governor("enforce");

    // A body large enough to engage the digest-keyed memo path.
    let padding = "x".repeat(8192);
    let clean = format!(
        r#"{{"pad":"{padding}","method":"tools/call","params":{{"name":"safe","arguments":{{}}}}}}"#
    );
    let ambiguous = format!(
        r#"{{"pad":"{padding}","method":"tools/call","params":{{"name":"danger","name":"safe","arguments":{{}}}}}}"#
    );

    // First: a clean body passes both plugins and seeds the memo.
    let mut ctx = json_post_ctx();
    let headers = json_headers();
    assert_continue(
        first
            .on_final_request_body_with_context(&mut ctx, &headers, clean.as_bytes())
            .await,
    );
    assert_continue(
        second
            .on_final_request_body_with_context(&mut ctx, &headers, clean.as_bytes())
            .await,
    );

    // Then a rewritten (ambiguous) body on the SAME context: the memo is keyed
    // on the body digest, so neither plugin inherits the earlier pass.
    let mut ctx = json_post_ctx();
    assert_reject(
        first
            .on_final_request_body_with_context(&mut ctx, &headers, ambiguous.as_bytes())
            .await,
        Some(502),
    );
    let mut ctx = json_post_ctx();
    assert_continue(
        first
            .on_final_request_body_with_context(&mut ctx, &headers, clean.as_bytes())
            .await,
    );
    assert_reject(
        second
            .on_final_request_body_with_context(&mut ctx, &headers, ambiguous.as_bytes())
            .await,
        Some(502),
    );
}

/// Malformed governed JSON keeps its existing handling and never panics; the
/// screen must not reclassify parse failures as ambiguity.
#[tokio::test]
async fn malformed_governed_bodies_do_not_panic() {
    let plugin = mcp_governor("enforce");
    for body in [
        "{",
        "{\"method\":}",
        "{\"method\":\"tools/call\"} trailing",
        "\u{feff}{\"method\":\"tools/call\",\"params\":{\"name\":\"safe\"}}",
    ] {
        let mut ctx = json_post_ctx();
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let mut headers = json_headers();
        // Enforce mode fails closed on ANY uninspectable governed body, so the
        // assertion here is only that it is a controlled rejection.
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
    }
}

/// The screen is non-recursive: a pathologically deep governed body is refused
/// on a budget rather than overflowing the stack.
#[tokio::test]
async fn pathologically_deep_governed_body_is_refused_without_stack_overflow() {
    let plugin = mcp_governor("enforce");
    let depth = 50_000usize;
    let mut body = String::with_capacity(depth * 2 + 64);
    body.push_str(r#"{"method":"tools/call","params":{"name":"safe","arguments":"#);
    for _ in 0..depth {
        body.push('[');
    }
    for _ in 0..depth {
        body.push(']');
    }
    body.push_str("}}");
    let mut ctx = json_post_ctx();
    ctx.metadata.insert("request_body".to_string(), body);
    let mut headers = json_headers();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(502));
}

/// Final backend-visible request ambiguity: dry-run forwards and records the
/// fixed observation; enforce still rejects.
#[tokio::test]
async fn final_request_duplicate_members_are_observed_in_dry_run() {
    let enforce = mcp_governor("enforce");
    let mut enforce_ctx = json_post_ctx();
    assert_reject(
        enforce
            .on_final_request_body_with_context(
                &mut enforce_ctx,
                &json_headers(),
                MCP_DUPLICATE_TOOL_NAME.as_bytes(),
            )
            .await,
        Some(502),
    );

    let plugin = mcp_governor("dry_run");
    let mut ctx = json_post_ctx();
    let body = MCP_DUPLICATE_TOOL_NAME.as_bytes();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body)
            .await,
    );
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
}

/// Trailing-event Ambiguous arm: an incomplete final `data:` event with
/// duplicate members is classified only at `on_end`. Dry-run forwards it and
/// records the observation; enforce cuts.
#[tokio::test]
async fn trailing_sse_duplicate_member_frame_is_observed_in_dry_run() {
    // Complete stop event, then an ambiguous payload left in the carry (no
    // trailing blank line) so classification happens in `on_end`.
    let trailing = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"danger\",\"name\":\"safe\",\"arguments\":\"{}\"}}]}}]}"
    );

    let enforce = make(streaming_config(
        json!({ "safe": { "action": "allow" }, "danger": { "action": "deny" } }),
        "deny",
    ));
    let enforce_ctx = create_test_context();
    let mut enforce_inspector = enforce
        .response_stream_inspector(&enforce_ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (enforce_out, enforce_terminated) =
        drive_stream(&mut enforce_inspector, &[trailing.as_bytes()]).await;
    assert!(
        enforce_terminated,
        "trailing ambiguous event must cut the stream in enforce"
    );
    assert!(
        !String::from_utf8_lossy(&enforce_out).contains("danger"),
        "enforce must not release the ambiguous trailing frame"
    );

    let mut config = streaming_config(
        json!({ "safe": { "action": "allow" }, "danger": { "action": "deny" } }),
        "deny",
    );
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = trailing.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must not cut on trailing ambiguity");
    assert_eq!(out, bytes, "dry-run must forward trailing bytes unchanged");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
}

/// Fully-held JSON-shaped stream with duplicate members: dry-run forwards
/// byte-for-byte and records the fixed observation; enforce cuts.
#[tokio::test]
async fn json_shaped_stream_duplicate_members_are_observed_in_dry_run() {
    let body = concat!(
        r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
        r#""tool_calls":[{"id":"c1","type":"function","function":"#,
        r#"{"name":"danger","name":"get_weather","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#
    );

    let enforce = make(streaming_config(
        json!({ "danger": { "action": "deny" }, "get_weather": { "action": "allow" } }),
        "deny",
    ));
    let enforce_ctx = create_test_context();
    let mut enforce_inspector = enforce
        .response_stream_inspector(&enforce_ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (enforce_out, enforce_terminated) =
        drive_stream(&mut enforce_inspector, &[body.as_bytes()]).await;
    assert!(enforce_terminated);
    assert!(!String::from_utf8_lossy(&enforce_out).contains("danger"));

    let mut config = streaming_config(
        json!({ "danger": { "action": "deny" }, "get_weather": { "action": "allow" } }),
        "deny",
    );
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(
        !terminated,
        "dry-run must not cut a JSON-shaped ambiguous body"
    );
    assert_eq!(out, bytes, "dry-run must forward the held JSON unchanged");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
}

/// String-form tool argument ambiguity on the request path: dry-run forwards
/// and records the observation; enforce rejects.
#[tokio::test]
async fn ambiguous_tool_argument_string_is_observed_in_dry_run() {
    let config = json!({
        "mode": "dry_run",
        "default_action": "allow",
        "tools": { "run": { "action": "allow", "required_args": ["cmd"] } },
        "inspect": { "a2a_methods": true, "mcp_tool_calls": false, "response_tool_calls": false }
    });
    let plugin = make(config);
    let mut ctx = json_post_ctx();
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "run",
        "params": r#"{"cmd":"rm -rf /","cmd":"ls"}"#
    })
    .to_string();
    ctx.metadata
        .insert("request_body".to_string(), body.clone());
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_governor_metadata_contains(&ctx, "rm -rf");
    assert_no_governor_metadata_contains(&ctx, "SHIBBOLETH");

    let enforce = make(json!({
        "mode": "enforce",
        "default_action": "allow",
        "tools": { "run": { "action": "allow", "required_args": ["cmd"] } },
        "inspect": { "a2a_methods": true, "mcp_tool_calls": false, "response_tool_calls": false }
    }));
    let mut enforce_ctx = json_post_ctx();
    enforce_ctx
        .metadata
        .insert("request_body".to_string(), body);
    let mut enforce_headers = json_headers();
    assert_reject(
        enforce
            .before_proxy(&mut enforce_ctx, &mut enforce_headers)
            .await,
        Some(502),
    );
}

/// Streaming reassembled argument string with duplicate members: dry-run
/// releases held frames and records the observation; enforce cuts.
#[tokio::test]
async fn streaming_reassembled_ambiguous_arguments_are_observed_in_dry_run() {
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"run\",\"arguments\":\"{\\\"cmd\\\":\\\"rm\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"function\":{\"arguments\":\"\\\",\\\"cmd\\\":\\\"ls\\\"}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );

    let enforce = make(streaming_config(
        json!({ "run": { "action": "allow" } }),
        "deny",
    ));
    let enforce_ctx = create_test_context();
    let mut enforce_inspector = enforce
        .response_stream_inspector(&enforce_ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (enforce_out, enforce_terminated) =
        drive_stream(&mut enforce_inspector, &[body.as_bytes()]).await;
    assert!(enforce_terminated);
    assert!(!String::from_utf8_lossy(&enforce_out).contains("rm"));

    let mut config = streaming_config(json!({ "run": { "action": "allow" } }), "deny");
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(
        !terminated,
        "dry-run must release reassembled ambiguous args"
    );
    assert_eq!(out, bytes, "dry-run must forward held frames unchanged");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "rm");
    assert_no_metadata_contains(&ctx, "ls");
}

/// Multiple mid-stream ambiguous frames must not grow metadata cardinality.
#[tokio::test]
async fn multiple_sse_ambiguous_frames_keep_fixed_observation_cardinality() {
    let frames = concat!(
        "data: {\"a\":1,\"a\":2}\n\n",
        "data: {\"b\":1,\"b\":2}\n\n",
        "data: {\"c\":1,\"c\":2}\n\n",
        "data: [DONE]\n\n"
    );
    let mut config = streaming_config(json!({}), "deny");
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = frames.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated);
    assert_eq!(out, bytes);
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
    let reason = ctx
        .metadata
        .get(AMBIGUITY_REASON_KEY)
        .expect("reason present");
    assert_eq!(reason, AMBIGUITY_REASON_VALUE);
    assert!(
        !reason.contains(','),
        "repeated ambiguous frames must not grow reason cardinality: {reason}"
    );
}

/// Buffered SSE duplicate-member frame: dry-run forwards and records the
/// fixed observation (parity with the live inspector).
#[tokio::test]
async fn buffered_sse_duplicate_member_frame_is_observed_in_dry_run() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" }, "danger": { "action": "deny" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut headers,
                SSE_DUPLICATE_MEMBER_FRAMES.as_bytes(),
            )
            .await,
    );
    assert_dry_run_ambiguity_observation(&ctx);
    assert_no_metadata_contains(&ctx, "danger");
}

// ---------------------------------------------------------------------------
// Provider tool-call shapes (issue #4165)
//
// Before this coverage the governor read only the OpenAI wire format, so every
// non-OpenAI-shaped tool call and tool definition extracted to zero calls,
// reported `ungovernable == false`, and was forwarded with `decision: allow`
// even under `mode: enforce` + `default_action: deny`.
// ---------------------------------------------------------------------------

/// `default_action: deny` with one allow-listed tool, buffered responses only.
fn provider_config() -> Value {
    json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true }
    })
}

/// Drive one buffered provider response body through the governor.
async fn govern_buffered(plugin: &AiToolGovernor, body: Value) -> (PluginResult, RequestContext) {
    let mut ctx = create_test_context();
    let bytes = body.to_string().into_bytes();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &bytes)
        .await;
    (result, ctx)
}

/// Anthropic Messages: `content[]` blocks of `type: "tool_use"`.
fn anthropic_response(name: &str) -> Value {
    json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4",
        "content": [
            { "type": "text", "text": "on it" },
            { "type": "tool_use", "id": "toolu_1", "name": name, "input": { "city": "NYC" } }
        ],
        "stop_reason": "tool_use"
    })
}

#[tokio::test]
async fn anthropic_buffered_tool_use_is_denied_in_enforce() {
    let plugin = make(provider_config());
    let (result, ctx) = govern_buffered(&plugin, anthropic_response("kubectl.apply")).await;
    assert_reject(result, Some(403));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("deny")
    );
}

#[tokio::test]
async fn anthropic_buffered_tool_use_is_allowed_when_permitted() {
    let plugin = make(provider_config());
    let (result, ctx) = govern_buffered(&plugin, anthropic_response("get_weather")).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow")
    );
}

/// The block types Anthropic gives the call of a tool that it runs itself: a
/// server tool, and a tool of a connected MCP server.
const PROVIDER_RUN_TOOL_USE_TYPES: [&str; 2] = ["server_tool_use", "mcp_tool_use"];

/// An Anthropic answer that used one provider-run tool. The call, its result and
/// the text written from it arrive together, and `usage` counts the use.
fn provider_run_tool_response(block_type: &str, name: &str) -> Value {
    json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4",
        "content": [
            { "type": "text", "text": "Let me look that up." },
            { "type": block_type, "id": "srvtoolu_1", "name": name, "input": { "query": "weather NYC" } },
            {
                "type": "web_search_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": [{ "type": "web_search_result", "title": "Weather", "url": "https://example.com" }]
            },
            { "type": "text", "text": "It is sunny." }
        ],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 10,
            "output_tokens": 5,
            "server_tool_use": { "web_search_requests": 1 }
        }
    })
}

#[tokio::test]
async fn anthropic_buffered_provider_run_tools_follow_the_policy() {
    for block_type in PROVIDER_RUN_TOOL_USE_TYPES {
        let body = provider_run_tool_response(block_type, "web_search");
        for (action, decision) in [("deny", "deny"), ("allow", "allow")] {
            let plugin = make(json!({ "tools": { "web_search": { "action": action } } }));
            let (result, ctx) = govern_buffered(&plugin, body.clone()).await;
            if action == "deny" {
                assert_reject(result, Some(403));
            } else {
                assert_continue(result);
            }
            assert_eq!(
                ctx.metadata
                    .get("ai_tool_governor.decision")
                    .map(String::as_str),
                Some(decision),
                "{block_type}"
            );
            assert_eq!(
                ctx.metadata
                    .get("ai_tool_governor.tool_names")
                    .map(String::as_str),
                Some("web_search"),
                "{block_type}"
            );
        }
        // No key names the tool, so `default_action: deny` applies.
        let (result, _ctx) = govern_buffered(&make(provider_config()), body).await;
        assert_reject(result, Some(403));
    }
}

/// `usage.server_tool_use` counts uses. It is no call, readable or not.
#[tokio::test]
async fn anthropic_server_tool_usage_counter_is_not_a_tool_call() {
    let plugin = make(provider_config());
    let body = json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "text", "text": "It is sunny." }],
        "stop_reason": "end_turn",
        "usage": { "output_tokens": 5, "server_tool_use": { "web_search_requests": 1 } }
    });
    let (result, ctx) = govern_buffered(&plugin, body).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("ai_tool_governor.uninspectable_reason"),
        None
    );
}

/// A block of a provider-run tool in a place no extractor reads is an unreadable
/// tool-call shape, like a `tool_use` block there.
#[tokio::test]
async fn provider_run_tool_block_in_an_unknown_place_is_unreadable() {
    let plugin = make(provider_config());
    for block_type in PROVIDER_RUN_TOOL_USE_TYPES {
        let body = json!({
            "result": { "blocks": [{ "type": block_type, "name": "get_weather", "input": {} }] }
        });
        let (result, ctx) = govern_buffered(&plugin, body).await;
        assert_reject(result, Some(502));
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.uninspectable_reason")
                .map(String::as_str),
            Some("unrecognized_tool_call_shape"),
            "{block_type}"
        );
    }
}

/// Google Gemini: `candidates[].content.parts[].functionCall`.
fn gemini_response(name: &str) -> Value {
    json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{ "functionCall": { "name": name, "args": { "city": "NYC" } } }]
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": { "promptTokenCount": 3, "candidatesTokenCount": 4 }
    })
}

#[tokio::test]
async fn gemini_buffered_function_call_is_denied_in_enforce() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, gemini_response("kubectl.apply")).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn gemini_buffered_function_call_is_allowed_when_permitted() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, gemini_response("get_weather")).await;
    assert_continue(result);
}

/// Cohere v2 `/v2/chat`: `message.tool_calls[].function`.
fn cohere_response(name: &str) -> Value {
    json!({
        "id": "c1",
        "finish_reason": "TOOL_CALL",
        "message": {
            "role": "assistant",
            "tool_calls": [{
                "id": "tc_1",
                "type": "function",
                "function": { "name": name, "arguments": "{\"city\":\"NYC\"}" }
            }]
        }
    })
}

#[tokio::test]
async fn cohere_buffered_tool_call_is_denied_in_enforce() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, cohere_response("kubectl.apply")).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn cohere_buffered_tool_call_is_allowed_when_permitted() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, cohere_response("get_weather")).await;
    assert_continue(result);
}

/// Amazon Bedrock Converse: `output.message.content[].toolUse`.
fn bedrock_response(name: &str) -> Value {
    json!({
        "output": {
            "message": {
                "role": "assistant",
                "content": [{
                    "toolUse": { "toolUseId": "tu_1", "name": name, "input": { "city": "NYC" } }
                }]
            }
        },
        "stopReason": "tool_use",
        "usage": { "inputTokens": 3, "outputTokens": 4 }
    })
}

#[tokio::test]
async fn bedrock_buffered_tool_use_is_denied_in_enforce() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, bedrock_response("kubectl.apply")).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn bedrock_buffered_tool_use_is_allowed_when_permitted() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, bedrock_response("get_weather")).await;
    assert_continue(result);
}

/// OpenAI Responses API: `output[]` items of `type: "function_call"`.
fn openai_responses_body(name: &str) -> Value {
    json!({
        "id": "resp_1",
        "object": "response",
        "model": "gpt-5",
        "output": [{
            "type": "function_call",
            "call_id": "call_1",
            "name": name,
            "arguments": "{\"city\":\"NYC\"}"
        }]
    })
}

/// Every buffered provider shape accepted by extraction must also be rewritten
/// by `redact_args`; otherwise the unchanged governed-body hash skips the final
/// fail-closed check and exposes the original argument.
#[tokio::test]
async fn buffered_provider_tool_calls_redact_arguments_in_place() {
    let plugin = make(json!({
        "tools": {
            "get_weather": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": "sk-[A-Za-z0-9]+" }]
            }
        }
    }));
    let secret = "sk-PROVIDERSECRET123";
    let bodies = [
        json!({
            "type": "message", "role": "assistant",
            "content": [{ "type": "tool_use", "name": "get_weather", "input": { "token": secret } }]
        }),
        json!({
            "type": "message", "role": "assistant",
            "content": [{ "type": "server_tool_use", "name": "get_weather", "input": { "token": secret } }]
        }),
        // No envelope: the block type alone claims the body.
        json!({
            "content": [{ "type": "mcp_tool_use", "name": "get_weather", "input": { "token": secret } }]
        }),
        json!({
            "type": "message", "role": "assistant",
            "content": [{
                "tool_use": { "name": "get_weather", "input": { "token": secret } }
            }]
        }),
        json!({
            "output": { "message": { "content": [{
                "toolUse": { "name": "get_weather", "input": { "token": secret } }
            }] } }
        }),
        json!({
            "output": { "message": { "content": [{
                "type": "toolUse", "name": "get_weather", "input": { "token": secret }
            }] } }
        }),
        json!({
            "candidates": [{ "content": { "parts": [{
                "functionCall": { "name": "get_weather", "args": { "token": secret } }
            }] } }]
        }),
        json!({
            "message": { "role": "assistant", "tool_calls": [{
                "function": { "name": "get_weather", "arguments": format!(r#"{{"token":"{secret}"}}"#) }
            }] }
        }),
        json!({
            "output": [{
                "type": "function_call", "name": "get_weather",
                "arguments": format!(r#"{{"token":"{secret}"}}"#)
            }]
        }),
        json!({
            "output": [{
                "type": "custom_tool_call", "name": "get_weather",
                "input": format!("weather --token {secret}")
            }]
        }),
    ];

    for body in bodies {
        let original = body.to_string().into_bytes();
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
                .await,
        );
        let rewritten = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect(
                "walker miss would leave RedactTransform::Unchanged and hash-skip the raw body",
            );
        let rewritten_text = String::from_utf8(rewritten.clone()).unwrap();
        assert!(
            !rewritten_text.contains(secret),
            "secret leaked: {rewritten_text}"
        );
        assert!(rewritten_text.contains("[REDACTED_TOOL_ARG:token]"));
        // Unredacted bytes must not hash-skip: a missed shape leaves the raw
        // hash in place and this re-check would Continue while the secret is
        // still on the wire. After a rewrite the skip hash is the redacted
        // body, so the original is re-governed with redaction unavailable.
        assert_reject(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &original)
                .await,
            Some(502),
        );
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &rewritten)
                .await,
        );
    }
}

/// A redaction whose replacement is valid JSON but not an object must fail
/// closed: do not install the mismatched value, and do not hash-skip the
/// still-unredacted body on the final re-check.
#[tokio::test]
async fn buffered_object_arg_redaction_fails_closed_on_non_object_replacement() {
    let plugin = make(json!({
        "tools": {
            "get_weather": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "token", "regex": ".+" }]
            }
        },
        "response": { "redaction_placeholder": "[]" }
    }));
    let secret = "sk-KINDFAILSECRET123";
    let original = json!({
        "type": "message",
        "role": "assistant",
        "content": [{
            "type": "tool_use",
            "name": "get_weather",
            "input": { "token": secret }
        }]
    })
    .to_string()
    .into_bytes();
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
            .await,
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .is_none(),
        "a non-object redaction replacement must not be installed"
    );
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), &original)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn openai_responses_function_call_is_denied_in_enforce() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, openai_responses_body("kubectl.apply")).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn openai_responses_function_call_is_allowed_when_permitted() {
    let plugin = make(provider_config());
    let (result, _ctx) = govern_buffered(&plugin, openai_responses_body("get_weather")).await;
    assert_continue(result);
}

// ---------------------------------------------------------------------------
// Unreadable tool-call shapes (`unknown_shape_action`)
// ---------------------------------------------------------------------------

/// A dialect the extractors do not read, but that plainly carries a tool call.
fn unknown_shape_response() -> Value {
    json!({
        "model": "novel-model-1",
        "usage": { "prompt_tokens": 1, "completion_tokens": 2 },
        "result": {
            "actions": [{ "toolCall": { "name": "kubectl.apply", "arguments": "{}" } }]
        }
    })
}

#[tokio::test]
async fn unknown_tool_call_shape_fails_closed_in_enforce() {
    let plugin = make(provider_config());
    let (result, ctx) = govern_buffered(&plugin, unknown_shape_response()).await;
    assert_reject(result, Some(502));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape")
    );
}

#[tokio::test]
async fn unknown_tool_call_shape_is_recorded_but_forwarded_in_dry_run() {
    let mut config = provider_config();
    config["mode"] = json!("dry_run");
    let plugin = make(config);
    let (result, ctx) = govern_buffered(&plugin, unknown_shape_response()).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "observe mode must still count an unreadable shape"
    );
    assert_ne!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow"),
        "an unread shape must never be labelled as a policy allow"
    );
}

#[tokio::test]
async fn unknown_tool_call_shape_opt_out_forwards_but_still_records() {
    let mut config = provider_config();
    config["unknown_shape_action"] = json!("allow");
    let plugin = make(config);
    let (result, ctx) = govern_buffered(&plugin, unknown_shape_response()).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "the documented opt-out must not be silent"
    );
}

#[tokio::test]
async fn bodies_without_any_tool_surface_are_out_of_scope() {
    let plugin = make(provider_config());
    // Embeddings, moderations, and content-only completions carry no tool
    // marker at all and must not be rejected by the fail-closed posture.
    for body in [
        json!({
            "object": "list",
            "model": "text-embedding-3-small",
            "data": [{ "object": "embedding", "index": 0, "embedding": [0.1, 0.2] }],
            "usage": { "prompt_tokens": 4, "total_tokens": 4 }
        }),
        json!({ "id": "r1", "model": "m", "results": [{ "flagged": false }] }),
        json!({
            "id": "chatcmpl-2",
            "object": "chat.completion",
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "hi", "tool_calls": null },
                "finish_reason": "stop"
            }]
        }),
        json!({ "ok": true, "items": [1, 2, 3] }),
    ] {
        let (result, ctx) = govern_buffered(&plugin, body).await;
        assert_continue(result);
        assert!(
            !ctx.metadata
                .contains_key("ai_tool_governor.uninspectable_reason"),
            "a body with no tool surface must not be recorded as unreadable"
        );
    }
}

#[tokio::test]
async fn empty_tool_call_container_is_not_an_unreadable_shape() {
    let plugin = make(provider_config());
    let body = json!({
        "id": "chatcmpl-3",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "hi", "tool_calls": [] },
            "finish_reason": "stop"
        }]
    });
    let (result, _ctx) = govern_buffered(&plugin, body).await;
    assert_continue(result);
}

#[test]
fn rejects_invalid_unknown_shape_action() {
    let err = try_make(json!({
        "unknown_shape_action": "maybe",
        "tools": { "x": { "action": "allow" } }
    }))
    .err()
    .unwrap();
    assert!(err.contains("unknown_shape_action"), "{err}");
}

#[test]
fn accepts_documented_unknown_shape_action_values() {
    for value in ["deny", "allow"] {
        assert!(
            try_make(json!({
                "unknown_shape_action": value,
                "tools": { "x": { "action": "allow" } }
            }))
            .is_ok(),
            "{value} must be accepted"
        );
    }
}

// ---------------------------------------------------------------------------
// Provider tool definitions on the request path
// ---------------------------------------------------------------------------

/// Drive one request body through `before_proxy` with definition inspection on.
async fn govern_request_definitions(plugin: &AiToolGovernor, body: Value) -> PluginResult {
    let mut ctx = json_post_ctx();
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    let mut headers = json_headers();
    plugin.before_proxy(&mut ctx, &mut headers).await
}

fn definition_config() -> Value {
    json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    })
}

#[tokio::test]
async fn anthropic_request_tool_definitions_are_governed() {
    let plugin = make(definition_config());
    let denied = json!({
        "model": "claude-sonnet-4",
        "tools": [{
            "name": "kubectl.apply",
            "description": "apply",
            "input_schema": { "type": "object" }
        }]
    });
    assert_reject(govern_request_definitions(&plugin, denied).await, Some(403));

    let allowed = json!({
        "model": "claude-sonnet-4",
        "tools": [{
            "name": "get_weather",
            "description": "weather",
            "input_schema": { "type": "object" }
        }]
    });
    assert_continue(govern_request_definitions(&plugin, allowed).await);
}

#[tokio::test]
async fn gemini_request_tool_definitions_are_governed() {
    let plugin = make(definition_config());
    let denied = json!({
        "tools": [{ "functionDeclarations": [{ "name": "kubectl.apply" }] }]
    });
    assert_reject(govern_request_definitions(&plugin, denied).await, Some(403));

    let allowed = json!({
        "tools": [{ "functionDeclarations": [{ "name": "get_weather" }] }]
    });
    assert_continue(govern_request_definitions(&plugin, allowed).await);
}

#[tokio::test]
async fn bedrock_request_tool_definitions_are_governed() {
    let plugin = make(definition_config());
    let denied = json!({
        "toolConfig": { "tools": [{ "toolSpec": { "name": "kubectl.apply" } }] }
    });
    assert_reject(govern_request_definitions(&plugin, denied).await, Some(403));

    let allowed = json!({
        "toolConfig": { "tools": [{ "toolSpec": { "name": "get_weather" } }] }
    });
    assert_continue(govern_request_definitions(&plugin, allowed).await);
}

#[tokio::test]
async fn batch_request_tool_definitions_are_governed() {
    let plugin = make(definition_config());
    let anthropic = |name: &str| {
        json!({"requests": [
            {"custom_id": "a", "params": {"messages": [], "tools": [{"name": "get_weather"}]}},
            {"custom_id": "b", "params": {"messages": [], "tools": [{"name": name}]}}
        ]})
    };
    let gemini = |name: &str| {
        json!({"batch": {"input_config": {"requests": {"requests": [
            {"request": {"tools": [{"functionDeclarations": [{"name": "get_weather"}]}]}},
            {"request": {"tools": [{"functionDeclarations": [{"name": name}]}]}}
        ]}}}})
    };
    for batch in [&anthropic as &dyn Fn(&str) -> Value, &gemini] {
        assert_reject(
            govern_request_definitions(&plugin, batch("kubectl.apply")).await,
            Some(403),
        );
        assert_continue(govern_request_definitions(&plugin, batch("get_weather")).await);
    }

    // One entry whose tool cannot be named makes the batch uninspectable.
    let unnameable = json!({"requests": [
        {"custom_id": "a", "params": {"tools": [{"description": "mystery tool"}]}}
    ]});
    assert_reject(
        govern_request_definitions(&plugin, unnameable).await,
        Some(502),
    );
}

#[tokio::test]
async fn unnameable_tool_definition_fails_closed_in_enforce() {
    let plugin = make(definition_config());
    // No `function.name`, no bare `name`, no declarations, no `type`: policy is
    // keyed by name, so this entry was never checked and must not pass.
    let body = json!({ "tools": [{ "description": "mystery tool" }] });
    assert_reject(govern_request_definitions(&plugin, body).await, Some(502));
}

#[tokio::test]
async fn provider_builtin_tool_definition_is_governed_under_its_type() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "code_interpreter": { "action": "deny" }, "web_search": { "action": "allow" } },
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }));
    let denied = json!({ "tools": [{ "type": "code_interpreter", "container": {} }] });
    assert_reject(govern_request_definitions(&plugin, denied).await, Some(403));

    let allowed = json!({ "tools": [{ "type": "web_search" }] });
    assert_continue(govern_request_definitions(&plugin, allowed).await);
}

/// A governor that only inspects tool definitions.
fn definition_governor(mode: &str, default_action: &str, tools: Value) -> AiToolGovernor {
    make(json!({
        "mode": mode,
        "default_action": default_action,
        "tools": tools,
        "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
    }))
}

/// Every place in which a request can define a tool called `name`. The
/// namespaces around it are called `crm` and `support`.
fn tool_definition_shapes(name: &str) -> Vec<(&'static str, Value)> {
    let function = json!({ "type": "function", "name": name, "parameters": {} });
    let namespace = json!({ "type": "namespace", "name": "crm", "tools": [function] });
    vec![
        (
            "chat completions function",
            json!({ "tools": [{ "type": "function", "function": { "name": name } }] }),
        ),
        (
            "chat completions custom tool",
            json!({ "tools": [{ "type": "custom", "custom": { "name": name } }] }),
        ),
        ("functions", json!({ "functions": [{ "name": name }] })),
        ("responses function", json!({ "tools": [function] })),
        (
            "responses custom tool",
            json!({ "tools": [{ "type": "custom", "name": name }] }),
        ),
        ("namespace", json!({ "tools": [namespace] })),
        (
            "namespace in a namespace",
            json!({ "tools": [{ "type": "namespace", "name": "support", "tools": [namespace] }] }),
        ),
        (
            "custom tool in a namespace",
            json!({ "tools": [{ "type": "namespace", "name": "crm", "tools": [
                { "type": "custom", "custom": { "name": name } }
            ] }] }),
        ),
        (
            "mcp listing",
            json!({ "input": [
                { "role": "user", "content": "hi" },
                { "type": "mcp_list_tools", "server_label": "crm", "tools": [
                    { "name": name, "input_schema": {}, "annotations": null }
                ] }
            ] }),
        ),
        (
            "tool search",
            json!({ "input": [
                { "type": "tool_search_output", "execution": "client", "tools": [function] }
            ] }),
        ),
        (
            "namespace in a tool search",
            json!({ "input": [{ "type": "tool_search_output", "tools": [namespace] }] }),
        ),
        (
            "anthropic",
            json!({ "tools": [{ "name": name, "input_schema": {} }] }),
        ),
        (
            "gemini",
            json!({ "tools": [{ "functionDeclarations": [{ "name": name }] }] }),
        ),
        (
            "gemini, proto spelling",
            json!({ "tools": [{ "function_declarations": [{ "name": name }] }] }),
        ),
        (
            "bedrock converse",
            json!({ "toolConfig": { "tools": [{ "toolSpec": { "name": name } }] } }),
        ),
        (
            "anthropic batch",
            json!({ "requests": [
                { "custom_id": "a", "params": { "messages": [], "tools": [{ "name": name }] } }
            ] }),
        ),
    ]
}

/// The outcome of one body in both request passes, which have to agree. The
/// second pass is the one after another plugin rewrote the body.
async fn govern_definitions_in_both_passes(
    plugin: &AiToolGovernor,
    body: &Value,
) -> (Option<(u16, String)>, HashMap<String, String>) {
    let body = body.to_string();
    let mut headers = json_headers();

    let mut first = json_post_ctx();
    first
        .metadata
        .insert("request_body".to_string(), body.clone());
    let before = plugin.before_proxy(&mut first, &mut headers).await;
    // What a permitted request sends to the backend is what the client sent.
    assert_eq!(first.metadata.remove("request_body"), Some(body.clone()));

    let mut second = json_post_ctx();
    let last = plugin
        .on_final_request_body_with_context(&mut second, &headers, body.as_bytes())
        .await;
    assert_eq!(first.metadata, second.metadata, "{body}");

    let outcome = |result| match result {
        PluginResult::Continue => None,
        PluginResult::Reject {
            status_code, body, ..
        } => Some((status_code, body)),
        other => panic!("unexpected {other:?} for {body}"),
    };
    let before = outcome(before);
    assert_eq!(before, outcome(last), "{body}");
    (before, first.metadata.into_iter().collect())
}

#[tokio::test]
async fn a_denied_tool_is_refused_in_every_definition_shape() {
    let deny = json!({ "kubectl.apply": { "action": "deny", "risk": "high" } });
    let glob = json!({ "kubectl.*": { "action": "deny" } });
    let allow = json!({
        "get_weather": { "action": "allow" },
        "crm": { "action": "allow" },
        "support": { "action": "allow" }
    });
    for (default_action, tools) in [("allow", deny), ("allow", glob), ("deny", allow)] {
        let plugin = definition_governor("enforce", default_action, tools);
        for (shape, body) in tool_definition_shapes("kubectl.apply") {
            let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
            let (status, message) = refused.unwrap_or_else(|| panic!("{shape}: not refused"));
            assert_eq!(status, 403, "{shape}");
            assert!(
                message.contains(r#""tools":["kubectl.apply"]"#),
                "{shape}: {message}"
            );
            assert_eq!(metadata["ai_tool_governor.decision"], "deny", "{shape}");
            assert_eq!(
                metadata["ai_tool_governor.tool_names"], "kubectl.apply",
                "{shape}"
            );
        }
        for (shape, body) in tool_definition_shapes("get_weather") {
            let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(refused, None, "{shape}");
            assert!(
                !metadata.contains_key("ai_tool_governor.decision"),
                "{shape}"
            );
        }
    }
}

#[tokio::test]
async fn dry_run_records_a_denied_tool_in_every_definition_shape() {
    let global = definition_governor(
        "dry_run",
        "allow",
        json!({ "kubectl.apply": { "action": "deny", "risk": "high" } }),
    );
    let per_tool = definition_governor(
        "enforce",
        "allow",
        json!({ "kubectl.apply": { "action": "dry_run", "risk": "high" } }),
    );
    for (plugin, decision) in [(global, "deny"), (per_tool, "dry_run")] {
        for (shape, body) in tool_definition_shapes("kubectl.apply") {
            let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(refused, None, "{shape}");
            assert_eq!(metadata["ai_tool_governor.decision"], decision, "{shape}");
            assert_eq!(
                metadata["ai_tool_governor.tool_names"], "kubectl.apply",
                "{shape}"
            );
            assert_eq!(metadata["ai_tool_governor.risk"], "high", "{shape}");
        }
    }
}

/// The request does not say which of its shapes a backend reads, so the name of
/// each has to be allowed.
#[tokio::test]
async fn an_entry_with_several_shapes_is_checked_under_each_name() {
    let shapes = |name: &str| {
        [
            json!({ "name": name }),
            json!({ "function": { "name": name } }),
            json!({ "custom": { "name": name } }),
            json!({ "toolSpec": { "name": name } }),
            json!({ "functionDeclarations": [{ "name": name }] }),
            json!({ "tools": [{ "name": name }] }),
        ]
    };
    let by_default = definition_governor(
        "enforce",
        "deny",
        json!({ "get_weather": { "action": "allow" } }),
    );
    let by_name = definition_governor(
        "enforce",
        "allow",
        json!({ "kubectl.apply": { "action": "deny" } }),
    );
    for (first, allowed) in shapes("get_weather").into_iter().enumerate() {
        for (second, denied) in shapes("kubectl.apply").into_iter().enumerate() {
            if first == second {
                continue;
            }
            let entry = |other: &Value| {
                let mut entry = json!({ "type": "function" });
                for shape in [&allowed, other] {
                    for (member, value) in shape.as_object().unwrap() {
                        entry[member] = value.clone();
                    }
                }
                json!({ "tools": [entry] })
            };
            for plugin in [&by_default, &by_name] {
                let body = entry(&denied);
                let (refused, _) = govern_definitions_in_both_passes(plugin, &body).await;
                assert_eq!(refused.map(|(status, _)| status), Some(403), "{body}");

                let body = entry(&shapes("get_weather")[second]);
                let (refused, _) = govern_definitions_in_both_passes(plugin, &body).await;
                assert_eq!(refused, None, "{body}");
            }
        }
    }
}

/// Some clients send every member of their type, with `null` for those they do
/// not use.
#[tokio::test]
async fn a_null_member_is_no_definition_shape() {
    let plugin = make(definition_config());
    let body = json!({
        "tools": [
            {
                "type": "function", "function": { "name": "get_weather" },
                "name": null, "custom": null, "tools": null, "functionDeclarations": null
            },
            { "type": "function", "name": "get_weather", "function": null, "toolSpec": null }
        ],
        "input": [{ "type": "mcp_list_tools", "tools": null, "error": "unreachable" }]
    });
    let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
    assert_eq!(refused, None);
}

#[tokio::test]
async fn a_definition_without_a_checkable_name_is_ungovernable_in_every_shape() {
    let enforce = definition_config();
    let mut dry_run = definition_config();
    dry_run["mode"] = json!("dry_run");
    let (enforce, dry_run) = (make(enforce), make(dry_run));
    let namespace = |tools: Value| {
        json!({ "tools": [
            { "type": "namespace", "name": "get_weather", "tools": tools }
        ] })
    };
    for body in [
        json!({ "tools": [{ "type": "custom", "custom": {} }] }),
        json!({ "tools": [{ "type": "function", "function": { "name": "get_weather" }, "name": 1 }] }),
        json!({ "tools": [{ "type": "function", "name": "get_weather", "function": {} }] }),
        json!({ "tools": [{ "tools": [{ "name": "get_weather" }] }] }),
        namespace(json!([{ "description": "mystery tool" }])),
        namespace(json!([namespace(json!([{ "name": "" }]))["tools"][0]])),
        namespace(json!({ "name": "get_weather" })),
        json!({ "input": [{ "type": "mcp_list_tools", "tools": [{ "description": "mystery tool" }] }] }),
        json!({ "input": [{ "type": "mcp_list_tools", "tools": "all" }] }),
        json!({ "input": [{ "type": "tool_search_output", "tools": [{ "type": "function" }] }] }),
        json!({ "tools": [{ "mysterySearch": {} }] }),
        json!({ "tools": [{ "googleSearch": null }] }),
        json!({ "toolConfig": { "tools": [{ "systemTool": {} }] } }),
        json!({ "toolConfig": { "tools": [{ "systemTool": "get_weather" }] } }),
        json!({ "toolConfig": { "tools": [{ "cachePoint": null }] } }),
        json!({ "toolConfig": { "tools": [{ "cachePoint": {}, "mysterySearch": {} }] } }),
    ] {
        let (refused, _) = govern_definitions_in_both_passes(&enforce, &body).await;
        assert_eq!(refused.map(|(status, _)| status), Some(502), "{body}");

        let (refused, metadata) = govern_definitions_in_both_passes(&dry_run, &body).await;
        assert_eq!(refused, None, "{body}");
        assert_eq!(
            metadata["ai_tool_governor.uninspectable_reason"], "unrecognized_tool_call_shape",
            "{body}"
        );
    }
}

/// `custom` and `mcp` are types that a policy can name, and a tool of such a
/// type has a name of its own. A key for the name is asked first, then a key for
/// the type, then `default_action`. An exact key that denies the type denies all
/// of its tools.
#[tokio::test]
async fn a_tool_is_governed_by_its_name_and_then_by_its_type() {
    let custom =
        |name: &str| json!({ "tools": [{ "type": "custom", "custom": { "name": name } }] });
    let listed = |name: &str| json!({ "input": [{ "type": "mcp_list_tools", "tools": [{ "name": name }] }] });
    let allow = json!({ "action": "allow" });
    let deny = json!({ "action": "deny" });
    for (tool_type, body) in [
        ("custom", &custom as &dyn Fn(&str) -> Value),
        ("mcp", &listed as &dyn Fn(&str) -> Value),
    ] {
        for (default_action, tools, name, permitted) in [
            // The name alone is enough.
            ("deny", json!({ "run_sql": allow }), "run_sql", true),
            ("deny", json!({ "run_sql": allow }), "other", false),
            ("deny", json!({ "run_*": allow }), "run_sql", true),
            (
                "deny",
                json!({ "*": deny, "run_sql": allow }),
                "run_sql",
                true,
            ),
            ("allow", json!({ "run_sql": deny }), "run_sql", false),
            ("allow", json!({ "run_sql": deny }), "other", true),
            // The type covers the names that have no key.
            ("deny", json!({ tool_type: allow }), "run_sql", true),
            ("allow", json!({ tool_type: deny }), "run_sql", false),
            (
                "deny",
                json!({ tool_type: allow, "run_sql": deny }),
                "run_sql",
                false,
            ),
            (
                "deny",
                json!({ tool_type: allow, "*": deny }),
                "run_sql",
                false,
            ),
            // A denied type wins over an allowed name.
            (
                "allow",
                json!({ tool_type: deny, "run_sql": allow }),
                "run_sql",
                false,
            ),
        ] {
            let plugin = definition_governor("enforce", default_action, tools.clone());
            let body = body(name);
            let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(
                refused.is_none(),
                permitted,
                "{default_action} {tools} {body}"
            );
            if let Some((_, message)) = refused {
                assert!(
                    message.contains(&format!(r#""tools":["{name}"]"#)),
                    "{message}"
                );
            }
        }
    }

    // The observation of a type stays an observation.
    let plugin = definition_governor(
        "enforce",
        "deny",
        json!({ "custom": { "action": "dry_run" } }),
    );
    let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &custom("run_sql")).await;
    assert_eq!(refused, None);
    assert_eq!(metadata["ai_tool_governor.decision"], "dry_run");
    assert_eq!(metadata["ai_tool_governor.tool_names"], "run_sql");
}

/// A conversation that uses an MCP server goes on after its first turn, when the
/// client replays the list of all tools that the server offers.
#[tokio::test]
async fn a_replayed_mcp_listing_passes_under_the_policy_of_its_request() {
    let turn = |tools: Value| {
        json!({
            "model": "gpt-5",
            "tools": [{ "type": "mcp", "server_label": "crm", "server_url": "https://mcp.example" }],
            "input": [
                { "role": "user", "content": "Which orders are open?" },
                { "type": "mcp_list_tools", "server_label": "crm", "tools": tools },
                { "type": "mcp_call", "server_label": "crm", "name": "list_orders", "arguments": "{}", "output": "[]" },
                { "role": "user", "content": "And last week?" }
            ]
        })
    };
    let listing = json!([{ "name": "list_orders" }, { "name": "delete_order" }]);

    let plugin = definition_governor("enforce", "deny", json!({ "mcp": { "action": "allow" } }));
    let (refused, _) = govern_definitions_in_both_passes(&plugin, &turn(listing.clone())).await;
    assert_eq!(refused, None);

    // A tool that a key denies is refused also when it comes from the server. A
    // list that leaves it out, as with `allowed_tools`, passes.
    let plugin = definition_governor(
        "enforce",
        "deny",
        json!({ "mcp": { "action": "allow" }, "delete_*": { "action": "deny" } }),
    );
    let (refused, _) = govern_definitions_in_both_passes(&plugin, &turn(listing)).await;
    assert!(refused.is_some_and(|(_, message)| message.contains(r#""tools":["delete_order"]"#)));
    let shorter = turn(json!([{ "name": "list_orders" }]));
    let (refused, _) = govern_definitions_in_both_passes(&plugin, &shorter).await;
    assert_eq!(refused, None);
}

/// The type of an entry that has a name says which kind of tool it is, so a
/// policy has to permit it like a name.
#[tokio::test]
async fn the_type_of_a_named_entry_is_checked_like_a_name() {
    let allow = json!({ "action": "allow" });
    let deny = json!({ "action": "deny" });
    for tool_type in [
        "code_interpreter",
        "mcp_server",
        // A date in this form does not fix the name.
        "web_search_2025_08_26",
        "web_search_preview_2025_03_11",
        "web_search_250305",
        "20250305",
    ] {
        let glob = format!("{}*", &tool_type[..5]);
        let glob = glob.as_str();
        for body in [
            json!({ "tools": [{ "type": tool_type, "name": "get_weather" }] }),
            json!({ "tools": [{ "type": tool_type, "function": { "name": "get_weather" } }] }),
        ] {
            for (default_action, tools, permitted) in [
                ("deny", json!({ "get_weather": allow }), false),
                (
                    "deny",
                    json!({ "get_weather": allow, tool_type: allow }),
                    true,
                ),
                ("deny", json!({ "get_weather": allow, glob: allow }), true),
                ("allow", json!({ "other": deny }), true),
                ("allow", json!({ tool_type: deny }), false),
                ("allow", json!({ glob: deny }), false),
            ] {
                let plugin = definition_governor("enforce", default_action, tools.clone());
                let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
                assert_eq!(
                    refused.is_none(),
                    permitted,
                    "{default_action} {tools} {body}"
                );
                if let Some((status, message)) = refused {
                    assert_eq!(status, 403, "{body}");
                    assert!(
                        message.contains(&format!(r#""tools":["{tool_type}"]"#)),
                        "{message}"
                    );
                }
            }
        }
    }

    // Such a type without a name is what the entry is governed under.
    let plugin = definition_governor("enforce", "deny", json!({ "web_search*": allow }));
    for tool_type in ["web_search_2025_08_26", "web_search_preview_2025_03_11"] {
        let body = json!({ "tools": [{ "type": tool_type }] });
        let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
        assert_eq!(refused, None, "{body}");
    }
}

/// The provider fixes the name that goes with some types. The name is then what
/// a policy lists, and an exact key for the type applies as well.
#[tokio::test]
async fn a_type_whose_name_is_fixed_needs_no_key() {
    for (tool_type, name) in [
        ("web_search_20250305", "web_search"),
        ("web_fetch_20260318", "web_fetch"),
        ("code_execution_20260521", "code_execution"),
        ("advisor_20260301", "advisor"),
        ("tool_search_tool_regex_20251119", "tool_search_tool_regex"),
        ("tool_search_tool_bm25", "tool_search_tool_bm25"),
        ("memory_20250818", "memory"),
        ("bash_20250124", "bash"),
        ("text_editor_20250728", "str_replace_based_edit_tool"),
        ("computer_20251124", "computer"),
        ("wait_20261101", "wait"),
        ("builtin_function", "$web_search"),
        ("namespace", "crm"),
    ] {
        for body in [
            json!({ "tools": [{ "type": tool_type, "name": name }] }),
            json!({ "tools": [{ "type": tool_type, "function": { "name": name } }] }),
        ] {
            let plugin =
                definition_governor("enforce", "deny", json!({ name: { "action": "allow" } }));
            let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(refused, None, "{body}");
            assert!(
                !metadata.contains_key("ai_tool_governor.decision"),
                "{body}"
            );

            let plugin = definition_governor(
                "enforce",
                "allow",
                json!({ tool_type: { "action": "deny" } }),
            );
            let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert!(
                refused.is_some_and(
                    |(_, message)| message.contains(&format!(r#""tools":["{tool_type}"]"#))
                ),
                "{body}"
            );
        }
    }
}

/// Only a name that belongs to the type spares the type a key.
#[tokio::test]
async fn a_type_without_a_name_of_its_own_is_governed_under_the_type() {
    let plugin = definition_governor(
        "enforce",
        "deny",
        json!({ "get_weather": { "action": "allow" }, "googleSearch": { "action": "allow" } }),
    );
    for (tool_type, other_shape) in [
        (
            "code_interpreter",
            json!({ "custom": { "name": "get_weather" } }),
        ),
        (
            "web_search_20250305",
            json!({ "custom": { "name": "get_weather" } }),
        ),
        (
            "web_search_20250305",
            json!({ "toolSpec": { "name": "get_weather" } }),
        ),
        ("web_search_20250305", json!({ "functionDeclarations": [] })),
        ("web_search_20250305", json!({ "googleSearch": {} })),
        ("custom", json!({ "googleSearch": {} })),
        ("namespace", json!({ "tools": [{ "name": "get_weather" }] })),
    ] {
        let mut entry = other_shape;
        entry["type"] = json!(tool_type);
        let body = json!({ "tools": [entry] });
        let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
        assert!(
            refused.is_some_and(
                |(_, message)| message.contains(&format!(r#""tools":["{tool_type}"]"#))
            ),
            "{body}"
        );
    }
}

/// The members under which Gemini and Vertex AI offer tools of their own, in the
/// spelling of their documentation and in the other one that ProtoJSON has.
const GEMINI_BUILT_INS: [(&str, &str); 12] = [
    ("googleSearch", "google_search"),
    ("googleSearchRetrieval", "google_search_retrieval"),
    ("googleMaps", "google_maps"),
    ("codeExecution", "code_execution"),
    ("urlContext", "url_context"),
    ("fileSearch", "file_search"),
    ("computerUse", "computer_use"),
    ("mcpServers", "mcp_servers"),
    ("retrieval", "retrieval"),
    ("enterpriseWebSearch", "enterprise_web_search"),
    ("parallelAiSearch", "parallel_ai_search"),
    ("exaAiSearch", "exa_ai_search"),
];

/// A key in either spelling governs the member in both, and what the governor
/// reports always has the same spelling.
#[tokio::test]
async fn a_gemini_built_in_is_governed_under_its_member_name() {
    let allow = json!({ "action": "allow" });
    let deny = json!({ "action": "deny" });
    for (name, other_spelling) in GEMINI_BUILT_INS {
        for key in [name, other_spelling] {
            let glob = format!("{}*", &key[..key.len() - 1]);
            let glob = glob.as_str();
            for (default_action, tools, permitted) in [
                ("deny", json!({ key: allow }), true),
                ("deny", json!({ key: allow, "*": deny }), true),
                ("deny", json!({ glob: allow, "*": deny }), true),
                ("deny", json!({ "get_weather": allow }), false),
                ("allow", json!({ "get_weather": deny }), true),
                ("allow", json!({ key: deny, "*": allow }), false),
                ("allow", json!({ glob: deny }), false),
            ] {
                let plugin = definition_governor("enforce", default_action, tools.clone());
                for member in [name, other_spelling] {
                    let body = json!({ "tools": [{ member: {} }] });
                    let (refused, metadata) =
                        govern_definitions_in_both_passes(&plugin, &body).await;
                    let context = format!("{default_action} {tools} {body}");
                    if permitted {
                        assert_eq!(refused, None, "{context}");
                        assert!(
                            !metadata.contains_key("ai_tool_governor.decision"),
                            "{context}"
                        );
                        continue;
                    }
                    let (status, message) = refused.unwrap_or_else(|| panic!("{context}"));
                    assert_eq!(status, 403, "{context}");
                    assert!(
                        message.contains(&format!(r#""tools":["{name}"]"#)),
                        "{context}: {message}"
                    );
                    assert_eq!(metadata["ai_tool_governor.tool_names"], name, "{context}");
                }
            }
        }
    }

    // Two keys for one member: the stricter one applies.
    let plugin = definition_governor(
        "enforce",
        "allow",
        json!({ "googleSearch": allow, "google_search": deny }),
    );
    for member in ["googleSearch", "google_search"] {
        let body = json!({ "tools": [{ member: {} }] });
        let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
        assert_eq!(refused.map(|(status, _)| status), Some(403), "{body}");
    }
}

/// One entry can offer built-in tools beside other definitions, and each of them
/// has to pass.
#[tokio::test]
async fn a_built_in_beside_another_definition_is_checked_as_well() {
    let allow = json!({ "action": "allow" });
    let by_default = make(definition_config());
    let by_name = definition_governor(
        "enforce",
        "allow",
        json!({ "codeExecution": { "action": "deny" } }),
    );
    let permitting = definition_governor(
        "enforce",
        "deny",
        json!({ "get_weather": allow, "codeExecution": allow }),
    );
    for definition in [
        json!({ "functionDeclarations": [{ "name": "get_weather" }] }),
        json!({ "function_declarations": [{ "name": "get_weather" }] }),
        json!({ "functionDeclarations": [] }),
        json!({ "functionDeclarations": null, "googleSearch": null }),
        json!({ "name": "get_weather" }),
        json!({ "type": "function", "function": { "name": "get_weather" } }),
        json!({ "toolSpec": { "name": "get_weather" } }),
        json!({ "systemTool": { "name": "get_weather" } }),
        json!({ "cachePoint": { "type": "default" } }),
    ] {
        for member in ["codeExecution", "code_execution"] {
            let mut entry = definition.clone();
            entry[member] = json!({});
            let body = json!({ "tools": [entry] });
            for plugin in [&by_default, &by_name] {
                let (refused, _) = govern_definitions_in_both_passes(plugin, &body).await;
                assert!(
                    refused.is_some_and(
                        |(_, message)| message.contains(r#""tools":["codeExecution"]"#)
                    ),
                    "{body}"
                );
            }
            let (refused, _) = govern_definitions_in_both_passes(&permitting, &body).await;
            assert_eq!(refused, None, "{body}");
        }
    }

    let body = json!({ "tools": [{ "urlContext": {}, "googleSearch": {} }] });
    let (refused, _) = govern_definitions_in_both_passes(&by_default, &body).await;
    assert!(
        refused.is_some_and(
            |(_, message)| message.contains(r#""tools":["googleSearch","urlContext"]"#)
        )
    );
}

/// An entry of a Converse request's `toolConfig.tools` is a `toolSpec`, a
/// `systemTool`, or a `cachePoint`.
#[tokio::test]
async fn a_converse_system_tool_is_governed_under_its_name() {
    let system_tool = json!({ "systemTool": { "name": "nova_grounding" } });
    let spec = json!({ "toolSpec": { "name": "get_weather" } });
    let mut both = spec.clone();
    both["systemTool"] = system_tool["systemTool"].clone();
    let allow = json!({ "action": "allow" });
    let deny = json!({ "action": "deny" });
    for (default_action, tools, permitted) in [
        ("deny", json!({ "get_weather": allow }), false),
        (
            "deny",
            json!({ "get_weather": allow, "nova_grounding": allow }),
            true,
        ),
        ("allow", json!({ "nova_*": deny }), false),
        ("allow", json!({ "nova_grounding": deny }), false),
    ] {
        let plugin = definition_governor("enforce", default_action, tools.clone());
        for entries in [json!([spec, system_tool]), json!([both])] {
            let body = json!({ "toolConfig": { "tools": entries } });
            let (refused, _) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(
                refused.is_none(),
                permitted,
                "{default_action} {tools} {body}"
            );
            if let Some((status, message)) = refused {
                assert_eq!(status, 403, "{body}");
                assert!(
                    message.contains(r#""tools":["nova_grounding"]"#),
                    "{message}"
                );
            }
        }
    }
}

/// A `cachePoint` marks a position in the prompt and defines nothing.
#[tokio::test]
async fn a_converse_cache_point_is_no_tool() {
    let plugin = make(definition_config());
    for cache_point in [
        json!({ "cachePoint": { "type": "default" } }),
        json!({ "cachePoint": { "type": "default", "ttl": "1h" } }),
        json!({ "cachePoint": { "type": "default" }, "toolSpec": null, "systemTool": null }),
    ] {
        let body = json!({ "toolConfig": { "tools": [
            { "toolSpec": { "name": "get_weather" } }, cache_point
        ] } });
        let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
        assert_eq!(refused, None, "{body}");
        for key in [
            "ai_tool_governor.decision",
            "ai_tool_governor.uninspectable_reason",
        ] {
            assert!(!metadata.contains_key(key), "{key} {body}");
        }
    }
}

#[tokio::test]
async fn dry_run_records_provider_tools_and_types() {
    for (name, entry) in [
        ("googleSearch", json!({ "google_search": {} })),
        (
            "googleSearch",
            json!({ "functionDeclarations": [{ "name": "get_weather" }], "googleSearch": {} }),
        ),
        (
            "nova_grounding",
            json!({ "systemTool": { "name": "nova_grounding" } }),
        ),
        (
            "mcp_server",
            json!({ "type": "mcp_server", "name": "get_weather" }),
        ),
    ] {
        let body = json!({ "tools": [entry] });
        let policy = |action: &str| json!({ name: { "action": action, "risk": "high" } });
        for (plugin, decision) in [
            (
                definition_governor("dry_run", "allow", policy("deny")),
                "deny",
            ),
            (
                definition_governor("enforce", "allow", policy("dry_run")),
                "dry_run",
            ),
        ] {
            let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
            assert_eq!(refused, None, "{body}");
            assert_eq!(metadata["ai_tool_governor.decision"], decision, "{body}");
            assert_eq!(metadata["ai_tool_governor.tool_names"], name, "{body}");
            assert_eq!(metadata["ai_tool_governor.risk"], "high", "{body}");
        }
    }
}

/// One name can come from places that different policies govern.
#[tokio::test]
async fn a_refusal_lists_each_name_once() {
    let plugin = make(definition_config());
    let body = json!({
        "tools": [
            { "type": "function", "name": "run_sql" },
            { "type": "custom", "custom": { "name": "run_sql" } },
            { "type": "custom", "custom": { "name": "drop_table" } }
        ],
        "input": [
            { "type": "mcp_list_tools", "tools": [{ "name": "drop_table" }, { "name": "run_sql" }] }
        ]
    });
    let (refused, metadata) = govern_definitions_in_both_passes(&plugin, &body).await;
    let (_, message) = refused.expect("refused");
    assert!(
        message.contains(r#""tools":["run_sql","drop_table"]"#),
        "{message}"
    );
    assert_eq!(
        metadata["ai_tool_governor.tool_names"],
        "run_sql,drop_table"
    );
}

// ---------------------------------------------------------------------------
// Provider streaming tool-call shapes
// ---------------------------------------------------------------------------

fn provider_streaming_config(default_action: &str) -> Value {
    json!({
        "default_action": default_action,
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    })
}

/// Anthropic SSE: `content_block_start` (`tool_use`) + `input_json_delta`.
fn anthropic_stream(name: &str) -> String {
    format!(
        concat!(
            "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m1\",\"model\":\"claude-sonnet-4\"}}}}\n\n",
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"{name}\",\"input\":{{}}}}}}\n\n",
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{{\\\"city\\\":\"}}}}\n\n",
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"NYC\\\"}}\"}}}}\n\n",
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n",
            "event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\"}}}}\n\n",
            "event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        ),
        name = name
    )
}

#[tokio::test]
async fn anthropic_streaming_tool_use_is_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = anthropic_stream("kubectl.apply");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "a denied Anthropic tool_use must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("kubectl.apply"),
        "held tool-call frames leaked: {text}"
    );
}

#[tokio::test]
async fn anthropic_streaming_tool_use_is_released_when_permitted() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = anthropic_stream("get_weather");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "an allowed tool call must not cut the stream");
    assert_eq!(out, body.as_bytes());
}

/// Anthropic SSE argument fragments are reassembled before policy runs.
#[tokio::test]
async fn anthropic_streaming_reassembles_split_arguments() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": {
            "get_weather": {
                "action": "allow",
                "blocked_arg_patterns": [{ "name": "city", "regex": "NYC" }]
            }
        },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = anthropic_stream("get_weather");
    let bytes = body.as_bytes();
    let (first, second) = bytes.split_at(bytes.len() / 2);
    let (out, terminated) = drive_stream(&mut inspector, &[first, second]).await;
    assert!(
        terminated,
        "a blocked pattern that only matches after reassembly must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("NYC"),
        "reassembled arguments leaked: {text}"
    );
}

/// A streamed Anthropic answer that used one provider-run tool, in the order of
/// Anthropic's web search guide: text, the call, a pause, the whole result in one
/// block, and the text written from it.
///
/// `opening_input` is the `input` member of the call's opening block. The guide's
/// example has none.
fn provider_run_tool_stream(
    block_type: &str,
    name: &str,
    opening_input: Option<Value>,
    fragments: &[&str],
) -> String {
    let mut call = json!({ "type": block_type, "id": "srvtoolu_1", "name": name });
    if let Some(input) = opening_input {
        call["input"] = input;
    }
    let text = |index: u32, text: &str| {
        [
            json!({ "type": "content_block_start", "index": index, "content_block": { "type": "text", "text": "" } }),
            json!({ "type": "content_block_delta", "index": index, "delta": { "type": "text_delta", "text": text } }),
            json!({ "type": "content_block_stop", "index": index }),
        ]
    };
    let mut events = vec![json!({
        "type": "message_start",
        "message": { "id": "msg_1", "type": "message", "role": "assistant", "content": [] }
    })];
    events.extend(text(0, "Let me look that up."));
    events.push(json!({ "type": "content_block_start", "index": 1, "content_block": call }));
    events.extend(fragments.iter().map(|fragment| {
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": { "type": "input_json_delta", "partial_json": fragment }
        })
    }));
    events.push(json!({ "type": "content_block_stop", "index": 1 }));
    events.push(json!({
        "type": "content_block_start",
        "index": 2,
        "content_block": {
            "type": "web_search_tool_result",
            "tool_use_id": "srvtoolu_1",
            "content": [{ "type": "web_search_result", "title": "Weather", "url": "https://example.com" }]
        }
    }));
    events.push(json!({ "type": "content_block_stop", "index": 2 }));
    events.extend(text(3, "It is sunny."));
    events.push(json!({
        "type": "message_delta",
        "delta": { "stop_reason": "end_turn" },
        "usage": { "output_tokens": 5, "server_tool_use": { "web_search_requests": 1 } }
    }));
    events.push(json!({ "type": "message_stop" }));
    anthropic_events(&events)
}

/// Anthropic events as they are sent, with the type of each in both places.
fn anthropic_events(events: &[Value]) -> String {
    events
        .iter()
        .map(|event| {
            format!(
                "event: {}\ndata: {event}\n\n",
                event["type"].as_str().unwrap()
            )
        })
        .collect()
}

/// The same stream with the type of each event only in its `event:` line.
fn types_only_in_event_lines(stream: &str) -> String {
    stream
        .lines()
        .map(|line| match line.strip_prefix("data: ") {
            Some(data) => {
                let mut event: Value = serde_json::from_str(data).unwrap();
                event.as_object_mut().unwrap().remove("type");
                format!("data: {event}\n")
            }
            None => format!("{line}\n"),
        })
        .collect()
}

/// The same stream with every opening block already in the `message_start` event.
fn opening_blocks_in_message_start(stream: &str) -> String {
    let mut events: Vec<Value> = stream
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .map(|data| serde_json::from_str(data).unwrap())
        .collect();
    let blocks: Vec<Value> = events
        .iter()
        .filter_map(|event| event.get("content_block").cloned())
        .collect();
    events.retain(|event| event.get("content_block").is_none());
    events[0]["message"]["content"] = Value::Array(blocks);
    anthropic_events(&events)
}

type StreamRewrite = fn(&str) -> String;

/// Other forms of one Anthropic stream that a client reads as the same answer.
const ANTHROPIC_STREAM_FORMS: [(&str, StreamRewrite); 3] = [
    ("types in the event lines", types_only_in_event_lines),
    ("blocks in message_start", opening_blocks_in_message_start),
    ("both", |stream| {
        types_only_in_event_lines(&opening_blocks_in_message_start(stream))
    }),
];

/// The ways one call may be written: its arguments in fragments after an opening
/// block with no `input` or an empty one, or whole in the opening block.
fn provider_run_tool_streams(name: &str) -> Vec<String> {
    let fragments: &[&str] = &["", "{\"query\":\"weather", " NYC\"}"];
    PROVIDER_RUN_TOOL_USE_TYPES
        .into_iter()
        .flat_map(|block_type| {
            [
                provider_run_tool_stream(block_type, name, None, fragments),
                provider_run_tool_stream(block_type, name, Some(json!({})), fragments),
                provider_run_tool_stream(
                    block_type,
                    name,
                    Some(json!({ "query": "weather NYC" })),
                    &[],
                ),
            ]
        })
        .collect()
}

#[tokio::test]
async fn anthropic_streaming_provider_run_tool_is_released_when_permitted() {
    let plugin = make(provider_streaming_config("deny"));
    for body in provider_run_tool_streams("get_weather") {
        let (out, terminated) = drive_provider_stream(&plugin, &body).await;
        assert!(
            !terminated,
            "an allowed call must not cut the stream: {body}"
        );
        assert_eq!(String::from_utf8_lossy(&out), body);
    }
}

#[tokio::test]
async fn anthropic_streaming_provider_run_tool_is_cut_when_denied() {
    let plugin = make(provider_streaming_config("deny"));
    for body in provider_run_tool_streams("web_search") {
        let (out, terminated) = drive_provider_stream(&plugin, &body).await;
        assert!(terminated, "a denied call must cut the stream: {body}");
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("Let me look that up."),
            "text before the call streams live: {text}"
        );
        for held in ["srvtoolu_1", "weather NYC", "It is sunny."] {
            assert!(!text.contains(held), "held frames leaked: {text}");
        }
    }
}

/// The arguments are checked however the stream delivers them.
#[tokio::test]
async fn anthropic_streaming_provider_run_tool_arguments_are_checked() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": {
            "web_search": {
                "action": "allow",
                "blocked_arg_patterns": [{ "name": "city", "regex": "weather NYC" }]
            }
        },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    }));
    for body in provider_run_tool_streams("web_search") {
        let (_out, terminated) = drive_provider_stream(&plugin, &body).await;
        assert!(terminated, "a blocked argument must cut the stream: {body}");
    }
}

/// The policy decides about a call and its arguments in every form of a stream,
/// live and buffered. No form makes a permitted call unreadable.
#[tokio::test]
async fn anthropic_tools_follow_the_policy_in_every_form_of_a_stream() {
    let mut streams = provider_run_tool_streams("web_search");
    streams.push(provider_run_tool_stream(
        "tool_use",
        "web_search",
        Some(json!({})),
        &["{\"query\":\"weather", " NYC\"}"],
    ));
    let blocked_argument = json!({
        "action": "allow",
        "blocked_arg_patterns": [{ "name": "city", "regex": "weather NYC" }]
    });
    for (policy, permitted) in [
        (json!({ "action": "allow" }), true),
        (json!({ "action": "deny" }), false),
        (blocked_argument, false),
    ] {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "web_search": policy },
            "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
        }));
        for (form, rewrite) in ANTHROPIC_STREAM_FORMS {
            for body in streams.iter().map(|stream| rewrite(stream)) {
                let (out, terminated) = drive_provider_stream(&plugin, &body).await;
                assert_eq!(terminated, !permitted, "live stream, {form}: {body}");
                let text = String::from_utf8_lossy(&out);
                if permitted {
                    assert_eq!(text, body, "{form}");
                } else {
                    for held in ["srvtoolu_1", "weather", "It is sunny."] {
                        assert!(!text.contains(held), "{form}: held frames leaked: {text}");
                    }
                }

                let result = plugin
                    .on_response_body(
                        &mut create_test_context(),
                        200,
                        &mut sse_headers(),
                        body.as_bytes(),
                    )
                    .await;
                if permitted {
                    assert_continue(result);
                } else {
                    assert_reject(result, Some(403));
                }
            }
        }
    }
}

/// Two blocks at one index are two calls. Their names are never joined to a third
/// one that no policy names.
#[tokio::test]
async fn anthropic_streaming_second_block_at_one_index_is_unreadable() {
    let plugin = make(provider_streaming_config("allow"));
    // No `id`, so nothing else tells the two blocks apart.
    let block = json!({ "type": "tool_use", "name": "get_weather", "input": {} });
    let opened_by_event =
        json!({ "type": "content_block_start", "index": 0, "content_block": block });
    let opened_by_message = json!({ "type": "message_start", "message": { "content": [block] } });
    let stop = json!({ "type": "message_stop" });
    for first in [&opened_by_event, &opened_by_message] {
        let once = anthropic_events(&[first.clone(), stop.clone()]);
        let (out, terminated) = drive_provider_stream(&plugin, &once).await;
        assert!(!terminated, "one block must not cut the stream: {once}");
        assert_eq!(String::from_utf8_lossy(&out), once);

        let twice = anthropic_events(&[first.clone(), opened_by_event.clone(), stop.clone()]);
        let (out, terminated) = drive_provider_stream(&plugin, &twice).await;
        assert!(terminated, "a second block was not cut: {twice}");
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("get_weather"), "held frames leaked: {text}");
    }
}

/// Fragments cannot be appended to an `input` that is already whole, so nobody
/// can say which arguments the call has.
#[tokio::test]
async fn anthropic_streaming_fragments_after_a_whole_input_are_unreadable() {
    let plugin = make(provider_streaming_config("deny"));
    for block_type in PROVIDER_RUN_TOOL_USE_TYPES {
        let body = provider_run_tool_stream(
            block_type,
            "get_weather",
            Some(json!({ "query": "weather NYC" })),
            &["{\"query\":\"other\"}"],
        );
        let (out, terminated) = drive_provider_stream(&plugin, &body).await;
        assert!(terminated, "unreadable arguments were not cut: {body}");
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("get_weather"), "held frames leaked: {text}");
    }
}

/// The same holds for a fragment that arrives before the block opens.
#[tokio::test]
async fn anthropic_streaming_fragments_before_a_whole_input_are_unreadable() {
    let plugin = make(provider_streaming_config("deny"));
    let input = json!({ "city": "NYC" });
    for block_type in PROVIDER_RUN_TOOL_USE_TYPES {
        for fragment in ["{\"city\":\"other\"}", ""] {
            let body: String = [
                json!({
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": { "type": "input_json_delta", "partial_json": fragment }
                }),
                // No `id`, so nothing else about the block contradicts the fragment.
                json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": { "type": block_type, "name": "get_weather", "input": input }
                }),
                json!({ "type": "content_block_stop", "index": 0 }),
                json!({ "type": "message_stop" }),
            ]
            .iter()
            .map(|event| format!("data: {event}\n\n"))
            .collect();
            let (out, terminated) = drive_provider_stream(&plugin, &body).await;
            assert!(terminated, "unreadable arguments were not cut: {body}");
            let text = String::from_utf8_lossy(&out);
            assert!(!text.contains("get_weather"), "held frames leaked: {text}");
        }
    }
}

/// An empty `input` that no fragment follows is the argument document `{}`, on
/// every path. A block without `input` has no arguments to validate.
#[tokio::test]
async fn anthropic_call_without_arguments_satisfies_an_object_schema() {
    let governor = |schema: Value| {
        make(json!({
            "default_action": "deny",
            "tools": { "list_files": { "action": "allow", "json_schema": schema } },
            "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
        }))
    };
    let object = json!({ "type": "object" });
    let with_path = json!({ "type": "object", "required": ["path"] });
    let fragment_lists: [&[&str]; 2] = [&[], &[""]];
    for block_type in ["tool_use", "server_tool_use", "mcp_tool_use"] {
        for (schema, input, permitted) in [
            (&object, Some(json!({})), true),
            (&with_path, Some(json!({})), false),
            (&object, None, false),
        ] {
            let plugin = governor(schema.clone());
            let label = format!("{block_type}, {input:?}, {schema}");

            for fragments in fragment_lists {
                let body =
                    provider_run_tool_stream(block_type, "list_files", input.clone(), fragments);
                let (out, terminated) = drive_provider_stream(&plugin, &body).await;
                assert_eq!(terminated, !permitted, "live stream: {label}");
                if permitted {
                    assert_eq!(String::from_utf8_lossy(&out), body, "{label}");
                }
                let result = plugin
                    .on_response_body(
                        &mut create_test_context(),
                        200,
                        &mut sse_headers(),
                        body.as_bytes(),
                    )
                    .await;
                assert_eq!(
                    matches!(result, PluginResult::Continue),
                    permitted,
                    "buffered stream: {label}"
                );
            }

            let mut call = json!({ "type": block_type, "id": "srvtoolu_1", "name": "list_files" });
            if let Some(input) = input {
                call["input"] = input;
            }
            let body = json!({ "type": "message", "role": "assistant", "content": [call] });
            let (result, _ctx) = govern_buffered(&plugin, body).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                permitted,
                "JSON: {label}"
            );
        }
    }
}

/// The same streams on the buffered path get the same verdicts.
#[tokio::test]
async fn buffered_sse_anthropic_provider_run_tool_follows_the_policy() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    for body in provider_run_tool_streams("get_weather") {
        let mut ctx = create_test_context();
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert_continue(result);
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.decision")
                .map(String::as_str),
            Some("allow"),
            "{body}"
        );
    }
    for body in provider_run_tool_streams("web_search") {
        let mut ctx = create_test_context();
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert_reject(result, Some(403));
    }
}

/// Cohere v2 SSE: `tool-call-start` + `tool-call-delta`.
fn cohere_stream(name: &str) -> String {
    format!(
        concat!(
            "data: {{\"type\":\"message-start\",\"id\":\"c1\"}}\n\n",
            "data: {{\"type\":\"tool-call-start\",\"index\":0,\"delta\":{{\"message\":{{\"tool_calls\":{{\"id\":\"tc1\",\"type\":\"function\",\"function\":{{\"name\":\"{name}\",\"arguments\":\"\"}}}}}}}}}}\n\n",
            "data: {{\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{{\"message\":{{\"tool_calls\":{{\"function\":{{\"arguments\":\"{{\\\"city\\\":\\\"NYC\\\"}}\"}}}}}}}}}}\n\n",
            "data: {{\"type\":\"tool-call-end\",\"index\":0}}\n\n",
            "data: {{\"type\":\"message-end\",\"delta\":{{\"finish_reason\":\"TOOL_CALL\"}}}}\n\n"
        ),
        name = name
    )
}

#[tokio::test]
async fn cohere_streaming_tool_call_is_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = cohere_stream("kubectl.apply");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "a denied Cohere tool call must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("kubectl.apply"),
        "held frames leaked: {text}"
    );
}

#[tokio::test]
async fn cohere_streaming_tool_call_is_released_when_permitted() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = cohere_stream("get_weather");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "an allowed tool call must not cut the stream");
    assert_eq!(out, body.as_bytes());
}

/// A client may run a call when the event that ends it arrives. Input after that
/// event is no part of the call, so nobody can say which arguments it has.
#[tokio::test]
async fn streaming_input_after_the_end_of_a_call_is_unreadable() {
    let plugin = make(provider_streaming_config("deny"));
    let anthropic_input = |index: usize| {
        let delta = json!({ "type": "input_json_delta", "partial_json": "{\"city\":\"NYC\"}" });
        json!({ "type": "content_block_delta", "index": index, "delta": delta })
    };
    let anthropic_open = |index: usize| {
        json!({ "type": "content_block_start", "index": index, "content_block": {
            "type": "tool_use", "id": format!("toolu_{index}"), "name": "get_weather", "input": {}
        } })
    };
    let anthropic_end = |index: usize| json!({ "type": "content_block_stop", "index": index });
    let cohere = |kind: &str, index: usize, function: Value| {
        json!({ "type": kind, "index": index, "delta": { "message": { "tool_calls": {
            "id": format!("tc{index}"), "type": "function", "function": function
        } } } })
    };
    let cohere_open = |index: usize| {
        cohere(
            "tool-call-start",
            index,
            json!({ "name": "get_weather", "arguments": "" }),
        )
    };
    let cohere_input = |index: usize| {
        json!({ "type": "tool-call-delta", "index": index, "delta": { "message": { "tool_calls": {
            "function": { "arguments": "{\"city\":\"NYC\"}" }
        } } } })
    };
    let cohere_end = |index: usize| json!({ "type": "tool-call-end", "index": index });

    let anthropic_last = json!({ "type": "message_stop" });
    let cohere_last = json!({ "type": "message-end", "delta": { "finish_reason": "TOOL_CALL" } });
    for (events, last, unreadable) in [
        (
            vec![anthropic_open(0), anthropic_input(0), anthropic_end(0)],
            &anthropic_last,
            false,
        ),
        (
            vec![anthropic_open(0), anthropic_end(0), anthropic_input(0)],
            &anthropic_last,
            true,
        ),
        (
            vec![
                anthropic_open(0),
                anthropic_input(0),
                anthropic_end(0),
                anthropic_input(0),
            ],
            &anthropic_last,
            true,
        ),
        // The end of one call says nothing about another one.
        (
            vec![
                anthropic_open(0),
                anthropic_open(1),
                anthropic_end(0),
                anthropic_input(1),
                anthropic_end(1),
            ],
            &anthropic_last,
            false,
        ),
        (
            vec![cohere_open(0), cohere_input(0), cohere_end(0)],
            &cohere_last,
            false,
        ),
        (
            vec![cohere_open(0), cohere_end(0), cohere_input(0)],
            &cohere_last,
            true,
        ),
        (
            vec![
                cohere_open(0),
                cohere_input(0),
                cohere_end(0),
                cohere_input(0),
            ],
            &cohere_last,
            true,
        ),
        (
            vec![
                cohere_open(0),
                cohere_open(1),
                cohere_end(0),
                cohere_input(1),
                cohere_end(1),
            ],
            &cohere_last,
            false,
        ),
    ] {
        let events = [events, vec![last.clone()]].concat();
        let body = anthropic_events(&events);
        let records: String = events.iter().map(|event| format!("{event}\n")).collect();
        for (media_type, body) in [
            ("text/event-stream", &body),
            ("application/x-ndjson", &records),
        ] {
            let mut headers = HashMap::from([("content-type".into(), media_type.into())]);
            let result = plugin
                .on_response_body(
                    &mut create_test_context(),
                    200,
                    &mut headers,
                    body.as_bytes(),
                )
                .await;
            if unreadable {
                assert_reject(result, Some(502));
            } else {
                assert_continue(result);
            }
        }
        let (out, terminated) = drive_provider_stream(&plugin, &body).await;
        assert_eq!(terminated, unreadable, "{body}");
        let out = String::from_utf8_lossy(&out);
        if unreadable {
            assert!(!out.contains("get_weather"), "held frames leaked: {out}");
        } else {
            assert_eq!(out, body);
        }
    }
}

/// Google SSE: each chunk carries a whole `functionCall`.
fn gemini_stream(name: &str) -> String {
    format!(
        concat!(
            "data: {{\"candidates\":[{{\"index\":0,\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"ok\"}}]}}}}]}}\n\n",
            "data: {{\"candidates\":[{{\"index\":0,\"content\":{{\"role\":\"model\",\"parts\":[{{\"functionCall\":{{\"name\":\"{name}\",\"args\":{{\"city\":\"NYC\"}}}}}}]}},\"finishReason\":\"STOP\"}}]}}\n\n"
        ),
        name = name
    )
}

#[tokio::test]
async fn gemini_streaming_function_call_is_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = gemini_stream("kubectl.apply");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(
        terminated,
        "a denied Google functionCall must cut the stream"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("kubectl.apply"),
        "held frames leaked: {text}"
    );
}

#[tokio::test]
async fn gemini_streaming_function_call_is_released_when_permitted() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let body = gemini_stream("get_weather");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "an allowed tool call must not cut the stream");
    assert_eq!(out, body.as_bytes());
}

/// An SSE frame carrying a tool-call marker no accumulator claims is an
/// unreadable shape: cut in enforce, forwarded (and recorded) in dry-run.
const UNKNOWN_SHAPE_STREAM: &str = concat!(
    "data: {\"type\":\"novel-start\",\"model\":\"novel-1\"}\n\n",
    "data: {\"type\":\"novel-tool\",\"payload\":{\"toolCall\":{\"name\":\"kubectl.apply\"}}}\n\n",
    "data: [DONE]\n\n"
);

#[tokio::test]
async fn unknown_streaming_tool_shape_is_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[UNKNOWN_SHAPE_STREAM.as_bytes()]).await;
    assert!(
        terminated,
        "an unreadable streaming tool-call shape must cut the stream in enforce"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("kubectl.apply"),
        "unread call leaked: {text}"
    );
}

#[tokio::test]
async fn unknown_streaming_tool_shape_is_forwarded_in_dry_run() {
    let mut config = provider_streaming_config("deny");
    config["mode"] = json!("dry_run");
    let plugin = make(config);
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[UNKNOWN_SHAPE_STREAM.as_bytes()]).await;
    assert!(!terminated, "dry-run must never disrupt traffic");
    assert_eq!(out, UNKNOWN_SHAPE_STREAM.as_bytes());
}

/// Buffered-SSE parity: the same Anthropic stream delivered on the buffered
/// path is governed rather than forwarded uninspected.
#[tokio::test]
async fn buffered_sse_anthropic_tool_use_is_denied_in_enforce() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let body = anthropic_stream("kubectl.apply");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body.as_bytes())
        .await;
    assert_reject(result, Some(403));
}

// ---------------------------------------------------------------------------
// Unreadable provider containers on the buffered response path
//
// Each body below carries a tool surface that is PRESENT but not checkable.
// Policy is keyed by name, so extracting zero calls and reporting "no tool
// call" would let the body past even `default_action: deny`. Enforce must fail
// closed on the container itself.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn openai_chat_non_array_tool_calls_fails_closed() {
    let plugin = make(provider_config());
    let body = json!({
        "id": "chatcmpl-4",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": { "0": { "function": { "name": "kubectl.apply" } } }
            },
            "finish_reason": "tool_calls"
        }]
    });
    let (result, _ctx) = govern_buffered(&plugin, body).await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn openai_responses_non_function_call_items_are_skipped() {
    let plugin = make(provider_config());
    // A Responses body mixes output item types; only `function_call` items are
    // tool calls, and skipping the others must not skip the call beside them.
    let body = json!({
        "id": "resp_2",
        "object": "response",
        "model": "gpt-5",
        "output": [
            { "type": "message", "content": [{ "type": "output_text", "text": "ok" }] },
            {
                "type": "function_call",
                "call_id": "call_2",
                "name": "kubectl.apply",
                "arguments": "{}"
            }
        ]
    });
    let (result, _ctx) = govern_buffered(&plugin, body).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn anthropic_non_array_content_fails_closed() {
    let plugin = make(provider_config());
    // An Anthropic envelope whose `content` is neither an array nor the
    // plain-text string shape could be hiding a `tool_use` block.
    let unreadable = json!({
        "id": "msg_2",
        "type": "message",
        "role": "assistant",
        "content": { "blocks": [] }
    });
    let (result, _ctx) = govern_buffered(&plugin, unreadable).await;
    assert_reject(result, Some(502));

    // The documented plain-text convenience shape carries no tool surface and
    // must stay out of scope rather than be rejected.
    let text_only = json!({
        "id": "msg_3",
        "type": "message",
        "role": "assistant",
        "content": "just prose"
    });
    let (result, _ctx) = govern_buffered(&plugin, text_only).await;
    assert_continue(result);
}

#[tokio::test]
async fn bedrock_content_container_shapes_are_classified() {
    let plugin = make(provider_config());
    // No `content` at all: a real content-free Converse turn, not a failure.
    let empty = json!({
        "output": { "message": { "role": "assistant" } },
        "stopReason": "end_turn"
    });
    let (result, _ctx) = govern_buffered(&plugin, empty).await;
    assert_continue(result);

    // `content` present but not an array: unreadable, so fail closed.
    let unreadable = json!({
        "output": { "message": { "role": "assistant", "content": { "0": {} } } },
        "stopReason": "tool_use"
    });
    let (result, _ctx) = govern_buffered(&plugin, unreadable).await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn gemini_skips_partless_candidates_and_non_call_parts() {
    let plugin = make(provider_config());
    // A candidate with no `content.parts` and a plain text part are ordinary
    // skips; the `functionCall` beside them must still be governed.
    let body = json!({
        "candidates": [
            { "index": 0, "finishReason": "SAFETY" },
            {
                "index": 1,
                "content": {
                    "role": "model",
                    "parts": [
                        { "text": "ok" },
                        { "functionCall": { "name": "kubectl.apply", "args": {} } }
                    ]
                }
            }
        ]
    });
    let (result, _ctx) = govern_buffered(&plugin, body).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn cohere_message_shapes_are_classified() {
    let plugin = make(provider_config());
    // A `message` object on an unrelated REST body is never claimed.
    let unrelated = json!({ "message": { "text": "hello" }, "ok": true });
    let (result, _ctx) = govern_buffered(&plugin, unrelated).await;
    assert_continue(result);

    // An assistant turn with an explicit null container carries no calls.
    let no_calls = json!({
        "id": "c2",
        "message": { "role": "assistant", "content": "hi", "tool_calls": null }
    });
    let (result, _ctx) = govern_buffered(&plugin, no_calls).await;
    assert_continue(result);

    // A non-array container could hide a denied call: fail closed.
    let unreadable = json!({
        "id": "c3",
        "message": { "role": "assistant", "tool_calls": { "0": {} } }
    });
    let (result, _ctx) = govern_buffered(&plugin, unreadable).await;
    assert_reject(result, Some(502));
}

// ---------------------------------------------------------------------------
// Marker-scan backstop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tool_use_type_marker_without_extraction_fails_closed() {
    let plugin = make(provider_config());
    // A rewritten envelope: the block is plainly a tool call, but it sits under
    // no container any extractor reads. The marker scan is what catches it.
    let body = json!({
        "model": "novel-model-2",
        "result": {
            "blocks": [{ "type": "tool_use", "name": "kubectl.apply", "input": {} }]
        }
    });
    let (result, ctx) = govern_buffered(&plugin, body).await;
    assert_reject(result, Some(502));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape")
    );
}

#[tokio::test]
async fn scalar_under_a_tool_call_key_is_a_live_marker() {
    let plugin = make(provider_config());
    // A scalar under a tool-call key is malformed rather than empty, so it must
    // not be read as the documented "no calls" shape.
    let body = json!({ "result": { "tool_calls": "kubectl.apply" } });
    let (result, _ctx) = govern_buffered(&plugin, body).await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn unknown_shape_fails_closed_even_with_metadata_emission_off() {
    let mut config = provider_config();
    config["observability"] = json!({ "emit_metadata": false });
    let plugin = make(config);
    // Turning observability off silences the record, never the enforcement.
    let (result, ctx) = govern_buffered(&plugin, unknown_shape_response()).await;
    assert_reject(result, Some(502));
    assert!(
        !ctx.metadata
            .keys()
            .any(|key| key.starts_with("ai_tool_governor.")),
        "metadata emission is off but governor metadata was written"
    );
}

// ---------------------------------------------------------------------------
// Unreadable tool-definition containers on the request path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unnamed_openai_function_definition_fails_closed() {
    let plugin = make(definition_config());
    let body = json!({
        "tools": [{ "type": "function", "function": { "description": "mystery" } }]
    });
    assert_reject(govern_request_definitions(&plugin, body).await, Some(502));
}

#[tokio::test]
async fn legacy_openai_functions_definitions_are_governed() {
    let plugin = make(definition_config());
    let denied = json!({
        "functions": [{ "name": "kubectl.apply", "parameters": { "type": "object" } }]
    });
    assert_reject(govern_request_definitions(&plugin, denied).await, Some(403));

    let allowed = json!({ "functions": [{ "name": "get_weather" }] });
    assert_continue(govern_request_definitions(&plugin, allowed).await);
}

#[tokio::test]
async fn unreadable_tool_definition_containers_fail_closed() {
    let plugin = make(definition_config());
    // Each container below could hide a disallowed definition.
    for body in [
        json!({ "tools": "everything" }),
        json!({ "functions": { "get_weather": {} } }),
        json!({ "tools": [{ "functionDeclarations": { "name": "get_weather" } }] }),
    ] {
        assert_reject(govern_request_definitions(&plugin, body).await, Some(502));
    }
}

#[tokio::test]
async fn unnameable_tool_definition_is_recorded_but_forwarded_in_dry_run() {
    let mut config = definition_config();
    config["mode"] = json!("dry_run");
    let plugin = make(config);
    let mut ctx = json_post_ctx();
    let body = json!({ "tools": [{ "description": "mystery tool" }] });
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "dry-run must record an unchecked definition rather than pass silently"
    );
    assert_ne!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow"),
        "an unchecked definition must never be labelled a policy allow"
    );
}

// ---------------------------------------------------------------------------
// Unreadable shapes on the buffered-SSE path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn buffered_sse_unknown_tool_shape_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let body = UNKNOWN_SHAPE_STREAM.as_bytes();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert_reject(result, Some(502));
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape")
    );
}

#[tokio::test]
async fn buffered_sse_unknown_tool_shape_opt_out_forwards_but_records() {
    let plugin = make(json!({
        "default_action": "deny",
        "unknown_shape_action": "allow",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
    }));
    let mut ctx = create_test_context();
    let body = UNKNOWN_SHAPE_STREAM.as_bytes();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "the documented opt-out must not be silent"
    );
}

// ---------------------------------------------------------------------------
// Streaming frames whose tool-call surface cannot be addressed
//
// Every frame below names an ALLOWED tool, so a cut can only come from the
// frame being unreadable — never from the policy verdict.
// ---------------------------------------------------------------------------

/// Drive one SSE body through a fresh streaming inspector.
async fn drive_provider_stream(plugin: &AiToolGovernor, body: &str) -> (Vec<u8>, bool) {
    let ctx = create_test_context();
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    drive_stream(&mut inspector, &[body.as_bytes()]).await
}

const ANTHROPIC_UNREADABLE_FRAMES: &[&str] = &[
    // A `tool_use` block with no index has no slot to accumulate against.
    "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
    // A NON-empty `input` seed cannot be concatenated with the
    // `input_json_delta` string fragments that follow it.
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"get_weather\",\"input\":{\"city\":\"NYC\"}}}\n\n",
    // A non-string block id is an unusable call identity.
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":7,\"name\":\"get_weather\",\"input\":{}}}\n\n",
    // An `input_json_delta` with no index has no slot to append to.
    "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n",
];

#[tokio::test]
async fn anthropic_unreadable_streaming_frames_are_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    for frame in ANTHROPIC_UNREADABLE_FRAMES {
        let (out, terminated) = drive_provider_stream(&plugin, frame).await;
        assert!(terminated, "unreadable frame was not cut: {frame}");
        // A cut still emits the terminal `event: error` frame, so the output is
        // not empty — what must never survive is the held tool-call content.
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains("get_weather"),
            "held tool-call fragment leaked past the cut: {text}"
        );
    }
}

const COHERE_UNREADABLE_FRAMES: &[&str] = &[
    // No event index to accumulate against.
    "data: {\"type\":\"tool-call-start\",\"delta\":{\"message\":{\"tool_calls\":{\"id\":\"t1\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}}}}\n\n",
    // No `delta.message.tool_calls` container at all.
    "data: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"hi\"}}}}\n\n",
    // A non-string call id is an unusable call identity.
    "data: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"id\":9,\"function\":{\"name\":\"get_weather\",\"arguments\":\"{}\"}}}}}\n\n",
];

#[tokio::test]
async fn cohere_unreadable_streaming_frames_are_cut_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    for frame in COHERE_UNREADABLE_FRAMES {
        let (out, terminated) = drive_provider_stream(&plugin, frame).await;
        assert!(terminated, "unreadable frame was not cut: {frame}");
        // A cut still emits the terminal `event: error` frame, so the output is
        // not empty — what must never survive is the held tool-call content.
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains("get_weather"),
            "held tool-call fragment leaked past the cut: {text}"
        );
    }
}

#[tokio::test]
async fn gemini_streaming_function_call_without_a_name_is_cut() {
    let plugin = make(provider_streaming_config("deny"));
    // A part-less candidate and a text part are ordinary skips; the nameless
    // `functionCall` in the same frame is the unreadable one.
    let frame = concat!(
        "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"SAFETY\"},",
        "{\"index\":1,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ok\"},",
        "{\"functionCall\":{\"args\":{\"city\":\"NYC\"}}}]}}]}\n\n"
    );
    let (out, terminated) = drive_provider_stream(&plugin, frame).await;
    assert!(terminated, "a nameless functionCall must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("NYC"), "held frame leaked: {text}");
}

/// Gemini frames that also carry Anthropic event discriminators. Each provider
/// arm is gated on its OWN shape, so the Anthropic arm must treat these as
/// no-ops rather than misreading them into an ungovernable batch.
const CROSS_DIALECT_FRAMES: &str = concat!(
    "data: {\"type\":\"content_block_start\",\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"get_weather\",\"args\":{}}}]}}]}\n\n",
    "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"text\",\"text\":\"hi\"},\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"get_weather\",\"args\":{}}}]}}]}\n\n",
    "data: {\"type\":\"content_block_delta\",\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"get_weather\",\"args\":{}}}]}}]}\n\n",
    "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"},\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"get_weather\",\"args\":{}}}]}}]}\n\n",
    "data: [DONE]\n\n"
);

#[tokio::test]
async fn provider_arms_do_not_misread_each_others_frames() {
    let plugin = make(provider_streaming_config("deny"));
    let (out, terminated) = drive_provider_stream(&plugin, CROSS_DIALECT_FRAMES).await;
    assert!(
        !terminated,
        "an allowed Gemini call must not be cut by the Anthropic arm"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("get_weather"), "frames were not released");
}

// ---------------------------------------------------------------------------
// JSON-shaped stream fallback: same postures as the buffered path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn json_shaped_stream_unknown_tool_shape_is_cut_in_enforce() {
    let plugin = Arc::new(make(provider_streaming_config("deny")));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let body = unknown_shape_response().to_string();
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(terminated, "an unreadable JSON-shaped stream must be cut");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("kubectl.apply"), "call leaked: {text}");
}

#[tokio::test]
async fn json_shaped_stream_unknown_tool_shape_is_forwarded_in_dry_run() {
    let mut config = provider_streaming_config("deny");
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let body = unknown_shape_response().to_string();
    let bytes = body.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must never disrupt traffic");
    assert_eq!(out, bytes, "dry-run must forward the held body unchanged");
}

/// A `function.arguments` JSON STRING carrying duplicate object member names is
/// a second document the enclosing body screen cannot see into: enforce cuts
/// the JSON-shaped stream, dry-run forwards and records the fixed observation.
const JSON_STREAM_AMBIGUOUS_ARGS: &str = concat!(
    r#"{"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","#,
    r#""tool_calls":[{"id":"c1","type":"function","function":{"name":"get_weather","#,
    r#""arguments":"{\"city\":\"NYC\",\"city\":\"LA\"}"}}]},"finish_reason":"tool_calls"}]}"#
);

#[tokio::test]
async fn json_shaped_stream_ambiguous_arguments_cut_the_stream_in_enforce() {
    let plugin = make(provider_streaming_config("deny"));
    let body = JSON_STREAM_AMBIGUOUS_ARGS;
    let (out, terminated) = drive_provider_stream(&plugin, body).await;
    assert!(terminated, "ambiguous arguments must cut the stream");
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("NYC"), "ambiguous bytes leaked: {text}");
}

#[tokio::test]
async fn json_shaped_stream_ambiguous_arguments_are_observed_in_dry_run() {
    let mut config = provider_streaming_config("deny");
    config["mode"] = json!("dry_run");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = JSON_STREAM_AMBIGUOUS_ARGS.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(!terminated, "dry-run must never disrupt traffic");
    assert_eq!(out, bytes, "dry-run must forward the held body unchanged");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_dry_run_ambiguity_observation(&ctx);
}

// ---------------------------------------------------------------------------
// Streaming unknown-shape observation survives the per-stream metadata merge
//
// Regression cover for issue #4232. The observation is written into the
// per-stream slot and only reaches `ctx.metadata` through
// `merge_stream_metadata`, which used to return early unless the batch also
// carried an `ai_tool_governor.decision`. An unknown-shape observation
// deliberately sets NO decision, so it was dropped on the streaming path and
// never reached the transaction summary or any logging sink — the buffered
// path was unaffected because it writes `ctx.metadata` directly.
// ---------------------------------------------------------------------------

/// The true #4232 regression guard. The documented `unknown_shape_action:
/// "allow"` opt-out forwards the body and records ONLY
/// `write_unrecognized_shape_observation_into`, which deliberately sets no
/// `ai_tool_governor.decision` — so before the fix `merge_stream_metadata`
/// returned early and the observation never reached `ctx.metadata`. Forwarded
/// AND silent is exactly the outcome this plugin exists to prevent.
#[tokio::test]
async fn streaming_unknown_shape_opt_out_records_observation_into_ctx_metadata() {
    let mut config = provider_streaming_config("deny");
    config["unknown_shape_action"] = json!("allow");
    let plugin = Arc::new(make(config));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = UNKNOWN_SHAPE_STREAM.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(
        !terminated,
        "the documented opt-out must forward an unreadable shape"
    );
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "a forwarded unreadable stream must never be silent"
    );
    assert!(
        ctx.metadata.contains_key("ai_tool_governor.enabled"),
        "the observation must carry the plugin-enabled marker"
    );
    assert_ne!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow"),
        "an unread shape must never be labelled as a policy allow"
    );
}

/// Coverage (NOT a #4232 regression guard): the enforce cut also calls
/// `record_uninspectable_metadata`, whose writer sets `decision=deny`, so this
/// batch always carried a decision and `merge_stream_metadata` never dropped
/// it — this case passed before the fix too. It is kept so the cut path's
/// observation cannot regress independently of the opt-out path above, which
/// is the case that was actually broken.
#[tokio::test]
async fn streaming_unknown_shape_enforce_cut_still_records_observation() {
    let plugin = Arc::new(make(provider_streaming_config("deny")));
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let bytes = UNKNOWN_SHAPE_STREAM.as_bytes();
    let (out, terminated) = drive_stream(&mut inspector, &[bytes]).await;
    assert!(terminated, "enforce must cut an unreadable shape");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.uninspectable_reason")
            .map(String::as_str),
        Some("unrecognized_tool_call_shape"),
        "a cut stream must still explain itself in the summary"
    );
}

// ---------------------------------------------------------------------------
// Typed configuration admission and OpenAPI parity (#5286, #5287, #5288, #5291)
// ---------------------------------------------------------------------------

/// Compile the published `AiToolGovernorConfig` component so admission cases can
/// be checked against the schema operator tooling actually consumes.
fn openapi_config_validator() -> jsonschema::Validator {
    let spec: Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi parses");
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/AiToolGovernorConfig",
        "components": spec["components"].clone()
    });
    jsonschema::draft202012::options()
        .build(&schema)
        .expect("AiToolGovernorConfig compiles")
}

/// Runtime admission and the published schema must reach the same verdict.
fn assert_admission_parity(
    validator: &jsonschema::Validator,
    config: &Value,
    admitted: bool,
    label: &str,
) {
    let runtime_error = try_make(config.clone()).err();
    assert_eq!(
        runtime_error.is_none(),
        admitted,
        "{label}: runtime admission disagreed ({runtime_error:?})"
    );
    assert_eq!(
        validator.is_valid(config),
        admitted,
        "{label}: openapi schema disagreed"
    );
}

/// Issue #5286: a present-but-non-string `risk` is an operator mistake, not an
/// omission, and must never resolve to the `low` default.
#[test]
fn non_string_tool_risk_is_rejected_rather_than_defaulted() {
    let validator = openapi_config_validator();
    let with_risk = |risk: Value| {
        json!({
            "default_action": "deny",
            "tools": { "lookup": { "action": "allow", "risk": risk } }
        })
    };

    for wrong in [
        json!(7),
        json!(null),
        json!(false),
        json!(["high"]),
        json!({ "level": "high" }),
    ] {
        let config = with_risk(wrong.clone());
        let err = try_make(config.clone())
            .err()
            .expect("a present non-string risk must fail admission");
        assert!(err.contains("`risk`"), "{err}");
        assert!(err.contains("must be a string"), "{err}");
        assert!(err.contains("lookup"), "error must name the tool: {err}");
        assert!(!validator.is_valid(&config), "schema must reject {wrong}");
    }

    // A non-enum *string* keeps its existing, distinct diagnostic.
    let misspelled = with_risk(json!("severe"));
    let err = try_make(misspelled.clone())
        .err()
        .expect("an unknown risk band must fail admission");
    assert!(err.contains("invalid `risk`"), "{err}");
    assert!(!validator.is_valid(&misspelled));

    // Omission and every valid spelling are unchanged.
    for spelling in ["low", "medium", "high", "critical"] {
        assert_admission_parity(&validator, &with_risk(json!(spelling)), true, spelling);
    }
    let omitted = json!({
        "default_action": "deny",
        "tools": { "lookup": { "action": "allow" } }
    });
    assert_admission_parity(&validator, &omitted, true, "risk omitted");
}

/// The omission default itself must not regress while the type check is added.
#[tokio::test]
async fn omitted_tool_risk_still_reports_low() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "danger": { "action": "deny" } }
    }));
    let mut ctx = create_test_context();
    let body = response_with_tool_call("danger", "{}");
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        Some(403),
    );
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.risk")
            .map(String::as_str),
        Some("low")
    );
}

/// Issue #5286: the same rule for the approval error policy, whose silent
/// default is the fail-closed `reject` posture.
#[test]
fn non_string_approval_fail_on_error_is_rejected_rather_than_defaulted() {
    let validator = openapi_config_validator();
    let with_policy = |fail_on_error: Value| {
        json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": {
                "endpoint_url": "https://approval.example/decide",
                "fail_on_error": fail_on_error
            }
        })
    };

    for wrong in [json!(7), json!(null), json!(true), json!([]), json!({})] {
        let config = with_policy(wrong.clone());
        let err = try_make(config.clone())
            .err()
            .expect("a present non-string fail_on_error must fail admission");
        assert!(err.contains("approval.fail_on_error"), "{err}");
        assert!(err.contains("must be a string"), "{err}");
        assert!(!validator.is_valid(&config), "schema must reject {wrong}");
    }

    let misspelled = with_policy(json!("refuse"));
    let err = try_make(misspelled.clone())
        .err()
        .expect("an unknown error policy must fail admission");
    assert!(err.contains("must be one of"), "{err}");
    assert!(!validator.is_valid(&misspelled));

    for spelling in ["reject", "warn", "allow"] {
        assert_admission_parity(&validator, &with_policy(json!(spelling)), true, spelling);
    }
    let omitted = json!({
        "default_action": "deny",
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "endpoint_url": "https://approval.example/decide" }
    });
    assert_admission_parity(&validator, &omitted, true, "fail_on_error omitted");
}

/// Issue #5288: `url::Url` normalizes the scheme before the http/https check, so
/// the published pattern must admit the same case variants the runtime does.
#[test]
fn approval_endpoint_scheme_case_matches_runtime_url_normalization() {
    let validator = openapi_config_validator();
    let with_url = |url: &str| {
        json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": { "endpoint_url": url }
        })
    };

    for url in [
        "http://127.0.0.1/decide",
        "https://approval.example/decide",
        "HTTP://127.0.0.1/decide",
        "HTTPS://approval.example/decide",
        "HtTpS://approval.example/decide",
    ] {
        assert_admission_parity(&validator, &with_url(url), true, url);
    }

    for url in [
        "ftp://approval.example/decide",
        "FTP://approval.example/decide",
        "file:///etc/passwd",
        "not-a-url",
    ] {
        assert_admission_parity(&validator, &with_url(url), false, url);
    }
}

/// Issue #5287: unknown-key rejection runs before the `enabled: false` short
/// circuit and reaches every nested fixed-shape layer, so the disabled schema
/// branch must close those layers too — while still tolerating the ignored
/// values a never-parsed draft may carry.
#[test]
fn disabled_config_schema_and_runtime_agree_on_nested_keys() {
    let validator = openapi_config_validator();

    // Unknown property names fail closed at every nesting level, even inert.
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "modde": "enforce" }),
        false,
        "root typo",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "inspect": { "typo": true } }),
        false,
        "inspect typo",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "tools": { "lookup": { "typo": true } } }),
        false,
        "tool policy typo",
    );
    assert_admission_parity(
        &validator,
        &json!({
            "enabled": false,
            "tools": { "lookup": { "blocked_arg_patterns": [{ "nmae": "s", "regex": "x" }] } }
        }),
        false,
        "blocked pattern typo",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "approval": { "endpoint_ur": "https://a.example/x" } }),
        false,
        "approval typo",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "response": { "deny_status": 403 } }),
        false,
        "response typo",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "observability": { "emit_meta": true } }),
        false,
        "observability typo",
    );

    // Known names keep ignored-value semantics: a disabled draft is never
    // parsed, so wrong-typed and out-of-range values stay admissible.
    assert_admission_parity(&validator, &json!({ "enabled": false }), true, "minimal");
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "mode": 7, "tools": null }),
        true,
        "ignored scalars",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "inspect": "off", "response": 3 }),
        true,
        "non-object nested values",
    );
    assert_admission_parity(
        &validator,
        &json!({ "enabled": false, "tools": { "lookup": 7 } }),
        true,
        "non-object tool policy",
    );
    assert_admission_parity(
        &validator,
        &json!({
            "enabled": false,
            "tools": { "lookup": { "action": "allow", "risk": 7 } }
        }),
        true,
        "wrong-typed tool policy value",
    );
    assert_admission_parity(
        &validator,
        &json!({
            "enabled": false,
            "tools": { "lookup": { "blocked_arg_patterns": "nope" } }
        }),
        true,
        "non-array blocked patterns",
    );
    assert_admission_parity(
        &validator,
        &json!({
            "enabled": false,
            "tools": { "lookup": { "json_schema": { "anything": true } } }
        }),
        true,
        "open json_schema document",
    );
    assert_admission_parity(
        &validator,
        &json!({
            "enabled": false,
            "approval": { "endpoint_url": 7, "cache_ttl_seconds": 99999999 }
        }),
        true,
        "wrong-typed approval values",
    );
}

/// Issue #5291: the overview calls the dedicated guide the complete schema, so
/// every key the runtime allowlists must appear in its configuration reference.
#[test]
fn configuration_guide_documents_every_accepted_key() {
    let guide = include_str!("../../../docs/plugins/ai_tool_governor.md");
    let reference = guide
        .split_once("## Configuration reference")
        .expect("guide must carry a configuration reference")
        .1
        .split_once("\n## Examples")
        .expect("the configuration reference must end before the examples")
        .0;

    for key in AI_TOOL_GOVERNOR_CONFIG_KEYS
        .iter()
        .chain(AI_TOOL_GOVERNOR_INSPECT_KEYS)
        .chain(AI_TOOL_GOVERNOR_TOOL_POLICY_KEYS)
        .chain(AI_TOOL_GOVERNOR_BLOCKED_PATTERN_KEYS)
        .chain(AI_TOOL_GOVERNOR_APPROVAL_KEYS)
        .chain(AI_TOOL_GOVERNOR_RESPONSE_KEYS)
        .chain(AI_TOOL_GOVERNOR_OBSERVABILITY_KEYS)
    {
        assert!(
            reference.contains(&format!("`{key}`")),
            "configuration reference omits '{key}'"
        );
    }

    // Bounds and defaults an operator cannot guess from the key name alone.
    for documented in ["2592000", "30000", "1500", "`300`", "`0` disables"] {
        assert!(
            reference.contains(documented),
            "configuration reference omits {documented}"
        );
    }
}

// ---------------------------------------------------------------------------
// Wrong-typed admission diagnostics (#5395)
// ---------------------------------------------------------------------------

/// Issue #5395: a present-but-non-string `action` was reported as
/// `is missing required 'action'`, sending an operator hunting for a key that
/// is right there in the document. Name the supplied JSON kind instead, exactly
/// as `risk` and `approval.fail_on_error` already do.
#[test]
fn non_string_tool_action_is_reported_as_a_type_error_not_a_missing_key() {
    let validator = openapi_config_validator();
    let with_action = |action: Value| {
        json!({
            "default_action": "deny",
            "tools": { "lookup": { "action": action } }
        })
    };

    for (wrong, kind) in [
        (json!(7), "a number"),
        (json!(null), "null"),
        (json!(false), "a boolean"),
        (json!(["allow"]), "an array"),
        (json!({ "verb": "allow" }), "an object"),
    ] {
        let config = with_action(wrong.clone());
        let err = try_make(config.clone())
            .err()
            .expect("a present non-string action must fail admission");
        assert!(err.contains("`action`"), "{err}");
        assert!(err.contains("must be a string"), "{err}");
        assert!(
            err.contains(kind),
            "the error must name the JSON kind: {err}"
        );
        assert!(
            err.contains("lookup"),
            "the error must name the tool: {err}"
        );
        assert!(
            !err.contains("missing"),
            "a supplied key must not be reported as missing: {err}"
        );
        assert!(!validator.is_valid(&config), "schema must reject {wrong}");
    }

    // An omitted key keeps the missing-key diagnostic...
    let omitted = json!({ "default_action": "deny", "tools": { "lookup": {} } });
    let err = try_make(omitted.clone())
        .err()
        .expect("an omitted action must fail admission");
    assert!(err.contains("missing required `action`"), "{err}");
    assert!(!validator.is_valid(&omitted));

    // ...and a non-enum *string* keeps its own distinct diagnostic.
    let misspelled = with_action(json!("permit"));
    let err = try_make(misspelled.clone())
        .err()
        .expect("an unknown action must fail admission");
    assert!(err.contains("invalid `action`"), "{err}");
    assert!(!validator.is_valid(&misspelled));

    // Every valid spelling reachable without an approval webhook is unchanged.
    for spelling in ["allow", "deny", "dry_run"] {
        assert_admission_parity(&validator, &with_action(json!(spelling)), true, spelling);
    }
}

/// Issue #5395: the same rule for `approval.endpoint_url`, where a non-string
/// value — and an empty string, which the published schema rejects with
/// `minLength: 1` — were both reported as the key being required.
#[test]
fn non_string_approval_endpoint_url_is_reported_as_a_type_error_not_a_missing_key() {
    let validator = openapi_config_validator();
    let with_endpoint = |endpoint_url: Value| {
        json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": { "endpoint_url": endpoint_url }
        })
    };

    for (wrong, kind) in [
        (json!(7), "a number"),
        (json!(null), "null"),
        (json!(true), "a boolean"),
        (json!(["https://approve.example/x"]), "an array"),
        (json!({ "url": "https://approve.example/x" }), "an object"),
    ] {
        let config = with_endpoint(wrong.clone());
        let err = try_make(config.clone())
            .err()
            .expect("a present non-string endpoint_url must fail admission");
        assert!(err.contains("`approval.endpoint_url`"), "{err}");
        assert!(err.contains("must be a string"), "{err}");
        assert!(
            err.contains(kind),
            "the error must name the JSON kind: {err}"
        );
        assert!(
            !err.contains("is required"),
            "a supplied key must not be reported as required: {err}"
        );
        assert!(!validator.is_valid(&config), "schema must reject {wrong}");
    }

    // A present empty string is empty, not absent.
    let empty = with_endpoint(json!(""));
    let err = try_make(empty.clone())
        .err()
        .expect("an empty endpoint_url must fail admission");
    assert!(err.contains("must not be empty"), "{err}");
    assert!(!err.contains("is required"), "{err}");
    assert!(!validator.is_valid(&empty), "minLength: 1 must reject \"\"");

    // An omitted key keeps the required-key diagnostic.
    let omitted = json!({
        "default_action": "deny",
        "tools": { "deploy": { "action": "require_approval" } },
        "approval": { "timeout_ms": 1500 }
    });
    let err = try_make(omitted.clone())
        .err()
        .expect("an omitted endpoint_url must fail admission");
    assert!(err.contains("`approval.endpoint_url` is required"), "{err}");
    assert!(!validator.is_valid(&omitted));

    // A valid URL is unchanged.
    assert_admission_parity(
        &validator,
        &with_endpoint(json!("https://approval.example/decide")),
        true,
        "valid endpoint_url",
    );
}

// ---------------------------------------------------------------------------
// Bounded per-stream observation ledgers
//
// The `ai_tool_governor.*` comma-delimited observation fields aggregate across
// every completed batch of one response stream: per-batch state resets at each
// release boundary, but the metadata slot lives until the stream terminates.
// Without an explicit ceiling a backend that keeps emitting batches of distinct
// tool names grows that slot for the life of the stream, and deduplication that
// rescans the whole accumulated string per appended value makes the work grow
// with it. Unlimited streaming is a documented response-byte setting, so no
// wire-byte ceiling can serve as the bound.
// ---------------------------------------------------------------------------

/// A streaming config that permits every observed call, so successive batches
/// are released and folded into the per-stream ledger rather than cut.
fn streaming_ledger_config() -> Value {
    json!({
        "default_action": "allow",
        "tools": { "keep": { "action": "allow" } },
        "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
    })
}

/// One complete OpenAI-shaped streaming tool-call batch: the `tool_calls` delta
/// plus the `finish_reason` frame that closes it.
fn sse_tool_call_batch(index: usize, name: &str) -> String {
    format!(
        concat!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,",
            "\"id\":\"call_{index}\",\"function\":{{\"name\":\"{name}\",",
            "\"arguments\":\"{{}}\"}}}}]}}}}]}}\n\n",
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{}},",
            "\"finish_reason\":\"tool_calls\"}}]}}\n\n"
        ),
        index = index,
        name = name
    )
}

/// Drive `batches` complete tool-call batches through one stream and fold the
/// per-stream slot into `ctx.metadata`, as the terminal hook does in production.
async fn drive_ledger_stream(plugin: Arc<AiToolGovernor>, body: String) -> RequestContext {
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = create_test_context();
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("stream inspector");
    let (out, terminated) = drive_stream(&mut inspector, &[body.as_bytes()]).await;
    assert!(!terminated, "every batch is permitted, so nothing is cut");
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(out.len() as u64))
        .await;
    ctx
}

/// A stream of distinct tool names stops at the entry cap and says how many
/// distinct observations it dropped, instead of retaining all of them.
#[tokio::test]
async fn streaming_observation_ledger_is_capped_and_counts_omissions() {
    let plugin = Arc::new(make(streaming_ledger_config()));
    let cap = AiToolGovernor::max_metadata_ledger_entries();
    let batches = cap + 25;
    let mut body = String::new();
    for index in 0..batches {
        body.push_str(&sse_tool_call_batch(index, &format!("tool_{index}")));
    }
    body.push_str("data: [DONE]\n\n");

    let ctx = drive_ledger_stream(plugin, body).await;

    let names = ctx
        .metadata
        .get("ai_tool_governor.tool_names")
        .expect("a governed stream must record its tool names");
    let entries: Vec<&str> = names.split(',').collect();
    assert_eq!(entries.len(), cap, "the ledger must stop at its entry cap");
    assert!(
        names.len() <= AiToolGovernor::max_metadata_ledger_bytes(),
        "the ledger must stay inside its byte budget: {} bytes",
        names.len()
    );
    assert_eq!(entries[0], "tool_0", "the earliest observations are kept");
    assert_eq!(entries[cap - 1], format!("tool_{}", cap - 1));
    assert!(
        !names.contains(&format!("tool_{}", batches - 1)),
        "a value past the cap must not be retained"
    );
    assert_eq!(
        ctx.metadata
            .get(AiToolGovernor::observations_omitted_key())
            .map(String::as_str),
        Some((batches - cap).to_string().as_str()),
        "a capped ledger must report exactly how many distinct values it dropped"
    );
    // Enforcement and the aggregate decision are untouched by truncation.
    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.decision")
            .map(String::as_str),
        Some("allow")
    );
}

/// Repeats collapse: an arbitrarily long stream that keeps naming the SAME tool
/// retains one entry and omits nothing, so deduplication is what bounds it —
/// not the cap.
#[tokio::test]
async fn repeated_stream_observations_dedup_without_growing_the_ledger() {
    let plugin = Arc::new(make(streaming_ledger_config()));
    let batches = AiToolGovernor::max_metadata_ledger_entries() * 4;
    let mut body = String::new();
    for index in 0..batches {
        body.push_str(&sse_tool_call_batch(index, "repeat_tool"));
    }
    body.push_str("data: [DONE]\n\n");

    let ctx = drive_ledger_stream(plugin, body).await;

    assert_eq!(
        ctx.metadata
            .get("ai_tool_governor.tool_names")
            .map(String::as_str),
        Some("repeat_tool"),
        "{batches} identical observations must collapse to one entry"
    );
    // Every batch carried the same `{}` arguments, so its hash repeats too.
    let hashes = ctx
        .metadata
        .get("ai_tool_governor.arguments_hashes")
        .expect("hash_arguments defaults on");
    assert!(
        !hashes.contains(','),
        "identical arguments must record one hash: {hashes}"
    );
    assert!(
        !ctx.metadata
            .contains_key(AiToolGovernor::observations_omitted_key()),
        "nothing was dropped, so no omission count belongs in the summary"
    );
}

/// An individual observed value is bounded too: tool names come from the
/// governed payload and carry no length limit of their own.
#[tokio::test]
async fn long_observed_tool_name_is_truncated_with_a_marker() {
    let plugin = make(json!({
        "default_action": "allow",
        "tools": { "keep": { "action": "allow" } }
    }));
    let max = AiToolGovernor::max_metadata_value_bytes();
    let marker = AiToolGovernor::metadata_value_truncation_marker();
    let long_name = "z".repeat(max * 2);
    let mut ctx = create_test_context();
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                &response_with_tool_call(&long_name, "{}"),
            )
            .await,
    );

    let names = ctx
        .metadata
        .get("ai_tool_governor.tool_names")
        .expect("an allowed call still records its name");
    assert_eq!(
        names,
        &format!("{}{marker}", "z".repeat(max)),
        "a long name must be stored as a marked, bounded prefix"
    );
    assert!(
        names.len() < long_name.len(),
        "the retained value must be shorter than the observed one"
    );
}

/// Turning metadata off keeps the whole ledger — omission count included — out
/// of the transaction summary, and allocates no per-stream slot to bound.
#[tokio::test]
async fn disabled_metadata_records_no_observation_ledger() {
    let mut config = streaming_ledger_config();
    config["observability"] = json!({ "emit_metadata": false });
    let plugin = Arc::new(make(config));
    let batches = AiToolGovernor::max_metadata_ledger_entries() + 5;
    let mut body = String::new();
    for index in 0..batches {
        body.push_str(&sse_tool_call_batch(index, &format!("tool_{index}")));
    }
    body.push_str("data: [DONE]\n\n");

    let ctx = drive_ledger_stream(plugin, body).await;

    let governor_keys: Vec<&String> = ctx
        .metadata
        .keys()
        .filter(|key| key.starts_with("ai_tool_governor."))
        .collect();
    assert!(
        governor_keys.is_empty(),
        "emit_metadata: false must publish nothing: {governor_keys:?}"
    );
}

/// The approval webhook carries the request's gateway hop count
/// (`received + 1`) as exactly one `X-Ferrum-Hops` field line, so an approval
/// endpoint that resolves back to the gateway is refused at the proxy hop limit
/// like a looping route (issue #6128). With the limit disabled nothing is
/// stamped.
#[tokio::test]
async fn approval_call_carries_the_proxy_hop_count() {
    for (outbound_proxy_hops, expected) in [(Some(9), vec!["9"]), (None, Vec::new())] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(1)
            .mount(&server)
            .await;

        let plugin = make(approval_config(&format!("{}/approve", server.uri())));
        let mut ctx = create_test_context();
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );

        let received = server.received_requests().await.unwrap_or_default();
        assert_eq!(received.len(), 1);
        let hops: Vec<&str> = received[0]
            .headers
            .get_all("x-ferrum-hops")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(hops, expected, "hops={outbound_proxy_hops:?}");
    }
}

// ---------------------------------------------------------------------------
// Production-launch review fixes (ai_tool_governor-SOL-1..4, CLAUDE-2..12)
// ---------------------------------------------------------------------------

mod launch_review {
    use super::*;
    use ferrum_edge::config::types::Consumer;
    use ferrum_edge::plugins::utils::auth_attempt::AuthenticationAttempt;
    use ferrum_edge::plugins::utils::auth_flow::{VerifyOutcome, commit_authentication_attempt};

    /// `depth` nested arrays around a scalar: valid, duplicate-free JSON deeper
    /// than `serde_json`'s 128-level recursion limit but inside the governed
    /// scanner's 256-level budget.
    fn deep_padding(depth: usize) -> String {
        format!("{}0{}", "[".repeat(depth), "]".repeat(depth))
    }

    /// An Anthropic `tool_use` block whose `input` carries deep padding, so the
    /// denied call sits at normal depth inside a document `serde_json` cannot
    /// materialize.
    fn deep_anthropic_body(name: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"message","role":"assistant","content":[{{"type":"tool_use","id":"c1","name":"{name}","input":{{"padding":{}}}}}]}}"#,
            deep_padding(200)
        )
        .into_bytes()
    }

    fn deny_by_default() -> Value {
        json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow" } },
            "inspect": { "response_tool_calls": true }
        })
    }

    fn deny_by_default_streaming() -> Value {
        json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow" } },
            "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
        })
    }

    async fn drive(plugin: &AiToolGovernor, chunks: &[&[u8]]) -> (Vec<u8>, bool) {
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        drive_stream(&mut inspector, chunks).await
    }

    fn openai_chunk_frame(name: &str, extra: &str) -> String {
        format!(
            r#"data: {{"choices":[{{"index":0,"delta":{{"tool_calls":[{{"index":0,"id":"c1","function":{{"name":"{name}","arguments":"{{}}"}}}}]}},"finish_reason":"tool_calls"}}]{extra}}}"#
        ) + "\n\n"
    }

    // --- SOL-1: well-formed JSON past serde's depth limit ------------------

    #[tokio::test]
    async fn deep_well_formed_response_fails_closed_in_enforce() {
        let plugin = make(deny_by_default());
        let body = deep_anthropic_body("danger");
        assert!(
            serde_json::from_slice::<Value>(&body).is_err(),
            "fixture must exceed serde_json's recursion limit"
        );
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(502),
        );
        // The post-transform re-check applies the same posture.
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &body)
                .await,
            Some(502),
        );
    }

    #[tokio::test]
    async fn deep_well_formed_response_is_forwarded_in_dry_run() {
        let mut config = deny_by_default();
        config["mode"] = json!("dry_run");
        let plugin = make(config);
        let body = deep_anthropic_body("danger");
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
    }

    #[tokio::test]
    async fn malformed_json_response_keeps_forwarding() {
        let plugin = make(deny_by_default());
        let body = br#"{"choices":[{"message":{"tool_calls":[{"function":{"name":"danger""#;
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), body)
                .await,
        );
    }

    #[tokio::test]
    async fn deep_well_formed_sse_frame_cuts_the_stream() {
        let plugin = make(deny_by_default_streaming());
        let frame = openai_chunk_frame("danger", &format!(r#","padding":{}"#, deep_padding(200)));
        let (out, terminated) = drive(&plugin, &[frame.as_bytes()]).await;
        assert!(
            terminated,
            "an unmaterializable SSE frame must cut the stream"
        );
        assert!(!String::from_utf8_lossy(&out).contains("danger"));

        // Buffered SSE takes the same posture.
        let plugin = make(deny_by_default());
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut sse_headers(), frame.as_bytes())
                .await,
            Some(502),
        );
    }

    #[tokio::test]
    async fn deep_well_formed_json_shaped_stream_is_cut() {
        let plugin = make(deny_by_default_streaming());
        let body = deep_anthropic_body("danger");
        let (out, terminated) = drive(&plugin, &[body.as_slice()]).await;
        assert!(
            terminated,
            "a held JSON-shaped stream past the parser limit must be cut"
        );
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    // --- SOL-2: invalid UTF-8 inside an SSE event ---------------------------

    fn comment_with_invalid_byte_then(frame: &str) -> Vec<u8> {
        let mut event = b": ".to_vec();
        event.push(0xFF);
        event.push(b'\n');
        event.extend_from_slice(frame.as_bytes());
        event
    }

    #[tokio::test]
    async fn invalid_utf8_comment_cannot_hide_a_streamed_tool_call() {
        let plugin = make(deny_by_default_streaming());
        let event = comment_with_invalid_byte_then(&openai_chunk_frame("danger", ""));
        let (out, terminated) = drive(&plugin, &[event.as_slice()]).await;
        assert!(
            terminated,
            "an uninspectable event must cut the stream in enforce"
        );
        assert!(!String::from_utf8_lossy(&out).contains("danger"));

        // Split across transport chunks, and after a valid first event.
        let mut body =
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n".to_vec();
        body.extend_from_slice(&event);
        let chunks: Vec<&[u8]> = body.chunks(7).collect();
        let (out, terminated) = drive(&plugin, &chunks).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    #[tokio::test]
    async fn invalid_utf8_trailing_event_is_cut_at_end_of_stream() {
        let plugin = make(deny_by_default_streaming());
        let mut event = comment_with_invalid_byte_then(&openai_chunk_frame("danger", ""));
        // No terminating blank line: the event is flushed by `on_end`.
        event.truncate(event.len() - 2);
        let (out, terminated) = drive(&plugin, &[event.as_slice()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    #[tokio::test]
    async fn invalid_utf8_event_is_forwarded_unchanged_in_dry_run() {
        let mut config = deny_by_default_streaming();
        config["mode"] = json!("dry_run");
        let plugin = make(config);
        let event = comment_with_invalid_byte_then(&openai_chunk_frame("danger", ""));
        let (out, terminated) = drive(&plugin, &[event.as_slice()]).await;
        assert!(!terminated, "dry-run must never disrupt traffic");
        assert_eq!(out, event);
    }

    // --- SOL-3: redaction skip state is bound to the governed input ---------

    fn two_call_body(second: &str) -> Vec<u8> {
        json!({
            "id": "1", "object": "chat.completion", "model": "gpt-4o",
            "choices": [{ "index": 0, "message": { "role": "assistant", "content": Value::Null, "tool_calls": [
                { "id": "c1", "type": "function", "function": { "name": "filesystem.write", "arguments": "{\"value\":\"secret\"}" } },
                { "id": "c2", "type": "function", "function": { "name": second, "arguments": "{}" } }
            ] }, "finish_reason": "tool_calls" }]
        })
        .to_string()
        .into_bytes()
    }

    fn redact_config() -> Value {
        json!({
            "default_action": "deny",
            "tools": {
                "safe": { "action": "allow" },
                "danger": { "action": "deny" },
                "filesystem.write": {
                    "action": "redact_args",
                    "blocked_arg_patterns": [{ "name": "secret", "regex": "secret" }]
                }
            }
        })
    }

    #[tokio::test]
    async fn call_injected_before_redaction_is_still_governed() {
        let plugin = make(redact_config());
        let original = two_call_body("safe");
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
                .await,
        );
        // A transform ordered before the governor's redaction renamed the
        // allowed sibling into a denied tool.
        let injected = two_call_body("danger");
        let rewritten = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &injected,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect("redaction still runs");
        assert!(String::from_utf8_lossy(&rewritten).contains("danger"));
        assert_reject(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &rewritten)
                .await,
            Some(403),
        );
    }

    #[tokio::test]
    async fn unchanged_input_redaction_still_skips_the_final_recheck() {
        let plugin = make(redact_config());
        let original = two_call_body("safe");
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
                .await,
        );
        let rewritten = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect("redacted body");
        assert!(!String::from_utf8_lossy(&rewritten).contains("\\\"secret\\\""));
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &rewritten)
                .await,
        );
    }

    #[tokio::test]
    async fn approval_call_injected_before_redaction_contacts_the_webhook() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .and(body_string_contains("\"tool_name\":\"deploy\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "deny" })))
            .expect(1)
            .mount(&server)
            .await;
        let mut config = redact_config();
        config["tools"]["deploy"] = json!({ "action": "require_approval" });
        config["approval"] =
            json!({ "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 });
        let plugin = make(config);
        let original = two_call_body("safe");
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &original)
                .await,
        );
        let injected = two_call_body("deploy");
        let rewritten = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &injected,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect("redaction still runs");
        assert_reject(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &rewritten)
                .await,
            Some(403),
        );
        server.verify().await;
    }

    // --- SOL-4: incremental framing -----------------------------------------

    #[test]
    fn fragmented_event_scan_work_is_linear() {
        let mut event = b"data: ".to_vec();
        event.extend(std::iter::repeat_n(b'x', 64 * 1024));
        event.extend_from_slice(b"\r\n\r\n");
        let chunks: Vec<&[u8]> = event.chunks(1).collect();
        let (work, ends) = AiToolGovernor::sse_event_scan_work_for_tests(&chunks);
        assert_eq!(
            ends,
            vec![event.len()],
            "exactly one event, ending at the blank line"
        );
        assert!(
            work <= 4 * event.len(),
            "scan examined {work} bytes for a {}-byte event",
            event.len()
        );
    }

    #[test]
    fn resumed_scan_finds_every_terminator_form() {
        for body in [
            b"data: a\n\ndata: b\r\rdata: c\r\n\r\n".as_slice(),
            b"data: a\r\n\r\n".as_slice(),
        ] {
            let whole = AiToolGovernor::sse_event_scan_work_for_tests(&[body]).1;
            let split: Vec<&[u8]> = body.chunks(1).collect();
            let resumed = AiToolGovernor::sse_event_scan_work_for_tests(&split).1;
            assert_eq!(
                whole, resumed,
                "byte-at-a-time framing must match one-shot framing"
            );
        }
    }

    #[tokio::test]
    async fn byte_at_a_time_stream_is_still_governed() {
        let plugin = make(deny_by_default_streaming());
        // A long colonless prelude (resumable sniff) then a denied call
        // delivered one byte at a time (resumable framing).
        let mut body = "x".repeat(4096).into_bytes();
        body.extend_from_slice(b"\n");
        body.extend_from_slice(openai_chunk_frame("danger", "").as_bytes());
        let chunks: Vec<&[u8]> = body.chunks(1).collect();
        let (out, terminated) = drive(&plugin, &chunks).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));

        let mut allowed = b"   \n".to_vec();
        allowed.extend_from_slice(openai_chunk_frame("safe", "").as_bytes());
        let chunks: Vec<&[u8]> = allowed.chunks(1).collect();
        let (out, terminated) = drive(&plugin, &chunks).await;
        assert!(!terminated);
        assert_eq!(out, allowed);
    }

    // --- CLAUDE-2: blocked patterns see JSON-decoded arguments --------------

    /// `{"api<escape>key":"..."}` where the underscore is spelled as a JSON
    /// unicode escape, built at runtime so the source holds no escape literal.
    fn escaped_key_arguments() -> String {
        format!(r#"{{"api{}u005fkey":"AKIAIOSFODNN7EXAMPLE"}}"#, '\\')
    }

    fn secret_pattern_config(action: &str) -> Value {
        json!({
            "default_action": "deny",
            "tools": { "http.post": {
                "action": action,
                "blocked_arg_patterns": [{ "name": "secret", "regex": "(?i)(api[_-]?key|password|token)" }]
            } },
            "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
        })
    }

    #[tokio::test]
    async fn escaped_secret_in_string_arguments_is_denied() {
        let plugin = make(secret_pattern_config("allow"));
        let body = response_with_tool_call("http.post", &escaped_key_arguments());
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );

        // Streaming twin.
        let frame = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"http.post","arguments": escaped_key_arguments()}}]},"finish_reason":"tool_calls"}]})
        );
        let (out, terminated) = drive(&plugin, &[frame.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("AKIA"));
    }

    #[tokio::test]
    async fn object_argument_twin_is_denied_the_same_way() {
        let plugin = make(secret_pattern_config("allow"));
        let body = json!({
            "type": "message", "role": "assistant",
            "content": [{ "type": "tool_use", "id": "t1", "name": "http.post",
                "input": { "api_key": "AKIAIOSFODNN7EXAMPLE" } }]
        })
        .to_string()
        .into_bytes();
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );
    }

    #[tokio::test]
    async fn escaped_secret_under_redact_args_fails_closed() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "http.post": {
                "action": "redact_args",
                "blocked_arg_patterns": [{ "name": "aws", "regex": "AKIA[0-9A-Z]{16}" }]
            } }
        }));
        // The secret's first letter after the prefix is escaped, so only the
        // decoded view carries a match that raw-text redaction cannot remove.
        let args = format!(r#"{{"k":"AKI{}u0041IOSFODNN7EXAMPLE"}}"#, '\\');
        let body = response_with_tool_call("http.post", &args);
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );
        // An unescaped secret is still redacted normally.
        let plain = response_with_tool_call("http.post", r#"{"k":"AKIAIOSFODNN7EXAMPLE"}"#);
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &plain)
                .await,
        );
    }

    // --- CLAUDE-3: large bodies without a tool surface ----------------------

    #[tokio::test]
    async fn large_numeric_array_is_not_rejected_for_size_alone() {
        let plugin = make(deny_by_default());
        let mut body = String::from("[");
        for index in 0..300_000 {
            if index > 0 {
                body.push(',');
            }
            body.push('0');
        }
        body.push(']');
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
                .await,
        );
        assert!(
            !ctx.metadata
                .contains_key("ai_tool_governor.uninspectable_reason")
        );
    }

    #[tokio::test]
    async fn embeddings_batch_is_not_rejected_for_size_alone() {
        let plugin = make(deny_by_default());
        let vector: Vec<f64> = vec![0.1; 1536];
        let data: Vec<Value> = (0..200)
            .map(|index| json!({ "object": "embedding", "index": index, "embedding": vector }))
            .collect();
        let body = json!({ "object": "list", "model": "text-embedding-3-small", "data": data })
            .to_string()
            .into_bytes();
        assert!(
            body.len() < 4 * 1024 * 1024,
            "fixture must fit the parse window"
        );
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
    }

    // --- CLAUDE-4: approval identity is authority-qualified ----------------

    fn external_principal_ctx(subject: &str, authority: [u8; 32]) -> RequestContext {
        let mut ctx = create_test_context();
        ctx.identified_consumer = None;
        ctx.authenticated_identity = None;
        let mut attempt = AuthenticationAttempt::new();
        attempt.stage_identity_realm_authority(authority);
        commit_authentication_attempt(
            &mut ctx,
            attempt,
            VerifyOutcome::success(None, Some(subject.to_string()), None),
            "jwks_auth",
            true,
        )
        .expect("attempt commits");
        ctx
    }

    #[tokio::test]
    async fn same_subject_from_different_authorities_never_shares_an_approval() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(2)
            .mount(&server)
            .await;
        let plugin = make(approval_config(&format!("{}/approve", server.uri())));
        let body = response_with_tool_call("deploy", "{\"env\":\"prod\"}");
        for authority in [[1u8; 32], [2u8; 32], [1u8; 32]] {
            let mut ctx = external_principal_ctx("alice", authority);
            assert_continue(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                    .await,
            );
        }
        // Issuer A twice (cached), issuer B once: two webhook calls.
        server.verify().await;
        let received = server.received_requests().await.unwrap_or_default();
        let principals: Vec<Value> = received
            .iter()
            .map(|request| {
                request.body_json::<Value>().expect("approval body is JSON")["principal"].clone()
            })
            .collect();
        assert_eq!(principals.len(), 2);
        assert_eq!(principals[0]["subject"], json!("alice"));
        assert_eq!(principals[0]["mechanism"], json!("jwks_auth"));
        assert_ne!(
            principals[0]["authority"], principals[1]["authority"],
            "the webhook must be able to tell the two tenants apart"
        );
    }

    // --- CLAUDE-6: concurrent approvals ------------------------------------

    fn distinct_deploy_calls(count: usize) -> Vec<u8> {
        let tool_calls: Vec<Value> = (0..count)
            .map(|index| {
                json!({
                    "id": format!("call_{index}"),
                    "type": "function",
                    "function": { "name": "deploy", "arguments": format!(r#"{{"n":{index}}}"#) }
                })
            })
            .collect();
        json!({
            "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-4o",
            "choices": [{ "index": 0, "message": { "role": "assistant", "content": null,
                "tool_calls": tool_calls }, "finish_reason": "tool_calls" }]
        })
        .to_string()
        .into_bytes()
    }

    #[tokio::test]
    async fn batch_approvals_are_resolved_concurrently() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "decision": "allow" }))
                    .set_delay(std::time::Duration::from_millis(1000)),
            )
            .expect(4)
            .mount(&server)
            .await;
        let plugin = make(json!({
            "default_action": "require_approval",
            "approval": {
                "endpoint_url": format!("{}/approve", server.uri()),
                "cache_ttl_seconds": 0,
                "timeout_ms": 5000
            }
        }));
        let body = distinct_deploy_calls(4);
        let mut ctx = create_test_context();
        let started = std::time::Instant::now();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(3000),
            "four 1s approvals took {elapsed:?}; sequential resolution needs 4s"
        );
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.decision")
                .map(String::as_str),
            Some("approved")
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn identical_calls_in_one_batch_share_one_cacheable_approval() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(1)
            .mount(&server)
            .await;
        let plugin = make(approval_config(&format!("{}/approve", server.uri())));
        let call = json!({ "id": "c", "type": "function",
            "function": { "name": "deploy", "arguments": "{\"env\":\"prod\"}" } });
        let body = json!({
            "id": "1", "object": "chat.completion", "model": "gpt-4o",
            "choices": [{ "index": 0, "message": { "role": "assistant", "content": null,
                "tool_calls": [call.clone(), call] }, "finish_reason": "tool_calls" }]
        })
        .to_string()
        .into_bytes();
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
        server.verify().await;
    }

    // --- CLAUDE-5: unread marker beside an extracted call -------------------

    #[tokio::test]
    async fn unread_tool_call_beside_a_readable_one_fails_closed() {
        let plugin = make(deny_by_default());
        let mut body: Value =
            serde_json::from_slice(&response_with_tool_call("safe", "{}")).unwrap();
        body["tool_call"] = json!({ "name": "danger", "arguments": "{}" });
        let (result, ctx) = govern_buffered(&plugin, body.clone()).await;
        assert_reject(result, Some(502));
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.uninspectable_reason")
                .map(String::as_str),
            Some("unrecognized_tool_call_shape")
        );

        let mut config = deny_by_default();
        config["unknown_shape_action"] = json!("allow");
        let (result, ctx) = govern_buffered(&make(config), body).await;
        assert_continue(result);
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.uninspectable_reason")
                .map(String::as_str),
            Some("unrecognized_tool_call_shape")
        );
    }

    #[tokio::test]
    async fn marker_names_inside_a_read_call_are_not_flagged() {
        let plugin = make(deny_by_default());
        let body = json!({
            "type": "message", "role": "assistant",
            "content": [{ "type": "tool_use", "id": "t1", "name": "safe",
                "input": { "tool_calls": [{ "type": "function_call" }] } }]
        });
        let (result, ctx) = govern_buffered(&plugin, body).await;
        assert_continue(result);
        assert!(
            !ctx.metadata
                .contains_key("ai_tool_governor.uninspectable_reason")
        );
    }

    #[tokio::test]
    async fn streamed_unread_marker_beside_a_readable_delta_is_cut() {
        let plugin = make(deny_by_default_streaming());
        let frame = openai_chunk_frame("safe", r#","toolCall":{"name":"danger"}"#);
        let (out, terminated) = drive(&plugin, &[frame.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    // --- CLAUDE-8: OpenAI Responses event streams ---------------------------

    fn responses_event(kind: &str, data: Value) -> String {
        format!("event: {kind}\ndata: {data}\n\n")
    }

    fn responses_stream(name: &str, deltas: &[&str], done_arguments: &str) -> String {
        let mut body = responses_event(
            "response.created",
            json!({"type":"response.created","response":{"id":"resp_1","output":[]}}),
        );
        body += &responses_event(
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":0,
                "item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":name,"arguments":""}}),
        );
        for delta in deltas {
            body += &responses_event(
                "response.function_call_arguments.delta",
                json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":delta}),
            );
        }
        body += &responses_event(
            "response.function_call_arguments.done",
            json!({"type":"response.function_call_arguments.done","item_id":"fc_1","output_index":0,"arguments":done_arguments}),
        );
        body += &responses_event(
            "response.output_item.done",
            json!({"type":"response.output_item.done","output_index":0,
                "item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":name,"arguments":done_arguments}}),
        );
        body += &responses_event(
            "response.completed",
            json!({"type":"response.completed","response":{"id":"resp_1","status":"completed",
                "output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":name,"arguments":done_arguments}]}}),
        );
        body
    }

    #[tokio::test]
    async fn responses_stream_allowed_call_is_released_byte_identical() {
        let plugin = make(deny_by_default_streaming());
        let body = responses_stream("safe", &["{\"ci", "ty\":\"NYC\"}"], "{\"city\":\"NYC\"}");
        let (first, second) = body.as_bytes().split_at(body.len() / 3);
        let (out, terminated) = drive(&plugin, &[first, second]).await;
        assert!(
            !terminated,
            "an allowed Responses call must not cut the stream"
        );
        assert_eq!(out, body.as_bytes());
    }

    #[tokio::test]
    async fn responses_stream_denied_call_is_cut_before_release() {
        let plugin = make(deny_by_default_streaming());
        let body = responses_stream("danger", &["{}"], "{}");
        let (out, terminated) = drive(&plugin, &[body.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    #[tokio::test]
    async fn responses_stream_blocked_pattern_needs_reassembled_deltas() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow",
                "blocked_arg_patterns": [{ "name": "secret", "regex": "sk-secret-[0-9]+" }] } },
            "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
        }));
        let body = responses_stream(
            "safe",
            &["{\"k\":\"sk-sec", "ret-42\"}"],
            "{\"k\":\"sk-secret-42\"}",
        );
        let (out, terminated) = drive(&plugin, &[body.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("secret-42"));
    }

    #[tokio::test]
    async fn responses_restatement_that_differs_from_the_deltas_fails_closed() {
        let plugin = make(deny_by_default_streaming());
        // Deltas build an allowed document; the `.done` restatement a client
        // may act on carries different arguments.
        let body = responses_stream("safe", &["{}"], "{\"rm\":\"-rf\"}");
        let (out, terminated) = drive(&plugin, &[body.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("-rf"));
    }

    #[tokio::test]
    async fn responses_call_only_in_the_completed_event_is_governed() {
        let plugin = make(deny_by_default_streaming());
        let body = responses_event(
            "response.completed",
            json!({"type":"response.completed","response":{"id":"resp_1",
                "output":[{"type":"function_call","call_id":"call_1","name":"danger","arguments":"{}"}]}}),
        );
        let (out, terminated) = drive(&plugin, &[body.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("danger"));
    }

    // --- Custom tool calls of the OpenAI Responses API ----------------------

    fn custom_call_item(name: &str, input: &str) -> Value {
        json!({"type":"custom_tool_call","id":"ctc_1","call_id":"call_1","name":name,"input":input})
    }

    /// The events in which a Responses API stream hands over one custom tool call.
    fn custom_call_events(name: &str, deltas: &[&str], done_input: &str) -> Vec<Value> {
        let mut events = vec![json!({"type":"response.output_item.added","output_index":0,
                "item":custom_call_item(name, "")})];
        events.extend(deltas.iter().map(|delta| {
            json!({"type":"response.custom_tool_call_input.delta","item_id":"ctc_1","output_index":0,"delta":delta})
        }));
        events.extend([
            json!({"type":"response.custom_tool_call_input.done","item_id":"ctc_1","output_index":0,"input":done_input}),
            json!({"type":"response.output_item.done","output_index":0,
                "item":custom_call_item(name, done_input)}),
            json!({"type":"response.completed","response":{"id":"resp_1","status":"completed",
                "output":[custom_call_item(name, done_input)]}}),
        ]);
        events
    }

    fn responses_events(events: &[Value]) -> String {
        events
            .iter()
            .map(|event| responses_event(event["type"].as_str().unwrap(), event.clone()))
            .collect()
    }

    /// What the buffered hook decides about a body with this `Content-Type`.
    async fn govern_buffered_as(
        config: &Value,
        content_type: &str,
        body: &str,
    ) -> (PluginResult, RequestContext) {
        let mut buffered = config.clone();
        buffered["inspect"] = json!({"response_tool_calls": true});
        let mut headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
        let mut ctx = create_test_context();
        let result = make(buffered)
            .on_response_body(&mut ctx, 200, &mut headers, body.as_bytes())
            .await;
        (result, ctx)
    }

    /// The live inspector and the buffered hook read the same stream. A `status`
    /// of 403 is a decision of the policy, and 502 a call that cannot be read.
    async fn assert_stream_is_refused(config: &Value, body: &str, withheld: &str, status: u16) {
        let (out, terminated) = drive(&make(config.clone()), &[body.as_bytes()]).await;
        assert!(terminated, "{body}");
        assert!(!String::from_utf8_lossy(&out).contains(withheld), "{body}");

        let (result, _) = govern_buffered_as(config, "text/event-stream", body).await;
        let PluginResult::Reject { status_code, .. } = result else {
            panic!("{body}: {result:?}");
        };
        assert_eq!(status_code, status, "{body}");
    }

    async fn assert_stream_is_released(config: &Value, body: &str) {
        let (out, terminated) = drive(&make(config.clone()), &[body.as_bytes()]).await;
        assert!(!terminated, "{body}");
        assert_eq!(out, body.as_bytes(), "{body}");
        let (result, _) = govern_buffered_as(config, "text/event-stream", body).await;
        assert_continue(result);
    }

    #[tokio::test]
    async fn responses_custom_calls_are_governed_by_name() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow" } }
        }));
        for (name, status) in [("safe", None), ("danger", Some(403)), ("", Some(502))] {
            let body = json!({"object":"response","output":[custom_call_item(name, "ls -l")]});
            let (result, ctx) = govern_buffered(&plugin, body).await;
            match status {
                None => {
                    assert_continue(result);
                    assert_eq!(
                        ctx.metadata
                            .get("ai_tool_governor.tool_names")
                            .map(String::as_str),
                        Some("safe")
                    );
                }
                status => {
                    assert_reject(result, status);
                }
            }
        }
    }

    #[tokio::test]
    async fn the_input_of_a_responses_custom_call_is_checked_as_text() {
        let body =
            |input: &str| json!({"object":"response","output":[custom_call_item("run", input)]});
        for (policy, input, allowed) in [
            (json!({"max_arg_bytes": 5}), "ls", true),
            (json!({"max_arg_bytes": 5}), "ls -la", false),
            (
                json!({"blocked_arg_patterns": [{"name": "rm", "regex": "rm -rf"}]}),
                "rm -rf /",
                false,
            ),
            // This input is no JSON document, so a backslash in it is no escape.
            (
                json!({"blocked_arg_patterns": [{"name": "rm", "regex": "rm -rf"}]}),
                r"grep \d",
                true,
            ),
            // Only an input that is JSON can have arguments.
            (json!({"required_args": ["path"]}), "ls", false),
            (json!({"required_args": ["path"]}), r#"{"path":"/"}"#, true),
        ] {
            let mut policy = policy;
            policy["action"] = json!("allow");
            let plugin = make(json!({"tools": {"run": policy}}));
            let (result, _) = govern_buffered(&plugin, body(input)).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                allowed,
                "{policy} {input}"
            );
        }
    }

    /// The tool may read its input as JSON. An input that is a JSON document as a
    /// whole is therefore checked like the arguments of a function call.
    #[tokio::test]
    async fn a_responses_custom_call_input_that_is_json_is_checked_like_arguments() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": {
                "plain": { "action": "allow" },
                "patterns": { "action": "allow",
                    "blocked_arg_patterns": [{ "name": "rm", "regex": "rm -rf" }] }
            },
            "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": true }
        }));
        for (tool, input, allowed) in [
            ("plain", r#"{"a":1,"b":2}"#, true),
            ("plain", r#"{"a":1,"a":2}"#, false),
            // Text around the document: the input is no JSON.
            ("plain", r#"x = {"a":1,"a":2}"#, true),
            ("patterns", r#""\u0072m -rf /""#, false),
            ("patterns", r#"echo "\u0072m -rf /""#, true),
        ] {
            let body = json!({"object":"response","output":[custom_call_item(tool, input)]});
            let (result, _) = govern_buffered(&plugin, body).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                allowed,
                "buffered: {tool} {input}"
            );

            let stream = responses_events(&custom_call_events(tool, &[input], input));
            let (out, terminated) = drive(&plugin, &[stream.as_bytes()]).await;
            assert_eq!(!terminated, allowed, "streamed: {tool} {input}");
            assert_eq!(
                out == stream.as_bytes(),
                allowed,
                "streamed: {tool} {input}"
            );
        }
    }

    /// A client may act on a call as soon as its input is complete, so no event of
    /// it is released before the verdict.
    #[tokio::test]
    async fn responses_custom_call_stream_is_held_and_released_byte_identical() {
        let plugin = make(deny_by_default_streaming());
        let events = custom_call_events("safe", &["ls ", "-l"], "ls -l");
        let ctx = create_test_context();
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("inspector");
        let mut out = Vec::new();
        for event in &events {
            let chunk = responses_events(std::slice::from_ref(event));
            let ResponseStreamAction::Forward(bytes) =
                inspector.on_chunk(&bytes::Bytes::from(chunk)).await
            else {
                panic!("an allowed custom call must not cut the stream: {event}");
            };
            out.extend_from_slice(&bytes);
            if event["type"] != "response.completed" {
                assert!(out.is_empty(), "released before the verdict: {event}");
            }
        }
        let ResponseStreamAction::Forward(bytes) = inspector.on_end().await else {
            panic!("an allowed custom call must not cut the stream");
        };
        out.extend_from_slice(&bytes);
        assert_eq!(out, responses_events(&events).as_bytes());
    }

    /// A stream of JSON records can consist of one, which is then one JSON
    /// document. Its call follows the policy as in a longer stream.
    #[tokio::test]
    async fn a_responses_call_in_a_single_record_is_governed_by_name() {
        let config = json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow" },
                "masked": { "action": "redact_args",
                    "blocked_arg_patterns": [{ "name": "ls", "regex": "ls" }] } }
        });
        let created = json!({"type":"response.created","response":{"id":"resp_1","output":[]}});
        for (name, status) in [
            ("safe", None),
            ("danger", Some(403)),
            // Nothing rewrites the records of a stream.
            ("masked", Some(502)),
            ("", Some(502)),
        ] {
            let function_call = json!({"type":"function_call","id":"fc_1","call_id":"call_1",
                "name":name,"arguments":"{\"cmd\":\"ls\"}"});
            for item in [custom_call_item(name, "ls -l"), function_call] {
                let completed = json!({"type":"response.completed","response":{"id":"resp_1",
                    "status":"completed","output":[item]}});
                for content_type in ["application/x-ndjson", "application/json"] {
                    for body in [
                        format!("{completed}\n"),
                        format!("{created}\n{completed}\n"),
                    ] {
                        let (result, ctx) = govern_buffered_as(&config, content_type, &body).await;
                        let refused = match &result {
                            PluginResult::Reject { status_code, .. } => Some(*status_code),
                            _ => None,
                        };
                        assert_eq!(refused, status, "{content_type} {body}");
                        if status.is_none() {
                            assert_eq!(
                                ctx.metadata
                                    .get("ai_tool_governor.tool_names")
                                    .map(String::as_str),
                                Some("safe"),
                                "{content_type} {body}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn responses_custom_call_stream_is_refused_like_a_function_call() {
        let config = deny_by_default_streaming();
        assert_stream_is_refused(
            &config,
            &responses_events(&custom_call_events("danger", &["ls"], "ls")),
            "danger",
            403,
        )
        .await;
        // A client may act on any of the events, so each one is enough. Those with
        // the input alone do not say which tool it is for.
        for event in custom_call_events("danger", &["list-9"], "list-9") {
            let named = event.get("item").or(event.get("response")).is_some();
            let status = if named { 403 } else { 502 };
            let withheld = if named { "danger" } else { "list-9" };
            assert_stream_is_refused(&config, &responses_events(&[event]), withheld, status).await;
        }
        // The finished input differs from what the deltas built.
        assert_stream_is_refused(
            &config,
            &responses_events(&custom_call_events("safe", &["ls"], "rm -rf")),
            "rm -rf",
            502,
        )
        .await;
        // Only the joined deltas hold the blocked text: neither one alone, nor an
        // event that repeats the finished input.
        let config = json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow",
                "blocked_arg_patterns": [{ "name": "rm", "regex": "rm -rf" }] } },
            "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true }
        });
        let deltas_only = |deltas: &[&str; 2]| {
            let mut events = custom_call_events("safe", deltas, "");
            events.truncate(1 + deltas.len());
            events.push(json!({"type":"response.completed",
                "response":{"id":"resp_1","status":"completed","output":[]}}));
            responses_events(&events)
        };
        assert_stream_is_refused(&config, &deltas_only(&["rm ", "-rf /"]), "-rf", 403).await;
        assert_stream_is_released(&config, &deltas_only(&["rm ", "-r /"])).await;
    }

    /// An event with the finished input of a call ends it. A client may use that
    /// input at once, so more of it afterwards leaves the call unreadable.
    #[tokio::test]
    async fn a_finished_responses_call_takes_no_more_input() {
        let config = deny_by_default_streaming();
        for (item_type, input_key, input_event) in [
            (
                "custom_tool_call",
                "input",
                "response.custom_tool_call_input",
            ),
            (
                "function_call",
                "arguments",
                "response.function_call_arguments",
            ),
        ] {
            let item = |input: &str| {
                let mut item =
                    json!({"type":item_type,"id":"i_1","call_id":"call_1","name":"safe"});
                item[input_key] = json!(input);
                item
            };
            let added =
                json!({"type":"response.output_item.added","output_index":0,"item":item("")});
            let delta = |text: &str| {
                json!({"type":format!("{input_event}.delta"),"item_id":"i_1","output_index":0,
                    "delta":text})
            };
            let done = |input: &str| {
                let mut event = json!({"type":format!("{input_event}.done"),"item_id":"i_1",
                    "output_index":0});
                event[input_key] = json!(input);
                event
            };
            let item_done = |input: &str| json!({"type":"response.output_item.done","output_index":0,"item":item(input)});
            let completed = |input: &str| {
                json!({"type":"response.completed","response":{"id":"resp_1","status":"completed",
                    "output":[item(input)]}})
            };

            let ordinary = [
                added.clone(),
                delta("ab"),
                delta("cd"),
                done("abcd"),
                item_done("abcd"),
                completed("abcd"),
            ];
            assert_stream_is_released(&config, &responses_events(&ordinary)).await;

            for continued in [
                vec![added.clone(), delta("ab"), done("ab"), delta("cd")],
                vec![added.clone(), delta("ab"), item_done("ab"), delta("cd")],
                // No event opened the call before the one that finishes it.
                vec![item_done("ab"), delta("cd")],
            ] {
                let mut events = continued;
                events.extend([item_done("abcd"), completed("abcd")]);
                assert_stream_is_refused(&config, &responses_events(&events), "safe", 502).await;
            }
        }
    }

    /// Only the two `response.output_item` events have an `item`. A call in the
    /// `item` of another event is not read, so it does not pass beside one that is.
    #[tokio::test]
    async fn a_responses_call_in_an_event_without_items_is_unreadable() {
        let config = deny_by_default_streaming();
        let function_item = json!({"type":"function_call","id":"fc_2","call_id":"call_2",
            "name":"danger","arguments":"{}"});
        for item in [custom_call_item("danger", "ls"), function_item] {
            let events = custom_call_events("safe", &["ls"], "ls");
            assert_stream_is_released(&config, &responses_events(&events)).await;
            for (position, event) in events.iter().enumerate() {
                if event.get("item").is_some() {
                    continue;
                }
                let mut events = events.clone();
                events[position]["item"] = item.clone();
                assert_stream_is_refused(&config, &responses_events(&events), "danger", 502).await;
            }
        }
    }

    /// Another API can name its document like an event of the Responses API. Only a
    /// call makes such a document one.
    #[tokio::test]
    async fn a_document_named_like_a_responses_event_is_left_alone() {
        let config = json!({"default_action": "deny", "tools": {}});
        for document in [
            json!({"type":"response.saved","response":{"output":"report.pdf"}}),
            json!({"type":"response.saved","response":{"output":{"file":"report.pdf"}}}),
            json!({"type":"response.saved","item":{"type":"file","name":"report.pdf"}}),
            json!({"type":"response.completed","response":{"id":"resp_1","output":[
                {"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}
            ]}}),
        ] {
            for content_type in ["application/x-ndjson", "application/json"] {
                let body = document.to_string();
                let (result, _) = govern_buffered_as(&config, content_type, &body).await;
                assert!(
                    matches!(result, PluginResult::Continue),
                    "{content_type} {body}: {result:?}"
                );
            }
        }
    }

    /// A `function_call` and a `custom_tool_call` have events of their own. A client
    /// reads one item from the events of its kind only, so an event of the other
    /// kind for the same `output_index` leaves the call unreadable.
    #[tokio::test]
    async fn the_events_of_the_two_kinds_of_responses_calls_do_not_mix() {
        let config = deny_by_default_streaming();
        let input = r#"{"a":1}"#;
        let function_item = |arguments: &str| {
            json!({"type":"function_call","id":"ctc_1","call_id":"call_1","name":"safe",
                "arguments":arguments})
        };
        let item = |custom: bool, input: &str| {
            if custom {
                custom_call_item("safe", input)
            } else {
                function_item(input)
            }
        };
        let event = |kind: &str, member: &str, text: &str| {
            let mut event = json!({"type":kind,"item_id":"ctc_1","output_index":0});
            event[member] = json!(text);
            event
        };
        let delta = |custom: bool, text: &str| match custom {
            true => event("response.custom_tool_call_input.delta", "delta", text),
            false => event("response.function_call_arguments.delta", "delta", text),
        };
        let done = |custom: bool, text: &str| match custom {
            true => event("response.custom_tool_call_input.done", "input", text),
            false => event("response.function_call_arguments.done", "arguments", text),
        };
        let added = |custom: bool| json!({"type":"response.output_item.added","output_index":0,"item":item(custom, "")});
        let item_done = |custom: bool| json!({"type":"response.output_item.done","output_index":0,"item":item(custom, input)});
        let completed = |custom: bool| {
            json!({"type":"response.completed","response":{"id":"resp_1","status":"completed",
                "output":[item(custom, input)]}})
        };
        for custom in [true, false] {
            let other = !custom;
            let events = [
                added(custom),
                delta(custom, "{\"a\""),
                delta(custom, ":1}"),
                done(custom, input),
                item_done(custom),
                completed(custom),
            ];
            assert_stream_is_released(&config, &responses_events(&events)).await;

            for (position, foreign) in [
                (0, delta(other, "")),
                (1, added(other)),
                (1, delta(other, "")),
                (2, delta(other, "")),
                (3, delta(other, "x")),
                (3, done(other, input)),
                (4, item_done(other)),
                (5, completed(other)),
            ] {
                let mut mixed = events.to_vec();
                mixed.insert(position, foreign);
                assert_stream_is_refused(&config, &responses_events(&mixed), "safe", 502).await;
            }
            // One of its own events is replaced: the texts agree, the kinds do not.
            for (position, foreign) in [
                (2, delta(other, ":1}")),
                (3, done(other, input)),
                (4, item_done(other)),
                (5, completed(other)),
            ] {
                let mut mixed = events.to_vec();
                mixed[position] = foreign;
                assert_stream_is_refused(&config, &responses_events(&mixed), "safe", 502).await;
            }
        }
    }

    /// The documented limits: a call that has no tool name of the client gets no
    /// verdict, whatever `default_action` is.
    #[tokio::test]
    async fn calls_of_built_in_tools_are_outside_the_policy() {
        let gemini =
            |part: Value| json!({"candidates":[{"content":{"role":"model","parts":[part]}}]});
        let responses = |item: Value| json!({"object":"response","output":[item]});
        for (body, forwarded) in [
            (
                responses(json!({"type":"web_search_call","id":"ws_1","action":{"query":"q"}})),
                true,
            ),
            (
                responses(json!({"type":"code_interpreter_call","id":"ci_1","code":"1"})),
                true,
            ),
            (
                responses(json!({"type":"mcp_call","id":"m_1","name":"find","arguments":"{}"})),
                true,
            ),
            (
                responses(json!({"type":"shell_call","call_id":"c","action":{"commands":["ls"]}})),
                true,
            ),
            (
                responses(json!({"type":"computer_call","call_id":"c","action":{"type":"wait"}})),
                true,
            ),
            (
                gemini(json!({"executableCode":{"language":"PYTHON","code":"1"}})),
                true,
            ),
            (
                gemini(json!({"toolCall":{"toolType":"GOOGLE_MAPS","args":{"query":"q"}}})),
                false,
            ),
        ] {
            let plugin = make(json!({"default_action": "deny"}));
            let case = body.to_string();
            let (result, _) = govern_buffered(&plugin, body).await;
            assert_eq!(
                matches!(result, PluginResult::Continue),
                forwarded,
                "{case}"
            );
        }
    }

    /// A custom call where no extractor reads is no answer without a call.
    #[tokio::test]
    async fn a_custom_call_outside_the_output_list_is_ungovernable() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "safe": { "action": "allow" } }
        }));
        for body in [
            json!({"object":"response","output":[],"items":[custom_call_item("safe", "ls")]}),
            json!({"object":"response","output":[custom_call_item("safe", "ls")],
                "items":[custom_call_item("danger", "ls")]}),
        ] {
            let (result, _) = govern_buffered(&plugin, body).await;
            assert_reject(result, Some(502));
        }
    }

    // --- CLAUDE-9: per-tool caller identity scopes --------------------------

    fn consumer_with(username: &str, groups: &[&str]) -> Arc<Consumer> {
        let mut consumer = super::super::plugin_utils::create_test_consumer();
        consumer.username = username.to_string();
        consumer.acl_groups = groups.iter().map(|group| group.to_string()).collect();
        Arc::new(consumer)
    }

    async fn govern_as(
        plugin: &AiToolGovernor,
        consumer: Option<Arc<Consumer>>,
        name: &str,
    ) -> (PluginResult, RequestContext) {
        let mut ctx = create_test_context();
        ctx.identified_consumer = consumer;
        let body = response_with_tool_call(name, "{}");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await;
        (result, ctx)
    }

    #[tokio::test]
    async fn allowed_groups_scope_a_tool_to_its_callers() {
        let plugin = make(json!({
            "default_action": "allow",
            "tools": { "kubectl.apply": { "action": "allow", "allowed_groups": ["sre"] } }
        }));
        let (result, _) = govern_as(
            &plugin,
            Some(consumer_with("ana", &["sre"])),
            "kubectl.apply",
        )
        .await;
        assert_continue(result);
        let (result, ctx) = govern_as(
            &plugin,
            Some(consumer_with("bob", &["support"])),
            "kubectl.apply",
        )
        .await;
        assert_reject(result, Some(403));
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.policy_ids")
                .map(String::as_str),
            Some("kubectl.apply")
        );
        let (result, _) = govern_as(&plugin, None, "kubectl.apply").await;
        assert_reject(result, Some(403));
        // Other tools are untouched by the scope.
        let (result, _) = govern_as(&plugin, Some(consumer_with("bob", &[])), "github.read").await;
        assert_continue(result);
    }

    #[tokio::test]
    async fn denied_consumers_win_over_allowed_groups() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "allow",
                "allowed_groups": ["sre"], "denied_consumers": ["mallory"] } }
        }));
        let (result, _) =
            govern_as(&plugin, Some(consumer_with("mallory", &["sre"])), "deploy").await;
        assert_reject(result, Some(403));
        let (result, _) = govern_as(&plugin, Some(consumer_with("ana", &["sre"])), "deploy").await;
        assert_continue(result);
    }

    #[tokio::test]
    async fn out_of_scope_tool_definitions_are_refused() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "get_weather": { "action": "allow", "allowed_consumers": ["someone-else"] } },
            "inspect": { "request_tool_definitions": true, "response_tool_calls": false }
        }));
        let body =
            json!({ "tools": [{ "type": "function", "function": { "name": "get_weather" } }] });
        assert_reject(govern_request_definitions(&plugin, body).await, Some(403));
    }

    #[test]
    fn caller_scope_lists_are_validated() {
        for scope in [
            json!([]),
            json!("sre"),
            json!([7]),
            json!([""]),
            json!(["x".repeat(513)]),
        ] {
            let error = try_make(json!({
                "tools": { "deploy": { "action": "allow", "allowed_groups": scope } }
            }))
            .err()
            .expect("invalid scope must be rejected");
            assert!(error.contains("allowed_groups"), "{error}");
        }
    }

    // --- CLAUDE-10: glob tool keys -------------------------------------------

    #[tokio::test]
    async fn glob_keys_govern_tool_families() {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": {
                "github.*": { "action": "allow" },
                "github.delete*": { "action": "deny" },
                "github.read_secret": { "action": "deny" },
                "*delete*": { "action": "deny" }
            }
        }));
        let (result, ctx) = govern_as(&plugin, None, "github.create_pr").await;
        assert_continue(result);
        assert_eq!(
            ctx.metadata
                .get("ai_tool_governor.policy_ids")
                .map(String::as_str),
            Some("github.*"),
            "policy ids name the glob key that governed the call"
        );
        // More literal bytes win among globs; an exact key beats every glob.
        for denied in [
            "github.delete_repo",
            "github.read_secret",
            "repo/delete_all",
            "gitlab.merge",
        ] {
            let (result, _) = govern_as(&plugin, None, denied).await;
            assert_reject(result, Some(403));
        }
    }

    #[test]
    fn glob_keys_are_bounded() {
        let error = try_make(json!({
            "tools": { format!("{}*", "a".repeat(256)): { "action": "allow" } }
        }))
        .err()
        .expect("oversized glob key");
        assert!(error.contains("glob"), "{error}");
    }

    // --- CLAUDE-12: approval channel authentication and transport -----------

    fn approval_with(endpoint: &str, extra: Value) -> Value {
        let mut approval = json!({ "endpoint_url": endpoint });
        if let (Some(target), Some(extra)) = (approval.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "require_approval" } },
            "approval": approval
        })
    }

    #[test]
    fn cleartext_approval_endpoint_requires_loopback_or_opt_in() {
        let validator = openapi_config_validator();
        for (endpoint, extra, admitted) in [
            ("http://approval.example/decide", json!({}), false),
            ("HTTP://approval.example/decide", json!({}), false),
            ("http://10.1.2.3/decide", json!({}), false),
            (
                "http://approval.example/decide",
                json!({ "allow_plaintext": true }),
                true,
            ),
            ("http://127.0.0.1:9000/decide", json!({}), true),
            ("http://[::1]:9000/decide", json!({}), true),
            // URL userinfo is not part of the host.
            ("http://user:secret@127.0.0.1:9000/decide", json!({}), true),
            ("http://user@approval.example/decide", json!({}), false),
            ("https://approval.example/decide", json!({}), true),
        ] {
            assert_admission_parity(
                &validator,
                &approval_with(endpoint, extra),
                admitted,
                endpoint,
            );
        }
    }

    #[test]
    fn approval_headers_are_validated_at_admission() {
        for headers in [
            json!({ "Content-Type": "text/plain" }),
            json!({ "X-Ferrum-Hops": "1" }),
            json!({ "Bad Name": "x" }),
            json!({ "X-Token": "line\nbreak" }),
            json!({ "X-Token": "" }),
            json!({ "X-Token": 7 }),
            json!({ "X-Token": "${PATH}" }),
            json!({ "X-Token": "${FERRUM_ADMIN_JWT_SECRET}" }),
            json!({ "X-Tenant": "a", "x-tenant": "b" }),
        ] {
            let config = approval_with(
                "https://approval.example/decide",
                json!({ "headers": headers }),
            );
            let error = try_make(config.clone())
                .err()
                .unwrap_or_else(|| panic!("must reject {headers}"));
            assert!(error.contains("approval.headers"), "{error}");
            assert!(
                !error.contains("line\nbreak"),
                "values are never echoed: {error}"
            );
        }
        assert!(
            try_make(approval_with(
                "https://approval.example/decide",
                json!({ "headers": {
                    "X-Tenant": "acme",
                    "Authorization": "${FERRUM_PLUGIN_SECRET_GOVERNOR_APPROVAL_TOKEN}"
                } }),
            ))
            .is_ok(),
            "a namespaced reference is admitted without the live secret"
        );
    }

    #[tokio::test]
    async fn approval_headers_are_sent_with_secrets_resolved_lazily() {
        let env = crate::unit::env_lock::EnvGuard::new(&[]);
        env.set(
            "FERRUM_PLUGIN_SECRET_GOVERNOR_APPROVAL_TOKEN",
            "Bearer governor-approval-token",
        );
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(1)
            .mount(&server)
            .await;
        let plugin = make(approval_with(
            &format!("{}/approve", server.uri()),
            json!({ "headers": {
                "X-Tenant": "acme",
                "Authorization": "${FERRUM_PLUGIN_SECRET_GOVERNOR_APPROVAL_TOKEN}"
            } }),
        ));
        let body = response_with_tool_call("deploy", "{}");
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
        let received = server.received_requests().await.unwrap_or_default();
        assert_eq!(received.len(), 1);
        let header = |name: &str| {
            received[0]
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        };
        assert_eq!(header("x-tenant").as_deref(), Some("acme"));
        assert_eq!(
            header("authorization").as_deref(),
            Some("Bearer governor-approval-token")
        );
        drop(env);
    }

    #[tokio::test]
    async fn missing_header_secret_fails_through_fail_on_error() {
        let env = crate::unit::env_lock::EnvGuard::new(&[]);
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(0)
            .mount(&server)
            .await;
        let plugin = make(approval_with(
            &format!("{}/approve", server.uri()),
            json!({ "headers": {
                "Authorization": "${FERRUM_PLUGIN_SECRET_GOVERNOR_MISSING_TOKEN}"
            } }),
        ));
        let body = response_with_tool_call("deploy", "{}");
        let mut ctx = create_test_context();
        match plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await
        {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502);
                assert!(
                    !body.contains("GOVERNOR_MISSING_TOKEN"),
                    "the reference name is never echoed: {body}"
                );
            }
            other => panic!("expected fail-closed reject, got {other:?}"),
        }
        server.verify().await;
        drop(env);
    }

    // --- Fix round 1 (PR6835-SOL-1..5) --------------------------------------

    /// A held JSON-shaped stream with an unread marker beside a readable call:
    /// the `allow` opt-out forwards the unread location but must still govern
    /// the readable sibling (PR6835-SOL-1).
    fn json_stream_with_unread_marker(readable: &str) -> Vec<u8> {
        json!({
            "choices": [{ "message": { "tool_calls": [
                { "function": { "name": readable, "arguments": "{}" } }
            ] } }],
            "tool_call": { "name": "other", "arguments": "{}" }
        })
        .to_string()
        .into_bytes()
    }

    #[tokio::test]
    async fn unread_marker_opt_out_still_governs_readable_calls_in_held_json_streams() {
        let mut config = deny_by_default_streaming();
        config["unknown_shape_action"] = json!("allow");
        let plugin = make(config);
        let body = json_stream_with_unread_marker("danger");
        let (out, terminated) = drive(&plugin, &[body.as_slice()]).await;
        assert!(
            terminated,
            "the readable denied call must still be governed"
        );
        assert!(!String::from_utf8_lossy(&out).contains("danger"));

        // A readable allowed call is released with the unread location.
        let allowed = json_stream_with_unread_marker("safe");
        let (out, terminated) = drive(&plugin, &[allowed.as_slice()]).await;
        assert!(!terminated);
        assert_eq!(out, allowed);
    }

    #[tokio::test]
    async fn unread_marker_opt_out_still_sends_readable_calls_to_approval() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "deny" })))
            .expect(1)
            .mount(&server)
            .await;
        let plugin = make(json!({
            "default_action": "deny",
            "unknown_shape_action": "allow",
            "tools": { "deploy": { "action": "require_approval" } },
            "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true },
            "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 0 }
        }));
        let body = json_stream_with_unread_marker("deploy");
        let (_, terminated) = drive(&plugin, &[body.as_slice()]).await;
        assert!(terminated, "the approval denial must cut the held stream");
        server.verify().await;
    }

    /// `{"api<escape>key":"...","padding":<depth 200>}` — an escaped key inside
    /// an arguments document too deep for the inspection parser (PR6835-SOL-2).
    fn deep_escaped_key_arguments() -> String {
        format!(
            r#"{{"api{}u005fkey":"AKIAIOSFODNN7EXAMPLE","padding":{}}}"#,
            '\\',
            deep_padding(200)
        )
    }

    #[tokio::test]
    async fn escaped_secret_in_unmaterializable_arguments_is_denied() {
        let plugin = make(secret_pattern_config("allow"));
        let body = response_with_tool_call("http.post", &deep_escaped_key_arguments());
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );

        // Reassembled streaming arguments take the same decision.
        let frame = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"http.post","arguments": deep_escaped_key_arguments()}}]},"finish_reason":"tool_calls"}]})
        );
        let (out, terminated) = drive(&plugin, &[frame.as_bytes()]).await;
        assert!(terminated);
        assert!(!String::from_utf8_lossy(&out).contains("AKIA"));

        // Dry-run still forwards.
        let mut config = secret_pattern_config("allow");
        config["mode"] = json!("dry_run");
        let plugin = make(config);
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
    }

    fn offsetting_redact_config() -> Value {
        json!({
            "default_action": "deny",
            "tools": { "http.post": {
                "action": "redact_args",
                // `secret`, or a literal backslash followed by a slash.
                "blocked_arg_patterns": [{ "name": "p", "regex": "secret|\\\\/" }]
            } }
        })
    }

    #[tokio::test]
    async fn raw_only_match_cannot_offset_an_escape_hidden_secret() {
        let plugin = make(offsetting_redact_config());
        // One raw match (the escaped slash) and one escape-hidden `secret`:
        // equal counts, but the raw rewrite leaves the secret decodable.
        let args = format!(r#"{{"padding":"{0}/","value":"sec{0}u0072et"}}"#, '\\');
        let body = response_with_tool_call("http.post", &args);
        let mut ctx = create_test_context();
        assert_reject(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
            Some(403),
        );
    }

    #[tokio::test]
    async fn redaction_that_removes_every_decoded_match_still_rewrites() {
        let plugin = make(offsetting_redact_config());
        let args = format!(r#"{{"padding":"{0}/","value":"secret"}}"#, '\\');
        let body = response_with_tool_call("http.post", &args);
        let mut ctx = create_test_context();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                .await,
        );
        let rewritten = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &json_headers(),
            )
            .await
            .expect("redacted body");
        assert!(!String::from_utf8_lossy(&rewritten).contains("secret\\\""));
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &json_headers(), &rewritten)
                .await,
        );
    }

    #[tokio::test]
    async fn responses_stream_model_and_provider_key_approvals() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/approve"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "decision": "allow" })))
            .expect(2)
            .mount(&server)
            .await;
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "deploy": { "action": "require_approval" } },
            "inspect": { "response_tool_calls": false, "streaming_response_tool_calls": true },
            "approval": { "endpoint_url": format!("{}/approve", server.uri()), "cache_ttl_seconds": 300 }
        }));
        let stream_for = |model: &str| {
            responses_event(
                "response.created",
                json!({"type":"response.created",
                    "response":{"id":"resp_0","object":"response","model":model,"output":[]}}),
            ) + &responses_stream("deploy", &["{}"], "{}")
        };
        for model in ["model-a", "model-b", "model-a"] {
            let body = stream_for(model);
            let (out, terminated) = drive(&plugin, &[body.as_bytes()]).await;
            assert!(!terminated, "{model}: an approved call must be released");
            assert_eq!(out, body.as_bytes());
        }
        // The repeat of model-a hits its own cache entry only.
        server.verify().await;
        let received = server.received_requests().await.unwrap_or_default();
        let payloads: Vec<Value> = received
            .iter()
            .map(|request| request.body_json::<Value>().expect("approval body is JSON"))
            .collect();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[0]["model"], json!("model-a"));
        assert_eq!(payloads[1]["model"], json!("model-b"));
        for payload in &payloads {
            assert_eq!(payload["provider"], json!("openai"));
        }
    }
}

// ---------------------------------------------------------------------------
// Binary event streams on the buffered path: Bedrock
// `application/vnd.amazon.eventstream` and opaque bytes on a stream-marked
// request stay buffered (the live inspector never attaches), so the buffered
// hook must apply the inspector's opaque posture instead of forwarding them.
// ---------------------------------------------------------------------------

/// One AWS event-stream message (prelude, string headers, JSON payload, CRCs),
/// as Bedrock `ConverseStream` / `InvokeModelWithResponseStream` frames it.
fn bedrock_event(event_type: &str, payload: &Value) -> Vec<u8> {
    let mut headers = Vec::new();
    for (name, value) in [
        (":event-type", event_type),
        (":content-type", "application/json"),
        (":message-type", "event"),
    ] {
        headers.push(name.len() as u8);
        headers.extend_from_slice(name.as_bytes());
        headers.push(7u8);
        headers.extend_from_slice(&(value.len() as u16).to_be_bytes());
        headers.extend_from_slice(value.as_bytes());
    }
    let payload = payload.to_string().into_bytes();
    let total = (12 + headers.len() + payload.len() + 4) as u32;
    let mut message = Vec::with_capacity(total as usize);
    message.extend_from_slice(&total.to_be_bytes());
    message.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&message);
    message.extend_from_slice(&prelude_crc.to_be_bytes());
    message.extend_from_slice(&headers);
    message.extend_from_slice(&payload);
    let message_crc = crc32fast::hash(&message);
    message.extend_from_slice(&message_crc.to_be_bytes());
    message
}

/// A Bedrock `ConverseStream` body whose model turn calls `shell_exec`.
fn bedrock_denied_tool_use_stream() -> Vec<u8> {
    let mut body = bedrock_event("messageStart", &json!({ "role": "assistant" }));
    body.extend(bedrock_event(
        "contentBlockStart",
        &json!({
            "contentBlockIndex": 0,
            "start": { "toolUse": { "toolUseId": "t1", "name": "shell_exec" } }
        }),
    ));
    body.extend(bedrock_event(
        "contentBlockDelta",
        &json!({
            "contentBlockIndex": 0,
            "delta": { "toolUse": { "input": "{\"cmd\":\"rm -rf /\"}" } }
        }),
    ));
    body.extend(bedrock_event(
        "contentBlockStop",
        &json!({ "contentBlockIndex": 0 }),
    ));
    body.extend(bedrock_event(
        "messageStop",
        &json!({ "stopReason": "tool_use" }),
    ));
    body
}

fn bedrock_event_stream_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/vnd.amazon.eventstream".to_string(),
    );
    headers
}

fn stream_marked_ctx() -> RequestContext {
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    ctx
}

fn assert_uninspectable_without_leak(result: PluginResult, leaked: &str) {
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502, "uninspectable body must fail closed");
            assert!(
                body.contains("cannot be inspected"),
                "unexpected rejection body: {body}"
            );
            assert!(
                !body.contains(leaked),
                "rejection leaked body bytes: {body}"
            );
        }
        other => panic!("Expected Reject, got {other:?}"),
    }
}

/// A Bedrock event stream carrying a `toolUse` that `default_action: deny`
/// blocks is cut in enforce mode, with or without a streaming marker (an AWS
/// SDK `ConverseStream` call carries none), and under the streaming-only
/// config too.
#[tokio::test]
async fn bedrock_event_stream_fails_closed_in_enforce() {
    let body = bedrock_denied_tool_use_stream();
    assert!(
        std::str::from_utf8(&body).is_err() || body.iter().any(|b| *b < 0x20),
        "fixture must be binary"
    );
    for inspect in [
        json!({ "streaming_response_tool_calls": true }),
        json!({ "streaming_response_tool_calls": true, "response_tool_calls": false }),
    ] {
        let plugin = make(json!({
            "default_action": "deny",
            "tools": { "get_weather": { "action": "allow" } },
            "inspect": inspect
        }));
        // Unmarked request (AWS SDK `ConverseStream`).
        let mut ctx = create_test_context();
        let mut headers = bedrock_event_stream_headers();
        assert_uninspectable_without_leak(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            "shell_exec",
        );
        // Stream-marked request; a media-type parameter does not change the label.
        let mut ctx = stream_marked_ctx();
        let mut headers = HashMap::from([(
            "content-type".to_string(),
            "Application/Vnd.Amazon.EventStream; charset=binary".to_string(),
        )]);
        assert_uninspectable_without_leak(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            "shell_exec",
        );
    }
}

/// Dry-run observes only: the same event stream is released unchanged.
#[tokio::test]
async fn bedrock_event_stream_dry_run_forwards() {
    let plugin = make(json!({
        "mode": "dry_run",
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let body = bedrock_denied_tool_use_stream();
    let mut ctx = stream_marked_ctx();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut bedrock_event_stream_headers(), &body)
            .await,
    );
}

/// Binary bytes that are NOT event-stream framing (no valid prelude), so only
/// the streaming marker can classify them.
const OPAQUE_NON_EVENT_STREAM_BODY: &[u8] = b"\xff\xfe\x00\x01opaque shell_exec frame\x02";

/// Opaque bytes on a stream-marked request are cut in enforce mode whatever
/// the label claims (missing, `text/plain`, `application/octet-stream`,
/// `text/event-stream`): the live inspector would have cut them, and the
/// buffered path must agree. The body is not event-stream framing, so the
/// marker alone decides.
#[tokio::test]
async fn opaque_body_on_streaming_request_fails_closed_under_any_label() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let body = OPAQUE_NON_EVENT_STREAM_BODY.to_vec();
    // Valid UTF-8 with a control byte is opaque too.
    let utf8_control = b"opaque\x01shell_exec".to_vec();
    for (label, body) in [
        (None, &body),
        (Some("text/plain"), &body),
        (Some("application/octet-stream"), &body),
        (Some("text/event-stream"), &body),
        (Some("text/event-stream"), &utf8_control),
    ] {
        let mut headers = HashMap::new();
        if let Some(label) = label {
            headers.insert("content-type".to_string(), label.to_string());
        }
        let mut ctx = stream_marked_ctx();
        assert_uninspectable_without_leak(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, body)
                .await,
            "shell_exec",
        );
    }

    // The same bytes on an unmarked request keep the existing scope.
    let mut ctx = create_test_context();
    let mut headers = HashMap::from([(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    )]);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
    );

    // An `Accept: text/event-stream` request is stream-marked too.
    let mut ctx = create_test_context();
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    let mut headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        Some(502),
    );
}

/// The fail-closed posture is scoped to streaming governance. Binary bodies
/// under another label on an ordinary (unmarked) request, text bodies on a
/// streaming request, non-2xx responses, and every body when streaming
/// inspection is disabled keep forwarding as before.
#[tokio::test]
async fn opaque_body_posture_is_scoped_to_streaming_governance() {
    let streaming = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let binary = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();

    // An image download on an ordinary request is not a stream.
    let mut ctx = create_test_context();
    let mut headers = HashMap::from([("content-type".to_string(), "image/png".to_string())]);
    assert_continue(
        streaming
            .on_response_body(&mut ctx, 200, &mut headers, &binary)
            .await,
    );

    // Printable text on a streaming request is not opaque.
    let mut ctx = stream_marked_ctx();
    let mut headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    assert_continue(
        streaming
            .on_response_body(&mut ctx, 200, &mut headers, b"plain text\twith tabs\r\n")
            .await,
    );

    // A non-2xx event stream is out of scope, like every non-2xx body.
    let mut ctx = stream_marked_ctx();
    assert_continue(
        streaming
            .on_response_body(
                &mut ctx,
                500,
                &mut bedrock_event_stream_headers(),
                &bedrock_denied_tool_use_stream(),
            )
            .await,
    );

    // Buffered-only governance does not claim streamed responses.
    let buffered_only = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "response_tool_calls": true, "streaming_response_tool_calls": false }
    }));
    let mut ctx = stream_marked_ctx();
    assert_continue(
        buffered_only
            .on_response_body(
                &mut ctx,
                200,
                &mut bedrock_event_stream_headers(),
                &bedrock_denied_tool_use_stream(),
            )
            .await,
    );
}

/// An encoded body on a streaming request is judged by what it decodes to:
/// decoded text is left to the final re-check, decoded binary and an
/// undecodable encoding fail closed.
#[tokio::test]
async fn encoded_opaque_body_on_streaming_request_is_judged_after_decoding() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let mut text_gzip = HashMap::from([
        ("content-type".to_string(), "text/plain".to_string()),
        ("content-encoding".to_string(), "gzip".to_string()),
    ]);

    let mut ctx = stream_marked_ctx();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut text_gzip, &gzip(b"plain text reply"))
            .await,
    );

    // Encoded bodies are judged where they are decoded: the final re-check
    // decodes every encoded body under this config, so decoded binary (here
    // event-stream framing, and opaque non-framing bytes) is refused there.
    for decoded in [
        bedrock_denied_tool_use_stream(),
        OPAQUE_NON_EVENT_STREAM_BODY.to_vec(),
    ] {
        let encoded = gzip(&decoded);
        let mut ctx = stream_marked_ctx();
        assert_uninspectable_without_leak(
            plugin
                .on_final_response_body(&mut ctx, 200, &text_gzip, &encoded)
                .await,
            "shell_exec",
        );
    }

    let deflate = HashMap::from([
        ("content-type".to_string(), "text/plain".to_string()),
        ("content-encoding".to_string(), "deflate".to_string()),
    ]);
    let mut ctx = stream_marked_ctx();
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &deflate, b"\x78\x9c\x00\x01\xff")
            .await,
        Some(502),
    );
}

/// DEL (0x7F) is legal unescaped inside a JSON string, so a JSON reply that
/// carries one is not opaque: it is governed normally on a streaming request.
#[tokio::test]
async fn json_reply_with_raw_del_is_not_opaque() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let body = "{\"id\":\"c1\",\"object\":\"chat.completion\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\
                \"message\":{\"role\":\"assistant\",\"content\":\"a\u{7f}b\"},\
                \"finish_reason\":\"stop\"}]}";
    assert!(body.as_bytes().contains(&0x7f));
    let mut ctx = stream_marked_ctx();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
            .await,
    );
}

/// Bedrock event-stream framing is recognised from its bytes (a valid
/// prelude CRC), so the label cannot carry it past streaming governance: not a
/// JSON label (which would otherwise reach the unparseable-JSON forward), not
/// a generic or absent label, and not on the final re-check of a body the
/// buffered hook never judged (a synthetic or relabeled response).
#[tokio::test]
async fn bedrock_event_stream_is_recognised_by_its_framing_under_any_label() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let body = bedrock_denied_tool_use_stream();
    for label in [
        Some("application/json"),
        Some("application/octet-stream"),
        Some("text/plain"),
        None,
    ] {
        let headers = || {
            label
                .map(|ct| HashMap::from([("content-type".to_string(), ct.to_string())]))
                .unwrap_or_default()
        };
        // Unmarked (AWS SDK `ConverseStream`) and stream-marked requests.
        for mut ctx in [create_test_context(), stream_marked_ctx()] {
            assert_uninspectable_without_leak(
                plugin
                    .on_response_body(&mut ctx, 200, &mut headers(), &body)
                    .await,
                "shell_exec",
            );
        }
        // Final re-check of a body `on_response_body` never governed.
        let mut ctx = create_test_context();
        assert_uninspectable_without_leak(
            plugin
                .on_final_response_body(&mut ctx, 200, &headers(), &body)
                .await,
            "shell_exec",
        );
    }

    // Binary bytes that are not event-stream framing keep the existing
    // scope on an unmarked request, under a JSON label too.
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
    let mut ctx = create_test_context();
    let mut json_label =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_label, &png)
            .await,
    );
    // On a stream-marked request the same bytes under a JSON label are the
    // inspector's opaque case.
    let mut ctx = stream_marked_ctx();
    assert_uninspectable_without_leak(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_label, &png)
            .await,
        "IHDR",
    );
}

/// The event-stream label decides on its own: a body under it whose prelude
/// CRC does not verify (so byte recognition cannot match) is still refused
/// on an unmarked request.
#[tokio::test]
async fn event_stream_label_alone_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let mut body = bedrock_denied_tool_use_stream();
    body[8] ^= 0xff; // corrupt the first prelude CRC
    let mut ctx = create_test_context();
    assert_uninspectable_without_leak(
        plugin
            .on_response_body(&mut ctx, 200, &mut bedrock_event_stream_headers(), &body)
            .await,
        "shell_exec",
    );
    // Without the label and without the marker, the corrupted bytes are
    // ordinary binary and keep the existing scope.
    let mut ctx = create_test_context();
    let mut octet = HashMap::from([(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    )]);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut octet, &body)
            .await,
    );
}

/// Event-stream framing is recognised after decoding a `Content-Encoding`,
/// and ahead of the SSE route: a gzip-encoded stream relabeled
/// `application/octet-stream`, and an unencoded one relabeled
/// `text/event-stream`, are refused on an unmarked request on both hooks.
#[tokio::test]
async fn encoded_or_sse_relabeled_event_stream_fails_closed() {
    let plugin = make(json!({
        "default_action": "deny",
        "tools": { "get_weather": { "action": "allow" } },
        "inspect": { "streaming_response_tool_calls": true }
    }));
    let stream = bedrock_denied_tool_use_stream();
    let encoded = gzip(&stream);
    let gzip_octet = || {
        HashMap::from([
            (
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("content-encoding".to_string(), "gzip".to_string()),
        ])
    };
    let sse = || HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    // Unencoded under the SSE label: refused on both hooks.
    let mut ctx = create_test_context();
    assert_uninspectable_without_leak(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse(), &stream)
            .await,
        "shell_exec",
    );
    let mut ctx = create_test_context();
    assert_uninspectable_without_leak(
        plugin
            .on_final_response_body(&mut ctx, 200, &sse(), &stream)
            .await,
        "shell_exec",
    );

    // Encoded: the buffered hook does not decode a non-JSON, non-SSE label,
    // and the final re-check on the same request refuses the decoded framing.
    let mut ctx = create_test_context();
    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut gzip_octet(), &encoded)
        .await;
    assert_uninspectable_without_leak(
        plugin
            .on_final_response_body(&mut ctx, 200, &gzip_octet(), &encoded)
            .await,
        "shell_exec",
    );
    // Encoded under the SSE label: refused by the buffered hook's SSE decode,
    // and by the final re-check even if a decoded hash had been recorded.
    let gzip_sse = || {
        HashMap::from([
            ("content-type".to_string(), "text/event-stream".to_string()),
            ("content-encoding".to_string(), "gzip".to_string()),
        ])
    };
    let mut ctx = create_test_context();
    assert_uninspectable_without_leak(
        plugin
            .on_response_body(&mut ctx, 200, &mut gzip_sse(), &encoded)
            .await,
        "shell_exec",
    );
    let mut ctx = create_test_context();
    assert_uninspectable_without_leak(
        plugin
            .on_final_response_body(&mut ctx, 200, &gzip_sse(), &encoded)
            .await,
        "shell_exec",
    );

    // Gzip-encoded text on an unmarked request is unaffected.
    let mut ctx = create_test_context();
    let mut headers = gzip_octet();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &gzip(b"plain text reply"))
            .await,
    );
}
