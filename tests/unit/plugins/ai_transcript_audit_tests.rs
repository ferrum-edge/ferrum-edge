//! Unit tests for the `ai_transcript_audit` plugin.
//!
//! Config-validation and metadata-emission tests drive the plugin hooks
//! directly. Record-content tests point the HTTP sink at a `wiremock` server
//! and assert on the captured batch (matching the `ai_federation` test style).

use async_trait::async_trait;
use bytes::Bytes;
use ferrum_edge::_test_support::{
    clone_log_metadata, set_response_presentation_policy_digest_for_test,
    stamp_original_response_metadata_for_test,
};
use ferrum_edge::config::types::DEFAULT_NAMESPACE;
use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, PoolConfig};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::plugins::ai_tool_governor::AiToolGovernor;
use ferrum_edge::plugins::ai_transcript_audit::{
    AI_TRANSCRIPT_AUDIT_CAPTURE_KEYS, AI_TRANSCRIPT_AUDIT_CONFIG_KEYS,
    AI_TRANSCRIPT_AUDIT_CUSTOM_PATTERN_KEYS, AI_TRANSCRIPT_AUDIT_LIMITS_KEYS,
    AI_TRANSCRIPT_AUDIT_PRIVACY_KEYS, AI_TRANSCRIPT_AUDIT_REDACTION_KEYS,
    AI_TRANSCRIPT_AUDIT_SAMPLING_KEYS, AI_TRANSCRIPT_AUDIT_SINK_KEYS, AiTranscriptAudit,
    HARD_MAX_CAPTURE_BYTES_AGGREGATE, HARD_MAX_GRPC_MAX_MESSAGE_BYTES, HARD_MAX_GRPC_MAX_MESSAGES,
    HARD_MAX_REQUEST_BYTES, HARD_MAX_RESPONSE_BYTES, HARD_MAX_STREAM_CAPTURE_BYTES,
    MAX_MODEL_BYTES, MAX_TOOL_NAME_BYTES, MAX_TOOL_NAMES, MAX_TOOL_NAMES_AGGREGATE_BYTES,
    accounted_record_bytes, max_retained_record_bytes, max_serialized_record_bytes, snapshots,
};
use ferrum_edge::plugins::request_deduplication::RequestDeduplication;
use ferrum_edge::plugins::utils::ai_pii::PiiRedactor;
use ferrum_edge::plugins::utils::sink_loss::{SinkLossReason, dropped_total};
use ferrum_edge::plugins::{
    HTTP_GRPC_PROTOCOLS, HTTP_ONLY_PROTOCOLS, Plugin, PluginFailurePolicy, PluginHttpClient,
    PluginResult, ProxyProtocol, RequestContext, ResponseStreamAction, ResponseStreamInspector,
    ResponseStreamInspectorStage, chain_response_stream_inspectors,
    create_response_stream_inspector, plugin_failure_policy, priority, validate_plugin_config,
};
use ferrum_edge::proxy::deferred_log::{BodyOutcome, run_response_stream_termination_hooks};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::plugin_utils::{
    create_test_proxy, create_test_transaction_summary, read_http11_request_headers,
};
use crate::unit::env_lock::EnvGuard;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A `PluginHttpClient` whose egress policy allows loopback, so a wiremock sink
/// at `127.0.0.1` passes construction-time SSRF screening.
fn loopback_http_client() -> PluginHttpClient {
    let backend_allow_ips = BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both);
    let dns_config = DnsConfig {
        backend_allow_ips: backend_allow_ips.clone(),
        ..Default::default()
    };
    PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(dns_config),
        1000,
        0,
        100,
        false,
        None,
        Arc::new(Vec::new()),
        DEFAULT_NAMESPACE,
        backend_allow_ips,
        Arc::new(Vec::new()),
        0,
    )
}

fn json_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers
}

fn content_type_headers(content_type: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    headers
}

fn make_ctx() -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    // Stand in for the protocol entry path's plugin-cache presentation digest
    // so dedup can retain a finalized representation under a provable policy.
    set_response_presentation_policy_digest_for_test(&mut ctx, Some([0x5a; 32]));
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx
}

/// Build this instance's response-stream inspector through the core wrapper the
/// proxy uses: stream selection runs first, then the factory with the
/// request-owned terminal handoff attached. The inspector publishes its capture
/// into that handoff when it drops, so a test drops it before calling
/// `on_response_stream_terminated`.
fn audit_stream_inspector(
    plugin: &Arc<AiTranscriptAudit>,
    ctx: &mut RequestContext,
    response_status: u16,
    content_type: Option<&str>,
) -> Option<Box<dyn ResponseStreamInspector>> {
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    create_response_stream_inspector(&plugins, ctx, response_status, content_type)
}

fn ai_request_body() -> &'static [u8] {
    br#"{"model":"gpt-4o","messages":[{"role":"user","content":"my ssn is 123-45-6789"}]}"#
}

/// An AI request that asks for an SSE response (`stream: true`), so staging
/// publishes the shared `ai_transcript_audit.stream_request` marker.
fn stream_request_body() -> &'static [u8] {
    br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#
}

/// Config with an HTTP sink pointed at `endpoint`, plus caller overrides merged
/// over the top-level object.
fn config_with_sink(endpoint: &str, overrides: Value) -> Value {
    let mut config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
        }
    });
    if let (Some(base), Some(extra)) = (config.as_object_mut(), overrides.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    config
}

/// Poll the mock server until it has received a batch, then return the records.
async fn wait_for_records(server: &MockServer) -> Vec<Value> {
    for _ in 0..60 {
        if let Some(requests) = server.received_requests().await
            && let Some(last) = requests.last()
            && let Ok(body) = serde_json::from_slice::<Value>(&last.body)
            && let Some(records) = body.as_array()
        {
            return records.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Vec::new()
}

async fn wait_for_total_records(server: &MockServer, expected: usize) -> Vec<Value> {
    for _ in 0..100 {
        let mut records = Vec::new();
        if let Some(requests) = server.received_requests().await {
            for request in requests {
                if let Ok(Value::Array(batch)) = serde_json::from_slice::<Value>(&request.body) {
                    records.extend(batch);
                }
            }
        }
        if records.len() >= expected {
            return records;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Vec::new()
}

async fn received_records(server: &MockServer) -> Vec<Value> {
    let mut records = Vec::new();
    if let Some(requests) = server.received_requests().await {
        for request in requests {
            if let Ok(Value::Array(batch)) = serde_json::from_slice::<Value>(&request.body) {
                records.extend(batch);
            }
        }
    }
    records
}

async fn mock_sink() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
trait AuditBufferedResponseTestExt {
    async fn capture_final_response_body(
        &self,
        ctx: &mut RequestContext,
        status: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult;
}

#[async_trait]
impl AuditBufferedResponseTestExt for AiTranscriptAudit {
    async fn capture_final_response_body(
        &self,
        ctx: &mut RequestContext,
        status: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let result = self
            .on_final_response_body(ctx, status, headers, body)
            .await;
        match &result {
            PluginResult::Continue => {
                self.on_response_committed(ctx, status, headers, body).await;
            }
            PluginResult::Reject {
                status_code,
                body,
                headers,
            } => {
                self.on_response_committed(ctx, *status_code, headers, body.as_bytes())
                    .await;
            }
            PluginResult::RejectBinary {
                status_code,
                body,
                headers,
            } => {
                self.on_response_committed(ctx, *status_code, headers, body)
                    .await;
            }
        }
        result
    }
}

/// Drive request + response capture for `body`/`resp_body`, return emitted records.
async fn capture_roundtrip(config_overrides: Value, resp_body: &[u8]) -> Vec<Value> {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, config_overrides),
        loopback_http_client(),
    )
    .expect("valid config");
    // Live delivery fixtures must stage then commit the deferred batching worker.
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, resp_body)
        .await;
    wait_for_records(&server).await
}

/// A request path that embeds an email and a token in its segments — the kind of
/// sensitive material issue #3068 must not export by default.
const SENSITIVE_PATH: &str = "/users/alice@example.com/reset/SECRET-9f1c";

/// `make_ctx` with a caller-chosen path and an optional matched proxy (whose
/// `listen_path` is `/test`, the route identifier `path_mode: template` exports).
fn ctx_with_path(path: &str, with_proxy: bool) -> RequestContext {
    let mut ctx = make_ctx();
    ctx.path = path.to_string();
    if with_proxy {
        ctx.matched_proxy = Some(Arc::new(create_test_proxy()));
    }
    ctx
}

/// Drive a buffered request+response roundtrip over `ctx`, returning the records.
async fn capture_roundtrip_over_ctx(
    config_overrides: Value,
    mut ctx: RequestContext,
) -> Vec<Value> {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, config_overrides),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    wait_for_records(&server).await
}

// ---------------------------------------------------------------------------
// Metadata + protocol
// ---------------------------------------------------------------------------

#[tokio::test]
async fn name_priority_and_protocols() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "ai_transcript_audit");
    assert_eq!(plugin.priority(), priority::AI_TRANSCRIPT_AUDIT);
    assert_eq!(plugin.priority(), 2740);
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(plugin.requires_response_committed_hook());
    // Privacy and fail-closed sink typos must reject the candidate generation so
    // reload keeps the last-known-good audit instance. Runtime fail-closed
    // capture remains the explicit on_sink_error/on_buffer_full=reject config.
    assert_eq!(
        plugin_failure_policy("ai_transcript_audit"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["audit.example.com".to_string()]
    );
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn config_must_be_object() {
    let err = AiTranscriptAudit::new(&json!("nope"), loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("must be an object"), "got: {err}");
}

#[tokio::test]
async fn sink_is_required() {
    let err = AiTranscriptAudit::new(&json!({ "mode": "redacted_body" }), loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(
        err.contains("`sink` configuration is required"),
        "got: {err}"
    );
}

#[tokio::test]
async fn full_body_requires_explicit_opt_in() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "mode": "full_body" }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("allow_full_body"), "got: {err}");

    // With the opt-in it constructs.
    let ok = config_with_sink(
        "https://audit.example.com/x",
        json!({ "mode": "full_body", "allow_full_body": true }),
    );
    assert!(AiTranscriptAudit::new(&ok, loopback_http_client()).is_ok());
}

#[tokio::test]
async fn invalid_mode_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "mode": "everything" }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("`mode` must be one of"), "got: {err}");
}

#[tokio::test]
async fn all_captures_disabled_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "capture": { "request": false, "response": false, "streaming_response": false } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("at least one of"), "got: {err}");
}

#[tokio::test]
async fn sampling_rate_out_of_range_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "sampling": { "rate": 1.5 } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("sampling.rate"), "got: {err}");
}

#[tokio::test]
async fn zero_limit_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "limits": { "max_request_bytes": 0 } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("max_request_bytes"), "got: {err}");
}

#[tokio::test]
async fn invalid_on_buffer_full_rejected() {
    let config = json!({
        "sink": { "type": "http", "endpoint_url": "https://audit.example.com/x", "on_buffer_full": "explode" }
    });
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("on_buffer_full"), "got: {err}");
}

#[tokio::test]
async fn invalid_custom_regex_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "redaction": { "custom_patterns": [{ "name": "bad", "regex": "([" }] } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("custom redaction pattern"), "got: {err}");
}

#[tokio::test]
async fn unknown_builtin_pattern_rejected() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "redaction": { "builtins": ["not_a_real_pattern"] } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(
        err.contains("unknown built-in redaction pattern"),
        "got: {err}"
    );
}

#[tokio::test]
async fn non_http_sink_scheme_rejected() {
    let config = json!({
        "sink": { "type": "http", "endpoint_url": "ftp://audit.example.com/x" }
    });
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("http:// or https://"), "got: {err}");
}

#[tokio::test]
async fn cleartext_sink_requires_explicit_loopback_only_opt_in() {
    for config in [
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "http://127.0.0.1:9001/audit"
            }
        }),
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "http://collector.example.com/audit",
                "allow_insecure_loopback": true
            }
        }),
        // A name never proves the collector is on this machine: DNS overrides
        // and the resolver decide where `localhost` connects (#6659).
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "http://localhost:9001/audit",
                "allow_insecure_loopback": true
            }
        }),
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "http://collector.localhost:9001/audit",
                "allow_insecure_loopback": true
            }
        }),
        // The URL parser ignores surrounding whitespace and embedded
        // tabs/newlines, so the scheme is judged on the parsed URL, not on the
        // configured spelling.
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": " http://collector.example.com/audit"
            }
        }),
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": " http://localhost:9001/audit",
                "allow_insecure_loopback": true
            }
        }),
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "ht\ttp://collector.example.com/audit"
            }
        }),
    ] {
        let err = AiTranscriptAudit::new(&config, loopback_http_client())
            .err()
            .expect("cleartext policy must reject");
        assert!(
            err.contains("https://") || err.contains("loopback"),
            "got: {err}"
        );
    }

    let loopback = json!({
        "sink": {
            "type": "http",
            "endpoint_url": "http://[::1]:9001/audit",
            "allow_insecure_loopback": true
        }
    });
    assert!(
        AiTranscriptAudit::new(&loopback, loopback_http_client()).is_ok(),
        "explicit IPv6 loopback cleartext should remain available for local development"
    );
    for endpoint in [
        "http://127.1:9001/audit",
        "http://[0:0:0:0:0:0:0:1]:9001/audit",
    ] {
        let config = json!({
            "sink": {
                "type": "http",
                "endpoint_url": endpoint,
                "allow_insecure_loopback": true
            }
        });
        assert!(
            AiTranscriptAudit::new(&config, loopback_http_client()).is_ok(),
            "URL-normalized loopback IP literal {endpoint} stays admitted"
        );
    }
}

#[tokio::test]
async fn rejects_multiple_unknown_root_keys_sorted_with_suggestions() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({
            "zzz_unknown": true,
            "allow_full_bod": true,
            "aaa_unknown": false
        }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("unknown root keys must fail closed");
    assert!(err.contains("unknown configuration key"), "got: {err}");
    assert!(
        err.contains("\"config.aaa_unknown\"")
            && err.contains("\"config.allow_full_bod\"")
            && err.contains("\"config.zzz_unknown\""),
        "got: {err}"
    );
    let aaa = err.find("\"config.aaa_unknown\"").expect("aaa path");
    let allow = err.find("\"config.allow_full_bod\"").expect("allow path");
    let zzz = err.find("\"config.zzz_unknown\"").expect("zzz path");
    assert!(
        aaa < allow && allow < zzz,
        "unknown keys must be sorted: {err}"
    );
    assert!(
        err.contains("did you mean `allow_full_body`"),
        "typo should suggest allow_full_body: {err}"
    );
}

#[tokio::test]
async fn rejects_privacy_capture_sampling_redaction_limits_and_fail_posture_typos() {
    for (overrides, needle, suggestion) in [
        (
            json!({ "privacy": { "include_consumer_usernme": false } }),
            "config.privacy.include_consumer_usernme",
            Some("include_consumer_username"),
        ),
        (
            json!({ "capture": { "respose": false } }),
            "config.capture.respose",
            Some("response"),
        ),
        (
            json!({ "sampling": { "always_capture_on_guardrai": false } }),
            "config.sampling.always_capture_on_guardrai",
            Some("always_capture_on_guardrail"),
        ),
        (
            json!({ "redaction": { "hash_secre": "fleet-stable-hmac-key-0123456789ab" } }),
            "config.redaction.hash_secre",
            Some("hash_secret"),
        ),
        (
            json!({ "limits": { "max_request_byte": 1024 } }),
            "config.limits.max_request_byte",
            Some("max_request_bytes"),
        ),
        (
            json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": "https://audit.example.com/x",
                    "on_sink_eror": "reject"
                }
            }),
            "config.sink.on_sink_eror",
            Some("on_sink_error"),
        ),
        (
            json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": "https://audit.example.com/x",
                    "on_buffer_ful": "reject"
                }
            }),
            "config.sink.on_buffer_ful",
            Some("on_buffer_full"),
        ),
        (
            json!({
                "redaction": {
                    "custom_patterns": [{
                        "name": "internal_id",
                        "regex": "CUST-[0-9]+",
                        "flagz": "i"
                    }]
                }
            }),
            "config.redaction.custom_patterns[0].flagz",
            None,
        ),
    ] {
        let config = if overrides.get("sink").is_some() {
            overrides
        } else {
            config_with_sink("https://audit.example.com/x", overrides)
        };
        let err = AiTranscriptAudit::new(&config, loopback_http_client())
            .err()
            .expect("security-relevant typo must fail closed");
        assert!(
            err.contains("unknown configuration key"),
            "missing unknown-key wording for {needle}: {err}"
        );
        assert!(
            err.contains(&format!("{needle:?}")),
            "error did not identify {needle}: {err}"
        );
        if let Some(suggestion) = suggestion {
            assert!(
                err.contains(&format!("did you mean `{suggestion}`")),
                "expected suggestion {suggestion} for {needle}: {err}"
            );
        }
    }
}

#[tokio::test]
async fn null_optional_nested_objects_keep_defaults_and_custom_headers_stay_free_form() {
    let config = json!({
        "mode": null,
        "allow_full_body": null,
        "capture": null,
        "sampling": null,
        "redaction": null,
        "limits": null,
        "privacy": null,
        "sink": {
            "type": "http",
            "endpoint_url": "https://audit.example.com/x",
            "custom_headers": {
                "Authorization": "Bearer ${secret:AUDIT_TOKEN}",
                "X-Custom-Collector": "fleet-a"
            },
            "retry_delay_ms": 250
        }
    });
    assert!(
        AiTranscriptAudit::new(&config, loopback_http_client()).is_ok(),
        "null nested objects and free-form custom_headers must remain valid"
    );
}

#[test]
fn shared_admission_rejects_unknown_keys_and_uses_keep_last_known_good() {
    let err = validate_plugin_config(
        "ai_transcript_audit",
        &json!({
            "privacy": { "include_consumer_usernme": false },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x"
            }
        }),
    )
    .expect_err("shared admission must reject privacy typo");
    assert!(
        err.contains("config.privacy.include_consumer_usernme"),
        "got: {err}"
    );
    assert_eq!(
        plugin_failure_policy("ai_transcript_audit"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
}

#[test]
fn accepted_config_key_sets_are_exported_for_schema_parity() {
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_CONFIG_KEYS,
        &[
            "mode",
            "allow_full_body",
            "capture",
            "sampling",
            "redaction",
            "limits",
            "privacy",
            "sink",
            "grpc",
        ]
    );
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_CAPTURE_KEYS,
        &[
            "request",
            "response",
            "streaming_response",
            "headers",
            "tool_calls",
            "stream_hash",
            "mcp_tool_calls",
            "mcp_arguments",
            "mcp_endpoint_path",
        ]
    );
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_SAMPLING_KEYS,
        &[
            "rate",
            "always_capture_on_guardrail",
            "always_capture_on_error",
            "max_records_per_minute",
        ]
    );
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_REDACTION_KEYS,
        &[
            "builtins",
            "custom_patterns",
            "placeholder",
            "hash_redacted_values",
            "hash_secret",
        ]
    );
    assert_eq!(AI_TRANSCRIPT_AUDIT_CUSTOM_PATTERN_KEYS, &["name", "regex"]);
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_LIMITS_KEYS,
        &[
            "max_request_bytes",
            "max_response_bytes",
            "max_stream_capture_bytes",
            "max_redaction_scan_bytes",
            "max_entry_bytes",
            "buffer_max_bytes",
            "max_stream_reservation_secs",
        ]
    );
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_PRIVACY_KEYS,
        &[
            "include_consumer_username",
            "include_client_ip",
            "include_raw_headers",
            "path_mode",
        ]
    );
    assert_eq!(
        AI_TRANSCRIPT_AUDIT_SINK_KEYS,
        &[
            "type",
            "endpoint_url",
            "allow_insecure_loopback",
            "custom_headers",
            "batch_size",
            "flush_interval_ms",
            "buffer_capacity",
            "max_retries",
            "retry_delay_ms",
            "on_buffer_full",
            "on_sink_error",
            "ack_policy",
            "ack_max_bytes",
            "ack_timeout_ms",
        ]
    );
}

// ---------------------------------------------------------------------------
// Request-side metadata emission
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ai_request_sets_candidate_metadata() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    assert!(ctx.metadata.contains_key("ai_transcript_audit.record_id"));
    let hash = ctx
        .metadata
        .get("ai_transcript_audit.request_hash")
        .expect("request hash");
    assert_eq!(hash.len(), 64, "hmac-sha256 hex should be 64 chars");
    // The raw SSN must never appear in the transaction-log metadata.
    for value in ctx.metadata.values() {
        assert!(
            !value.contains("123-45-6789"),
            "PII leaked into metadata: {value}"
        );
    }
}

#[tokio::test]
async fn batches_and_completions_without_a_prompt_are_candidates() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let request = json!({"messages": [{"role": "user", "content": "SSN 123-45-6789"}]});
    for (body, candidate) in [
        (
            json!({"requests": [{"custom_id": "a", "params": request}]}),
            "true",
        ),
        (
            json!({"batch": {"input_config": {"requests": {"requests": [{"request": request}]}}}}),
            "true",
        ),
        // An unrelated list of the same name is not a batch.
        (json!({"requests": [{"id": 1}]}), "false"),
        // A completion request may carry its text beside the prompt only.
        (
            json!({"input_prefix": "SSN 123-45-6789", "input_suffix": ""}),
            "true",
        ),
        (json!({"suffix": "SSN 123-45-6789"}), "false"),
    ] {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                body.to_string().as_bytes(),
            )
            .await;
        assert_eq!(
            ctx.metadata
                .get("ai_transcript_audit.candidate")
                .map(String::as_str),
            Some(candidate),
            "{body}"
        );
        for value in ctx.metadata.values() {
            assert!(!value.contains("123-45-6789"), "{value}");
        }
    }
}

/// Some backends accept a member name in another letter case, so such a request
/// is recorded too.
#[tokio::test]
async fn requests_with_member_names_in_another_letter_case_are_candidates() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    for (body, candidate, streamed) in [
        (json!({"model": "m", "Messages": []}), "true", false),
        (
            json!({"Prompt": "SSN 123-45-6789", "Stream": true}),
            "true",
            true,
        ),
        (json!({"messages": [], "Stream": true}), "true", true),
        (json!({"OrderId": 42, "User": "a"}), "false", false),
    ] {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                body.to_string().as_bytes(),
            )
            .await;
        let metadata = |key: &str| ctx.metadata.get(key).map(String::as_str);
        assert_eq!(
            metadata("ai_transcript_audit.candidate"),
            Some(candidate),
            "{body}"
        );
        assert_eq!(
            metadata("ai_transcript_audit.stream_request") == Some("true"),
            streamed,
            "{body}"
        );
        for value in ctx.metadata.values() {
            assert!(!value.contains("123-45-6789"), "{value}");
        }
    }
}

#[tokio::test]
async fn non_ai_json_is_not_a_candidate() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, br#"{"order_id":42,"total":9.99}"#)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );
    assert!(!ctx.metadata.contains_key("ai_transcript_audit.record_id"));
}

#[tokio::test]
async fn non_candidate_json_does_not_request_response_buffering() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_body".to_string(), r#"{"order_id":42}"#.to_string());
    let mut headers = json_headers();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );
    assert!(
        !plugin.should_buffer_response_body(&ctx),
        "explicit candidate=false must suppress the JSON fallback"
    );
}

#[tokio::test]
async fn before_proxy_reads_live_header_argument() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    ctx.headers.clear();
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(ai_request_body().to_vec()).unwrap(),
    );
    let mut headers = json_headers();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn final_request_body_rechecks_after_non_candidate_pretransform_body() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_body".to_string(), r#"{"order_id":42}"#.to_string());
    let mut proxy_headers = json_headers();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );

    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    assert!(ctx.metadata.contains_key("ai_transcript_audit.record_id"));
}

#[tokio::test]
async fn final_request_body_drops_stale_candidate_after_ai_is_transformed_away() {
    for final_body in [
        br#"{"order_id":42}"#.as_slice(),
        br#"{"messages":"#.as_slice(),
    ] {
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(
                "https://audit.example.com/x",
                json!({ "capture": { "streaming_response": true } }),
            ),
            loopback_http_client(),
        )
        .unwrap();
        let plugin = Arc::new(plugin);
        let mut ctx = make_ctx();
        ctx.metadata.insert(
            "request_body".to_string(),
            String::from_utf8(ai_request_body().to_vec()).unwrap(),
        );
        let mut headers = json_headers();
        plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_eq!(
            ctx.metadata
                .get("ai_transcript_audit.candidate")
                .map(String::as_str),
            Some("true")
        );

        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, final_body)
            .await;
        assert_eq!(
            ctx.metadata
                .get("ai_transcript_audit.candidate")
                .map(String::as_str),
            Some("false")
        );
        assert!(!plugin.forces_reqwest_dispatch(&ctx));
        assert!(
            audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream")).is_none()
        );
    }
}

#[tokio::test]
async fn staging_has_a_hard_bound_and_uses_configured_fail_closed_overload_behavior() {
    let saturated_server = mock_sink().await;
    let saturated_endpoint = format!("{}/ingest", saturated_server.uri());
    // `batch_size: 1` on the shortest admitted flush interval: any record this
    // instance leaks reaches `saturated_server` within one flush cycle, so the
    // emptiness assertion at the end of this test cannot be satisfied merely by
    // a slow default flush (batch 50 / 1000 ms).
    let plugin = AiTranscriptAudit::new(
        &json!({
            "mode": "metadata_only",
            "capture": {
                "request": true,
                "response": true,
                "streaming_response": true
            },
            "sampling": {
                "rate": 0.0,
                "always_capture_on_guardrail": false,
                "always_capture_on_error": false
            },
            "sink": {
                "type": "http",
                "endpoint_url": saturated_endpoint,
                "allow_insecure_loopback": true,
                "batch_size": 1,
                "flush_interval_ms": 100,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    for index in 0..4096 {
        let mut ctx = make_ctx();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "staging slot {index} should be admitted"
        );
    }

    let mut overflow = make_ctx();
    let result = plugin
        .on_final_request_body_with_context(&mut overflow, &headers, ai_request_body())
        .await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        overflow
            .metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected")
    );
    assert_eq!(
        overflow
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );
    let overflow_log_metadata = clone_log_metadata(&overflow);
    assert_eq!(
        overflow_log_metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected"),
        "staging saturation must remain visible in transaction logs"
    );
    assert!(
        !overflow_log_metadata.contains_key("ai_transcript_audit.candidate"),
        "internal candidate state must still be removed"
    );

    let peer_server = mock_sink().await;
    let peer_endpoint = format!("{}/ingest", peer_server.uri());
    let peer = AiTranscriptAudit::new(
        &config_with_sink(
            &peer_endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let peer = Arc::new(peer);
    peer.start_background_tasks().expect("live start");
    peer.commit_background_tasks();
    let mut peer_overflow = make_ctx();
    assert!(matches!(
        peer.on_final_request_body_with_context(&mut peer_overflow, &headers, ai_request_body(),)
            .await,
        PluginResult::Continue
    ));
    assert!(peer.forces_reqwest_dispatch(&peer_overflow));

    let result = plugin
        .on_final_request_body_with_context(&mut peer_overflow, &headers, ai_request_body())
        .await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        peer_overflow
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a saturated instance must not erase a peer instance's staged candidate"
    );
    assert!(peer.forces_reqwest_dispatch(&peer_overflow));
    assert!(
        !plugin.should_buffer_response_body(&peer_overflow),
        "a saturated instance must not buffer a response for a peer's candidate"
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&peer_overflow),
        "a saturated instance must not force reqwest dispatch for a peer's stream candidate"
    );
    assert!(
        audit_stream_inspector(&plugin, &mut peer_overflow, 200, Some("text/event-stream"))
            .is_none(),
        "a saturated instance must not tee a peer's stream"
    );
    // Borrowed peer `sample_hit` must not reopen stream selection on the
    // saturated instance (the residual `MD_SAMPLE_HIT` fallback hazard).
    peer_overflow.metadata.insert(
        "ai_transcript_audit.sample_hit".to_string(),
        "true".to_string(),
    );
    assert!(
        audit_stream_inspector(&plugin, &mut peer_overflow, 200, Some("text/event-stream"))
            .is_none(),
        "shared sample_hit must not authorize a saturated instance to tee"
    );
    plugin
        .capture_final_response_body(
            &mut peer_overflow,
            200,
            &headers,
            br#"{"choices":[{"message":{"content":"ok"}}]}"#,
        )
        .await;
    plugin
        .on_response_stream_terminated(&mut peer_overflow, 200, &BodyOutcome::success(0))
        .await;
    assert!(
        peer.forces_reqwest_dispatch(&peer_overflow),
        "peer must retain its staging commit capability after saturated response hooks"
    );
    assert!(
        audit_stream_inspector(&peer, &mut peer_overflow, 200, Some("text/event-stream")).is_some(),
        "peer must still be able to tee its own staged stream"
    );
    let mut still_saturated = make_ctx();
    assert!(
        matches!(
            plugin
                .on_final_request_body_with_context(
                    &mut still_saturated,
                    &headers,
                    ai_request_body()
                )
                .await,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "saturated instance must remain at the 4096-entry bound"
    );

    // `request_rejected_for_sink` can preserve a prior "rejected" stamp even
    // across a successful enqueue, so non-emission has to be proven at the sink.
    // The peer's OWN commit is the positive control: waiting for its record to
    // land proves the export pipeline is live and that at least one flush cycle
    // elapsed on both identically configured (`batch_size: 1`,
    // `flush_interval_ms: 100`) background workers. Only then does an empty
    // `saturated_server` mean the saturated instance emitted nothing, rather
    // than that nothing had flushed yet.
    peer.capture_final_response_body(
        &mut peer_overflow,
        200,
        &headers,
        br#"{"choices":[{"message":{"content":"ok"}}]}"#,
    )
    .await;
    assert_eq!(
        wait_for_records(&peer_server).await.len(),
        1,
        "the peer that owns the staging entry must export exactly one record"
    );
    assert!(
        saturated_server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "a saturated instance must not emit a response record for a peer's candidate"
    );
}

/// A saturated instance owns no staging entry, but the shared
/// `ai_transcript_audit.candidate`/`record_id` markers a peer instance published
/// are still on the context. The reject-path refresh in `after_proxy` rewrites
/// SHARED metadata (`stream_request`, `request_hash`) that drives the peer's
/// buffer-vs-stream decision and its exported record, so it must stay gated on
/// the local staging entry rather than on the borrowed marker.
///
/// Staging in `before_proxy` is classification-only: the stream marker is
/// published immediately, but `request_hash` appears only when the *owning*
/// instance runs capture (reject-path `after_proxy` or the final-body hook).
#[tokio::test]
async fn saturated_instance_must_not_refresh_a_peer_instances_staged_request() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "request": true, "response": true },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    let headers = json_headers();
    for _ in 0..4096 {
        let mut filler = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut filler, &headers, ai_request_body())
            .await;
    }

    let peer = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    let mut proxy_headers = json_headers();
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(stream_request_body().to_vec()).unwrap(),
    );
    peer.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true")
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.request_hash"),
        "provisional before_proxy staging must not publish a request hash"
    );

    // Peer owns the short-circuit/reject-path capture: hash + stream decision
    // are published from the still-streaming body before any terminator rewrite.
    let mut peer_response_headers = HashMap::new();
    assert!(matches!(
        peer.after_proxy(&mut ctx, 200, &mut peer_response_headers)
            .await,
        PluginResult::Continue
    ));
    let peer_request_hash = ctx
        .metadata
        .get("ai_transcript_audit.request_hash")
        .cloned()
        .expect("the owning peer publishes its request hash on reject-path capture");
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true"),
        "peer reject-path capture must keep the streamed request marker"
    );

    // The saturated instance sees the peer's shared marker but wins no permit.
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut proxy_headers).await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a saturated instance must not erase a peer instance's staged candidate"
    );
    assert_eq!(
        ctx.metadata.get("ai_transcript_audit.request_hash"),
        Some(&peer_request_hash),
        "a saturated before_proxy reject must not strip a peer's request hash"
    );

    // A request-phase terminator rewrites the body and drops `stream`. Only an
    // instance that actually staged this request may republish that decision.
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(ai_request_body().to_vec()).unwrap(),
    );
    let mut response_headers = HashMap::new();
    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true"),
        "a saturated instance must not rewrite a peer's staged stream decision"
    );
    assert_eq!(
        ctx.metadata.get("ai_transcript_audit.request_hash"),
        Some(&peer_request_hash),
        "a saturated instance must not overwrite a peer's staged request hash"
    );
}

/// The staging entry IS the instance's commit capability: `on_response_committed`
/// consumes it with a single atomic `remove`, so a duplicated or retried commit
/// hook — and the deferred `log` fallback behind it — can never emit a second,
/// staging-less record for the same transaction.
#[tokio::test]
async fn committed_response_consumes_the_staging_permit_exactly_once() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "the first commit emits one record");

    // A replayed commit hook over the same context, then the log fallback.
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let mut summary = create_test_transaction_summary();
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let total: usize = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|request| serde_json::from_slice::<Value>(&request.body).ok())
        .filter_map(|body| body.as_array().map(Vec::len))
        .sum();
    assert_eq!(
        total, 1,
        "a replayed commit hook must not emit a second record from a consumed staging entry"
    );
}

// ---------------------------------------------------------------------------
// Record content (via wiremock sink)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn audit_namespace_follows_settings_and_proxy_identity() {
    const CHILD_EXPECTED: &str = "FERRUM_TEST_AUDIT_NAMESPACE_EXPECTED";
    if let Ok(expected) = std::env::var(CHILD_EXPECTED) {
        // Each child owns a fresh immutable ConfFile cache and process environment.
        for proxy_namespace in [None, Some(""), Some("proxy-tenant")] {
            let mut ctx = make_ctx();
            if let Some(namespace) = proxy_namespace {
                let mut proxy = create_test_proxy();
                proxy.namespace = namespace.to_string();
                ctx.matched_proxy = Some(Arc::new(proxy));
            }
            let records = capture_roundtrip_over_ctx(json!({ "mode": "metadata_only" }), ctx).await;
            assert_eq!(records.len(), 1);
            let wanted = proxy_namespace
                .filter(|value| !value.is_empty())
                .unwrap_or(&expected);
            assert_eq!(records[0]["namespace"], wanted);
        }
        return;
    }

    for (settings, environment, expected) in [
        ("FERRUM_NAMESPACE = conf-tenant\n", None, "conf-tenant"),
        (
            "FERRUM_NAMESPACE = conf-tenant\n",
            Some("env-tenant"),
            "env-tenant",
        ),
        ("", None, DEFAULT_NAMESPACE),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let settings_path = directory.path().join("ferrum.conf");
        std::fs::write(&settings_path, settings).unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg("unit::plugins::ai_transcript_audit_tests::audit_namespace_follows_settings_and_proxy_identity")
            .env("FERRUM_CONF_PATH", &settings_path)
            .env(CHILD_EXPECTED, expected)
            .env_remove("FERRUM_NAMESPACE");
        if let Some(value) = environment {
            command.env("FERRUM_NAMESPACE", value);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}

#[tokio::test]
async fn request_capture_redacts_pii() {
    let records = capture_roundtrip(
        json!({ "mode": "redacted_body" }),
        br#"{"choices":[{"message":{"content":"ok"}}]}"#,
    )
    .await;
    assert_eq!(records.len(), 1, "expected one record");
    let request_body = records[0]["request_body"]
        .as_str()
        .expect("request_body present");
    assert!(
        !request_body.contains("123-45-6789"),
        "SSN not redacted: {request_body}"
    );
    assert!(
        request_body.contains("[REDACTED"),
        "expected placeholder: {request_body}"
    );
    assert_eq!(records[0]["mode"], "redacted_body");
    assert_eq!(records[0]["model"], "gpt-4o");
    assert!(records[0]["request_hash"].is_string());
}

#[tokio::test]
async fn redacted_body_redacts_sensitive_parent_keys_and_json_encoded_tool_arguments() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "mode": "redacted_body" })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request = br#"{
        "model":"gpt-4o",
        "messages":[{"role":"user","content":"use the tool"}],
        "password":"correct horse battery staple",
        "pass\u200bword":"zero width secret",
        "auth":"short auth secret",
        "cookie":"opaque cookie secret",
        "authorization":"opaque credential",
        "tool_arguments":"{\"nested\":{\"client_secret\":\"tool secret\"}}"
    }"#;
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, request)
        .await;
    plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    plugin
        .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    let captured = records[0]["request_body"].as_str().unwrap();
    for secret in [
        "correct horse battery staple",
        "zero width secret",
        "short auth secret",
        "opaque cookie secret",
        "opaque credential",
        "tool secret",
    ] {
        assert!(!captured.contains(secret), "secret leaked: {captured}");
    }
    assert!(captured.contains("[REDACTED]"));
}

#[tokio::test]
async fn redacted_body_redacts_exact_sensitive_json_field_names() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "mode": "redacted_body" })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    // Prefix-free 32-character Azure Cognitive Search admin key shape.
    const AZURE_SEARCH_KEY: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
    let request = format!(
        r#"{{
        "model":"gpt-4o",
        "messages":[],
        "key":"{AZURE_SEARCH_KEY}",
        "passphrase":"passphrase-secret-value",
        "access_key":"access-key-secret-value",
        "signature":"signature-secret-value",
        "assertion":"assertion-secret-value",
        "jwt":"jwt-secret-value",
        "embeddingKey":"{AZURE_SEARCH_KEY}",
        "keyword":"benign-keyword-value",
        "monkey":"benign-monkey-value",
        "data_sources":[{{
            "parameters":{{
                "key":"{AZURE_SEARCH_KEY}",
                "endpoint":"https://search.example.com",
                "embeddingKey":"{AZURE_SEARCH_KEY}"
            }}
        }}],
        "dataSources":[{{
            "parameters":{{
                "key":"{AZURE_SEARCH_KEY}",
                "endpoint":"https://search.example.com",
                "embeddingKey":"{AZURE_SEARCH_KEY}"
            }}
        }}]
    }}"#
    );
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, request.as_bytes())
        .await;
    plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    plugin
        .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    let captured = records[0]["request_body"].as_str().unwrap();
    for secret in [
        AZURE_SEARCH_KEY,
        "passphrase-secret-value",
        "access-key-secret-value",
        "signature-secret-value",
        "assertion-secret-value",
        "jwt-secret-value",
        "https://search.example.com",
    ] {
        assert!(!captured.contains(secret), "secret leaked: {captured}");
    }
    assert!(
        captured.contains("benign-keyword-value"),
        "keyword must not be redacted: {captured}"
    );
    assert!(
        captured.contains("benign-monkey-value"),
        "monkey must not be redacted: {captured}"
    );
    assert!(captured.contains("[REDACTED]"), "{captured}");
}

/// The recognized data-source container name must never bypass the ordinary
/// visitor, whatever JSON shape it holds.
///
/// The provider's conventional payload puts an array under this name, but a
/// captured transcript is arbitrary JSON, so the name proves no type invariant.
/// `api_key` and `endpoint` values here are deliberately not PII-pattern
/// shaped: only member-name redaction and the wholesale `parameters` rule can
/// remove them, so their absence proves the container was actually traversed.
#[tokio::test]
async fn redacted_body_redacts_non_array_data_source_containers() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "mode": "redacted_body" })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    const AZURE_SEARCH_KEY: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
    let request = format!(
        r#"{{
        "model":"gpt-4o",
        "messages":[],
        "data_sources":{{
            "parameters":{{
                "key":"{AZURE_SEARCH_KEY}",
                "endpoint":"https://search.example.com"
            }},
            "api_key":"nested-object-secret-value",
            "sources":[{{"parameters":{{"embeddingKey":"{AZURE_SEARCH_KEY}"}}}}],
            "note":"benign-object-note"
        }},
        "dataSources":"my ssn is 123-45-6789",
        "data-sources":7,
        "note":"benign-top-note"
    }}"#
    );
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, request.as_bytes())
        .await;
    plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    plugin
        .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    let captured = records[0]["request_body"].as_str().unwrap();
    for secret in [
        AZURE_SEARCH_KEY,
        "https://search.example.com",
        "nested-object-secret-value",
        "123-45-6789",
    ] {
        assert!(!captured.contains(secret), "secret leaked: {captured}");
    }
    for benign in ["benign-object-note", "benign-top-note"] {
        assert!(
            captured.contains(benign),
            "benign value must survive: {captured}"
        );
    }
    assert!(captured.contains("[REDACTED]"), "{captured}");
}

#[tokio::test]
async fn request_capture_redacts_decoded_json_string_escapes() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "mode": "redacted_body" })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"my ssn is 123\u002d45\u002d6789"}]}"#,
        )
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let request_body = records[0]["request_body"].as_str().unwrap();
    assert!(
        !request_body.contains("123-45-6789") && !request_body.contains("123\\u002d45"),
        "escaped SSN was not redacted after JSON decoding: {request_body}"
    );
    assert!(request_body.contains("[REDACTED"));
}

#[tokio::test]
async fn request_capture_redacts_json_keys_and_numeric_scalars() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "redaction": {
                    "builtins": [],
                    "custom_patterns": [
                        { "name": "email", "regex": "jane@example\\.com" },
                        { "name": "digits", "regex": "123456789" }
                    ]
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"model":"gpt-4o","messages":[],"jane@example.com":"key","ssn":123456789}"#,
        )
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let request_body = records[0]["request_body"].as_str().unwrap();
    assert!(!request_body.contains("jane@example.com"), "{request_body}");
    assert!(!request_body.contains("123456789"), "{request_body}");
    assert!(request_body.contains("[REDACTED:email"), "{request_body}");
    assert!(request_body.contains("[REDACTED:digits"), "{request_body}");
}

#[tokio::test]
async fn request_capture_applies_custom_redactor_to_serialized_json_payload() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "redaction": {
                    "builtins": [],
                    "custom_patterns": [
                        { "name": "context", "regex": "\"content\":\"context-secret\"" }
                    ]
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"context-secret"}]}"#,
        )
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let request_body = records[0]["request_body"].as_str().unwrap();
    assert!(
        !request_body.contains("context-secret"),
        "context-dependent custom redactor did not see full JSON payload: {request_body}"
    );
    assert!(request_body.contains("[REDACTED:context"), "{request_body}");
}

#[tokio::test]
async fn response_capture_redacts_pii() {
    let records = capture_roundtrip(
        json!({ "mode": "redacted_body", "redaction": { "builtins": ["email"] } }),
        br#"{"choices":[{"message":{"content":"reach me at jane.doe@example.com"}}]}"#,
    )
    .await;
    assert_eq!(records.len(), 1);
    let response_body = records[0]["response_body"]
        .as_str()
        .expect("response_body present");
    assert!(
        !response_body.contains("jane.doe@example.com"),
        "email not redacted: {response_body}"
    );
    assert!(
        response_body.contains("[REDACTED"),
        "expected placeholder: {response_body}"
    );
    assert!(records[0]["response_hash"].is_string());
}

#[tokio::test]
async fn non_json_buffered_response_does_not_export_body_or_hash() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "mode": "redacted_body" })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let request_headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &request_headers, ai_request_body())
        .await;
    let response_headers = content_type_headers("text/html");
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &response_headers,
            b"<html>not an AI JSON response</html>",
        )
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert!(records[0].get("response_body").is_none());
    assert!(records[0].get("response_hash").is_none());
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.response_hash")
    );
}

#[tokio::test]
async fn buffered_sse_response_capture_uses_streaming_policy() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "capture": { "streaming_response": true },
                "redaction": { "builtins": ["email"] }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let response_headers = content_type_headers("text/event-stream");
    let body = br#"data: {"choices":[{"delta":{"content":"email jane.doe@example.com"}}]}

data: [DONE]

"#;
    plugin
        .capture_final_response_body(&mut ctx, 200, &response_headers, body)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"]
        .as_str()
        .expect("buffered SSE response body captured");
    assert!(!excerpt.contains("jane.doe@example.com"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED"), "{excerpt}");
    assert!(records[0]["response_hash"].is_string());
    assert!(
        ctx.metadata
            .contains_key("ai_transcript_audit.response_hash")
    );
}

#[tokio::test]
async fn metadata_only_emits_no_body() {
    let records = capture_roundtrip(
        json!({ "mode": "metadata_only" }),
        br#"{"choices":[{"message":{"content":"hello"}}]}"#,
    )
    .await;
    assert_eq!(records.len(), 1);
    assert!(
        records[0].get("request_body").is_none(),
        "metadata_only must not carry a body"
    );
    assert!(
        records[0].get("response_body").is_none(),
        "metadata_only must not carry a body"
    );
    // Hashes and model metadata are still present.
    assert!(records[0]["request_hash"].is_string());
    assert!(records[0]["response_hash"].is_string());
    assert_eq!(records[0]["model"], "gpt-4o");
}

#[tokio::test]
async fn hash_only_emits_hashes_without_body_or_metadata() {
    let records = capture_roundtrip(
        json!({ "mode": "hash_only" }),
        br#"{"model":"gpt-4o","choices":[{"message":{"content":"hi"}}]}"#,
    )
    .await;
    assert_eq!(records.len(), 1);
    assert!(records[0]["request_hash"].is_string());
    assert!(records[0]["response_hash"].is_string());
    assert!(records[0].get("request_body").is_none());
    assert!(records[0].get("response_body").is_none());
    // hash_only strips harvested metadata down to the envelope.
    assert!(
        records[0].get("model").is_none(),
        "hash_only must not carry model"
    );
    assert!(
        records[0].get("tokens").is_none(),
        "hash_only must not carry tokens"
    );
}

#[tokio::test]
async fn sampling_rate_zero_skips_by_default() {
    // rate 0 with no guardrail/error: nothing should be emitted.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(
        &endpoint,
        json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
    );
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    // Give any (erroneous) async send a chance to arrive.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let received = server.received_requests().await.unwrap_or_default();
    assert!(
        received.is_empty(),
        "rate 0 without guardrail should emit nothing"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sampled")
            .map(String::as_str),
        Some("false")
    );
}

#[tokio::test]
async fn sampling_rate_zero_still_captures_on_guardrail() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(
        &endpoint,
        json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
    );
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    // Simulate a downstream guard firing before the response is finalized.
    ctx.metadata
        .insert("ai_response_guard_detected".to_string(), "true".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "guardrail should force capture despite rate 0"
    );
    assert_eq!(records[0]["capture_reason"], "guardrail");
}

/// GHSA-8gc3-h5c8-jjxx: `ai_semantic_firewall` records an AI body it could not
/// inspect under `*.uninspectable_body`. Under `fail_on_uninspectable_body:
/// false` or `on_error: allow` it writes NO decision key at all, so without
/// these keys in `guardrail_fired` the one transaction an operator most needs
/// captured — an AI body that went to the model unread — is invisible to
/// `always_capture_on_guardrail`.
#[tokio::test]
async fn sampling_rate_zero_captures_on_semantic_firewall_uninspectable_body() {
    for key in [
        "ai_semantic_firewall.uninspectable_body",
        "ai_semantic_firewall.request.uninspectable_body",
        "ai_semantic_firewall.response.uninspectable_body",
    ] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let config = config_with_sink(
            &endpoint,
            json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
        );
        let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        let headers = json_headers();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        ctx.metadata
            .insert(key.to_string(), "no_extractable_content".to_string());
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;

        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "{key} must force capture despite rate 0");
        assert_eq!(records[0]["capture_reason"], "guardrail", "{key}");
    }
}

#[tokio::test]
async fn sampling_rate_zero_captures_non_empty_guardrail_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(
        &endpoint,
        json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
    );
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    ctx.metadata.insert(
        "ai_response_guard_detected".to_string(),
        "ssn,email".to_string(),
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "guardrail");
}

#[tokio::test]
async fn sampling_rate_zero_captures_reject_guardrail_markers() {
    for (key, value) in [
        ("ai_shield_rejected", "ssn"),
        ("ai_response_guard_rejected", "email"),
    ] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let config = config_with_sink(
            &endpoint,
            json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
        );
        let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        let headers = json_headers();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        ctx.metadata.insert(key.to_string(), value.to_string());
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "expected guardrail capture for {key}");
        assert_eq!(records[0]["capture_reason"], "guardrail");
    }
}

#[tokio::test]
async fn sampling_rate_zero_captures_scoped_semantic_firewall_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(
        &endpoint,
        json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
    );
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    ctx.metadata.insert(
        "ai_semantic_firewall.response.decision".to_string(),
        "warn".to_string(),
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "guardrail");
}

#[tokio::test]
async fn error_status_capture_reason_is_error() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(
        &endpoint,
        json!({ "sampling": { "rate": 0.0, "always_capture_on_error": true } }),
    );
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 500, &headers, br#"{"error":"boom"}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["status_code"], 500);
}

// ---------------------------------------------------------------------------
// before_proxy staging + hook advertisement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn advertises_prebuffer_and_context_body_hooks() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    // Without these, staging never happens: the context-free final-body
    // default would run instead of the context-aware hook, and the body would
    // not be prebuffered for before_proxy classification.
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.requires_request_body_before_before_proxy());
    assert!(plugin.needs_final_request_body_context());
}

#[tokio::test]
async fn before_proxy_stages_candidate_from_prebuffered_body() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    let body_str = std::str::from_utf8(ai_request_body()).unwrap();
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    let mut headers = ctx.headers.clone();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "candidate must be staged in before_proxy, before terminators and buffering decisions"
    );
    assert!(ctx.metadata.contains_key("ai_transcript_audit.record_id"));
    // Instance-local staging, rather than pointer-derived metadata, selects
    // the stream path.
    assert!(
        ctx.metadata
            .keys()
            .all(|key| !key.starts_with("ai_transcript_audit.stream_marker"))
    );
    assert!(plugin.forces_reqwest_dispatch(&ctx));
    // The prebuffered body must be preserved for later before_proxy plugins
    // (e.g. ai_federation reads it from the same metadata slot).
    assert_eq!(
        ctx.metadata.get("request_body").map(String::as_str),
        Some(body_str)
    );
    // Response buffering refinement sees the candidate.
    assert!(plugin.should_buffer_response_body(&ctx));
}

#[tokio::test]
async fn stream_capture_state_is_instance_local_and_candidate_scoped() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    // A non-AI JSON POST must not select stream capture.
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_body".to_string(), r#"{"order_id":42}"#.to_string());
    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.stream_marker"),
        "non-AI JSON must not carry internal stream metadata"
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&ctx),
        "non-AI JSON must stay on the native-H3 dispatch path"
    );
    assert!(
        !plugin.should_buffer_response_body(&ctx),
        "non-candidate JSON should still avoid buffered-response capture"
    );

    // An AI-shaped body is selected through instance-local staging without
    // publishing a process pointer or lifecycle key.
    let mut ai_ctx = make_ctx();
    ai_ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut ai_headers = ai_ctx.headers.clone();
    plugin.before_proxy(&mut ai_ctx, &mut ai_headers).await;
    assert!(
        ai_ctx
            .metadata
            .keys()
            .all(|key| !key.starts_with("ai_transcript_audit.stream_marker"))
    );
    assert!(plugin.forces_reqwest_dispatch(&ai_ctx));
}

#[tokio::test]
async fn final_body_hook_refreshes_staged_capture_after_transforms() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    // Staging is classification-only: the pre-transform body is never hashed,
    // so there is no digest to throw away when a transform rewrites the body.
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.request_hash"),
        "before_proxy must not hash the pre-transform body"
    );
    assert_eq!(plugin.capture_counters(), (0, 0));

    // A request transform changed the body; the final hook captures the
    // hash/excerpt/model from the final backend-visible bytes.
    let final_body =
        br#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"transformed"}]}"#;
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, final_body)
        .await;
    let refreshed_hash = ctx
        .metadata
        .get("ai_transcript_audit.request_hash")
        .cloned()
        .expect("refreshed hash");
    assert_eq!(refreshed_hash.len(), 64);
    assert_eq!(
        plugin.capture_counters(),
        (1, 0),
        "a mutated body must still cost exactly one capture pass"
    );

    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["model"], "gpt-4o-mini");
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(excerpt.contains("transformed"), "got: {excerpt}");
}

#[tokio::test]
async fn backend_path_after_proxy_does_not_revert_final_request_capture_from_stale_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;

    let final_body =
        br#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"backend-visible"}]}"#;
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, final_body)
        .await;
    // The real proxy preserves the original request_body metadata across the
    // final-body context swap. A stale after_proxy refresh must not overwrite the
    // final backend-visible capture.
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["model"], "gpt-4o-mini");
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(excerpt.contains("backend-visible"), "got: {excerpt}");
}

#[tokio::test]
async fn synthetic_response_refreshes_live_request_metadata_before_emitting() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"synthetic-visible"}]}"#
            .to_string(),
    );
    ctx.metadata.insert(
        "ferrum:synthetic_short_circuit".to_string(),
        "true".to_string(),
    );

    let headers = json_headers();
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["model"], "gpt-4o-mini");
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(excerpt.contains("synthetic-visible"), "got: {excerpt}");
}

// ---------------------------------------------------------------------------
// Streaming capture policy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sampled_streaming_capture_honors_sampling_rate() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": "sampled" },
                "sampling": { "rate": 0.0 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    let headers = json_headers();

    // rate 0, no guardrail: instance-local staging exists, but the tee gate
    // must NOT fire just because the always_capture_* defaults are on.
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    assert!(ctx.metadata.contains_key("ai_transcript_audit.record_id"));
    assert!(
        !plugin.forces_reqwest_dispatch(&ctx),
        "sampled mode must honor sampling.rate for the dispatch decision"
    );
    assert!(
        audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream")).is_none(),
        "sampled mode must honor sampling.rate for the tee decision"
    );

    // A request-side guardrail already fired: always_capture_on_guardrail
    // justifies the tee even for an un-sampled request.
    let mut guardrail_ctx = make_ctx();
    guardrail_ctx
        .metadata
        .insert("ai_shield_redacted".to_string(), "true".to_string());
    plugin
        .on_final_request_body_with_context(&mut guardrail_ctx, &headers, ai_request_body())
        .await;
    assert!(plugin.forces_reqwest_dispatch(&guardrail_ctx));
    assert!(
        audit_stream_inspector(&plugin, &mut guardrail_ctx, 200, Some("text/event-stream"))
            .is_some()
    );
}

#[tokio::test]
async fn error_sse_response_is_teed_when_error_capture_enabled() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    assert!(audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream")).is_some());
    // always_capture_on_error (default true) wants response evidence for
    // error transactions — error SSE must be teed too.
    assert!(audit_stream_inspector(&plugin, &mut ctx, 500, Some("text/event-stream")).is_some());
    // Redirects are neither successes nor error captures.
    assert!(audit_stream_inspector(&plugin, &mut ctx, 304, Some("text/event-stream")).is_none());

    // With error capture disabled AND the request un-sampled (rate 0), a non-2xx
    // SSE stays un-teed: the record would not emit, so there is no body to
    // capture. (A *sampled* error stream is teed — see
    // `sampled_error_sse_is_teed_and_captures_body`.)
    let no_error_capture = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "always_capture_on_error": false, "rate": 0.0 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let no_error_capture = Arc::new(no_error_capture);
    let mut ctx2 = make_ctx();
    no_error_capture
        .on_final_request_body_with_context(&mut ctx2, &json_headers(), ai_request_body())
        .await;
    assert!(
        audit_stream_inspector(&no_error_capture, &mut ctx2, 500, Some("text/event-stream"))
            .is_none()
    );
}

#[tokio::test]
async fn streaming_selection_releases_precommit_buffer_reservation() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": true, "streaming_response": false },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    assert!(
        plugin.requires_response_stream_hooks(),
        "fail-closed buffered capture must observe a content-type downgrade to release its slot"
    );
    let headers = json_headers();

    let mut first = make_ctx();
    first.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut first_headers = headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    plugin.on_response_stream_selected(&first, 200, Some("text/plain"));

    let mut second = make_ctx();
    second.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut second_headers = headers;
    assert!(matches!(
        plugin.before_proxy(&mut second, &mut second_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn selected_stream_reserves_queue_capacity_before_commit() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": false, "streaming_response": true },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request_headers = json_headers();
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut first, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    plugin.on_response_stream_selected(&first, 200, Some("text/event-stream"));

    let mut second = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut second, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        second
            .metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected")
    );
}

#[tokio::test]
async fn streaming_capture_preserves_buffered_response_admission() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": true, "streaming_response": "sampled" },
            "sampling": {
                "rate": 0.0,
                "always_capture_on_error": true,
                "always_capture_on_guardrail": false
            },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request_headers = json_headers();
    let request_body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let mut response_headers = json_headers();

    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &request_headers, request_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut first, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));

    let mut second = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second, &request_headers, request_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut second, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
}

#[tokio::test]
async fn response_guardrail_candidate_reserves_stream_capacity_before_commit() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": false, "streaming_response": "sampled" },
            "sampling": {
                "rate": 0.0,
                "always_capture_on_error": false,
                "always_capture_on_guardrail": true
            },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request_headers = json_headers();
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut first, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    plugin.on_response_stream_selected(&first, 200, Some("text/event-stream"));

    let mut second = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut second, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
}

#[tokio::test]
async fn possible_final_sse_relabel_is_admitted_before_header_rewrite() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": false, "streaming_response": "sampled" },
            "sampling": {
                "rate": 0.0,
                "always_capture_on_error": false,
                "always_capture_on_guardrail": true
            },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request_headers = json_headers();
    // No `stream:true`: a later response hook can still relabel this candidate
    // to SSE, so admission cannot depend on the request or current response
    // content type.
    let stream_body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let mut original_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut first, 200, &mut original_headers)
            .await,
        PluginResult::Continue
    ));
    plugin.on_response_stream_selected(&first, 200, Some("text/event-stream"));

    let mut second = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut second, 200, &mut original_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
}

#[tokio::test]
async fn unsampled_stream_with_error_override_reserves_fail_closed_capacity() {
    // A 2xx stream can still fail after headers commit. With the error override
    // enabled, even a sampling miss must reserve its terminal audit slot before
    // bytes flow, so a concurrent candidate cannot consume the sole capacity.
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": { "response": false, "streaming_response": "sampled" },
            "sampling": {
                "rate": 0.0,
                "always_capture_on_error": true,
                "always_capture_on_guardrail": false
            },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let request_headers = json_headers();
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    let mut success = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut success, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut success, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));

    let mut concurrent = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut concurrent, &request_headers, stream_body)
        .await;
    assert!(matches!(
        plugin
            .after_proxy(&mut concurrent, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
}

#[tokio::test]
async fn request_only_capture_reserves_fail_closed_capacity_on_final_body_fallback() {
    let plugin = AiTranscriptAudit::new(
        &json!({
            "capture": {
                "request": true,
                "response": false,
                "streaming_response": false
            },
            "sampling": {
                "rate": 1.0,
                "always_capture_on_error": false,
                "always_capture_on_guardrail": false
            },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "batch_size": 1,
                "flush_interval_ms": 100,
                "buffer_capacity": 1,
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    let mut first = make_ctx();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut first, &headers, ai_request_body())
            .await,
        PluginResult::Continue
    ));

    let mut second = make_ctx();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut second, &headers, ai_request_body())
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        second
            .metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected")
    );
}

#[tokio::test]
async fn request_only_capture_rejects_before_dispatch_after_sink_becomes_unhealthy() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": {
                    "request": true,
                    "response": false,
                    "streaming_response": false
                },
                "sampling": {
                    "rate": 1.0,
                    "always_capture_on_error": false,
                    "always_capture_on_guardrail": false
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint,
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    let mut first = make_ctx();
    first.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(ai_request_body().to_vec()).unwrap(),
    );
    let mut first_headers = headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    let mut first_summary = create_test_transaction_summary();
    first_summary.metadata = first.metadata.clone();
    plugin.log(&first_summary).await;

    let mut rejected = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        ctx.metadata.insert(
            "request_body".to_string(),
            String::from_utf8(ai_request_body().to_vec()).unwrap(),
        );
        let mut request_headers = headers.clone();
        if matches!(
            plugin.before_proxy(&mut ctx, &mut request_headers).await,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ) {
            rejected = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        rejected,
        "request-only capture must enforce on_sink_error=reject before backend dispatch"
    );
}

#[tokio::test]
async fn stream_inspector_without_body_drive_does_not_emit_pending_record() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let _inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");

    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(0))
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let received = server.received_requests().await.unwrap_or_default();
    assert!(
        received.is_empty(),
        "an inspector that never handled body bytes must not leave an emit-ready pending stream"
    );
}

#[tokio::test]
async fn unsampled_completed_stream_writes_hash_before_deferring_emit() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "rate": 0.0 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let stream =
        b"data: {\"choices\":[{\"delta\":{\"content\":\"complete\"}}]}\n\ndata: [DONE]\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;

    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.response_hash")
            .map(String::len),
        Some(64)
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("deferred")
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    );
}

struct TerminateOnEnd;

#[async_trait]
impl ResponseStreamInspector for TerminateOnEnd {
    async fn on_chunk(&mut self, chunk: &Bytes) -> ResponseStreamAction {
        ResponseStreamAction::Forward(chunk.clone())
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        ResponseStreamAction::Terminate(Some(Bytes::from_static(b"data: blocked\n\n")))
    }
}

#[tokio::test]
async fn downstream_stream_cut_omits_pre_cut_capture_and_forces_guardrail_sample() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "rate": 0.0, "always_capture_on_guardrail": true }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let audit = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("audit inspector");
    let mut chain = chain_response_stream_inspectors(vec![audit, Box::new(TerminateOnEnd)])
        .expect("chained inspector");
    let stream = b"data: {\"choices\":[{\"delta\":{\"content\":\"secret backend bytes\"}}]}\n\n";
    assert!(matches!(
        chain.on_chunk(&Bytes::copy_from_slice(stream)).await,
        ResponseStreamAction::Forward(_)
    ));
    assert!(matches!(
        chain.on_end().await,
        ResponseStreamAction::Terminate(_)
    ));

    drop(chain);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "guardrail");
    assert!(
        records[0].get("response_body").is_none(),
        "pre-cut backend bytes must not be exported as client-visible stream data"
    );
    assert!(records[0].get("response_hash").is_none());
    assert_eq!(records[0]["response_body_truncated"], true);
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.response_hash")
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("queued")
    );
}

// ---------------------------------------------------------------------------
// Redaction ordering and policy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn redaction_runs_before_truncation_at_capture_boundary() {
    // Build a body where the SSN straddles the max_request_bytes boundary; a
    // truncate-then-redact order would emit the raw prefix of the SSN.
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"{}my ssn is 123-45-6789"}}]}}"#,
        "x".repeat(64)
    );
    let cut = body.find("123-45-6789").expect("ssn present") + 6;
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "mode": "redacted_body", "limits": { "max_request_bytes": cut } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(
        !excerpt.contains("123-45") && !excerpt.contains("123-4"),
        "raw SSN prefix leaked across the capture boundary: {excerpt}"
    );
    assert_eq!(records[0]["request_body_truncated"], true);
}

#[tokio::test]
async fn stream_capture_tail_guard_prevents_boundary_leak() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "limits": { "max_stream_capture_bytes": 300 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    // The SSN starts just before the 300-byte capture cap, so the accumulator
    // holds only its raw prefix — the tail guard must drop it before redaction.
    let mut stream = format!("data: {}", "y".repeat(288));
    stream.push_str("123-45-6789 and more trailing data beyond the cap");
    let _ = inspector
        .on_chunk(&Bytes::copy_from_slice(stream.as_bytes()))
        .await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"].as_str().unwrap_or_default();
    assert!(
        !excerpt.contains("123"),
        "raw SSN prefix leaked at the stream capture boundary: {excerpt}"
    );
    assert_eq!(records[0]["response_body_truncated"], true);
    assert!(
        ctx.metadata
            .contains_key("ai_transcript_audit.response_hash"),
        "stream-terminal hook must write the completed response hash"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("queued")
    );
}

#[tokio::test]
async fn stream_capture_redacts_decoded_sse_json_frames() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "capture": { "streaming_response": true }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let stream = br#"data: {"choices":[{"delta":{"content":"ssn 123\u002d45\u002d6789"}}]}

data: provider-error jane.doe@example.com

data: [DONE]

"#;
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"].as_str().unwrap_or_default();
    assert!(!excerpt.contains("123-45-6789"), "{excerpt}");
    assert!(!excerpt.contains("123\\u002d45"), "{excerpt}");
    assert!(!excerpt.contains("jane.doe@example.com"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED"), "{excerpt}");
}

#[tokio::test]
async fn empty_redaction_pattern_set_rejected_in_redacted_mode() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "mode": "redacted_body", "redaction": { "builtins": [] } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(
        err.contains("unredacted request-derived data"),
        "got: {err}"
    );

    // hash_only exports no request-derived strings (envelope + keyed hashes
    // only), so an empty pattern set is fine there. metadata_only is covered
    // by metadata_only_empty_redaction_patterns_rejected.
    let hash_only = config_with_sink(
        "https://audit.example.com/x",
        json!({ "mode": "hash_only", "redaction": { "builtins": [] } }),
    );
    assert!(AiTranscriptAudit::new(&hash_only, loopback_http_client()).is_ok());
}

#[tokio::test]
async fn hash_secret_keys_the_redacted_value_digest() {
    // Too-short secrets are rejected.
    let short = config_with_sink(
        "https://audit.example.com/x",
        json!({ "redaction": { "hash_secret": "short" } }),
    );
    let err = AiTranscriptAudit::new(&short, loopback_http_client())
        .err()
        .expect("expected config rejection");
    assert!(err.contains("hash_secret"), "got: {err}");

    // Same secret => stable placeholders; different secret => different
    // digests; no secret => process-wide random key shared by every redactor
    // built without a secret (correlatable within the process, still not the
    // unsalted SHA-256 an offline attacker could brute-force).
    let builtins = vec!["ssn".to_string()];
    let make = |secret: Option<&str>| {
        PiiRedactor::from_config(&builtins, &[], "[REDACTED:{type}]", true, secret, "test")
            .expect("valid redactor")
    };
    let keyed_a = make(Some("fleet-stable-hmac-key-0123456789ab"));
    let keyed_b = make(Some("fleet-stable-hmac-key-0123456789ab"));
    let keyed_other = make(Some("a-different-hmac-key"));
    let random_a = make(None);
    let random_b = make(None);
    let text = "ssn 123-45-6789";
    assert_eq!(keyed_a.redact(text), keyed_b.redact(text));
    assert_ne!(keyed_a.redact(text), keyed_other.redact(text));
    assert_eq!(
        random_a.redact(text),
        random_b.redact(text),
        "fallback-keyed placeholders must correlate across constructions in one process"
    );
    assert_ne!(
        keyed_a.redact(text),
        random_a.redact(text),
        "the fallback key must not collide with an operator-provided secret"
    );
    for output in [keyed_a.redact(text), random_a.redact(text)] {
        assert!(!output.contains("123-45-6789"), "got: {output}");
        assert!(output.contains("[REDACTED:ssn:"), "got: {output}");
    }
}

// ---------------------------------------------------------------------------
// Fail-closed sink recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sink_recovers_after_transient_outage_with_reject_policy() {
    let server = MockServer::start().await;
    // First batch fails (transient outage), everything after succeeds.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "on_sink_error": "reject"
        }
    });
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    async fn roundtrip(plugin: &AiTranscriptAudit) -> PluginResult {
        let headers = json_headers();
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await
    }

    // The first record flushes into the 500 and flips the sink unhealthy;
    // poll until a request observes the fail-closed rejection.
    let mut saw_reject = false;
    for _ in 0..100 {
        if matches!(
            roundtrip(&plugin).await,
            PluginResult::Reject { .. } | PluginResult::RejectBinary { .. }
        ) {
            saw_reject = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(saw_reject, "sink outage never produced a rejection");

    // The rejected transactions still enqueued their records; flushing them
    // against the recovered sink must restore health and stop the rejects.
    let mut recovered = false;
    for _ in 0..100 {
        if matches!(roundtrip(&plugin).await, PluginResult::Continue) {
            recovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        recovered,
        "sink never recovered after the outage cleared — fail-closed rejection is permanent"
    );
}

// NOTE (review round 6): the former `permanent_collector_4xx_does_not_poison_
// reject_policy_sink` test asserted that a non-retryable collector 4xx keeps
// the sink healthy — the exact silent-record-loss hole the round-6 review
// flagged. Superseded by `non_retryable_sink_4xx_marks_sink_unhealthy_under_
// reject` and `sink_2xx_after_4xx_restores_health` below.

#[tokio::test]
async fn harvests_guardrail_and_token_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    // Simulate metadata other AI plugins publish.
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "123".to_string());
    ctx.metadata
        .insert("ai_provider".to_string(), "openai".to_string());
    ctx.metadata.insert(
        "ai_semantic_firewall.decision".to_string(),
        "allow".to_string(),
    );
    ctx.metadata.insert(
        "ai_semantic_cache.7.cache_status".to_string(),
        "HIT".to_string(),
    );
    ctx.metadata.insert(
        "ai_semantic_cache.7.cache_match".to_string(),
        "semantic".to_string(),
    );
    ctx.metadata.insert(
        "ai_semantic_cache.7.cache_similarity".to_string(),
        "0.950000".to_string(),
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["provider"], "openai");
    assert_eq!(records[0]["tokens"]["ai_total_tokens"], "123");
    assert_eq!(
        records[0]["guardrails"]["ai_semantic_firewall.decision"],
        "allow"
    );
    assert_eq!(
        records[0]["cache"]["ai_semantic_cache.7.cache_status"],
        "HIT"
    );
    assert_eq!(
        records[0]["cache"]["ai_semantic_cache.7.cache_match"],
        "semantic"
    );
    assert_eq!(
        records[0]["cache"]["ai_semantic_cache.7.cache_similarity"],
        "0.950000"
    );
}

/// The harvester must accept the `ai_semantic_cache.<instance_id>.*` telemetry
/// schema exactly — including keeping each instance's id in the exported key so
/// a multi-instance chain does not collapse into one ambiguous reading — while
/// refusing anything outside the producer's own grammar and value domain.
#[tokio::test]
async fn harvests_namespaced_cache_telemetry_and_rejects_everything_else() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;

    let admitted: &[(&str, &str)] = &[
        // Two live instances: provenance must survive into the record.
        ("ai_semantic_cache.7.cache_status", "HIT"),
        ("ai_semantic_cache.7.cache_match", "semantic"),
        ("ai_semantic_cache.7.cache_similarity", "0.950000"),
        ("ai_semantic_cache.12.cache_status", "MISS"),
        // Separate producer, separate key.
        ("request_deduplication.replayed", "true"),
    ];
    let rejected: &[(&str, &str)] = &[
        // The staged prompt fingerprint is not telemetry and must never ship.
        ("ai_semantic_cache.7.cache_key", "0123456789abcdef01234567"),
        ("ai_cache_key", "0123456789abcdef01234567"),
        // Pre-namespace spellings no built-in writes (issue #7115).
        ("ai_cache_status", "BYPASS"),
        ("ai_cache_match", "semantic"),
        ("ai_cache_similarity", "0.950000"),
        // Right namespace, invented field — must not become an export channel.
        ("ai_semantic_cache.7.prompt", "who is the ceo of acme corp"),
        ("ai_semantic_cache.7.cache_status.extra", "HIT"),
        // Namespace without the instance-id component.
        ("ai_semantic_cache.cache_status", "HIT"),
        // Non-numeric / oversized instance ids are not producer output.
        ("ai_semantic_cache.abc.cache_status", "HIT"),
        (
            "ai_semantic_cache.999999999999999999999.cache_status",
            "HIT",
        ),
        ("ai_semantic_cache.18446744073709551616.cache_status", "HIT"),
        ("ai_semantic_cache.007.cache_status", "HIT"),
        // Prefix-without-separator collision the old predicate accepted.
        ("ai_cache_hijack", "leaked"),
        // Grammar matches but the value is outside the producer's domain.
        ("ai_semantic_cache.9.cache_status", "who is the ceo of acme"),
        ("ai_semantic_cache.9.cache_match", "arbitrary"),
        ("ai_semantic_cache.10.cache_match", "exact"),
        ("ai_semantic_cache.9.cache_similarity", "not-a-number"),
        ("ai_semantic_cache.10.cache_similarity", "12.5"),
        // In-range floats that are not the producer's `{:.6}` spelling.
        ("ai_semantic_cache.11.cache_similarity", "0.95"),
        ("ai_semantic_cache.13.cache_similarity", "1"),
        ("ai_semantic_cache.14.cache_similarity", "1e0"),
        ("ai_semantic_cache.15.cache_similarity", "+0.950000"),
        ("ai_semantic_cache.16.cache_similarity", "1.000001"),
        // Sibling namespace under the dedup producer.
        ("request_deduplication.cached_body", "cached response text"),
    ];
    for &(key, value) in admitted.iter().chain(rejected) {
        ctx.metadata.insert(key.to_string(), value.to_string());
    }

    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let cache = records[0]["cache"]
        .as_object()
        .expect("cache section is an object");

    for &(key, value) in admitted {
        assert_eq!(
            cache.get(key).and_then(|entry| entry.as_str()),
            Some(value),
            "producer-schema key {key} was not exported"
        );
    }
    for &(key, _) in rejected {
        assert!(
            !cache.contains_key(key),
            "off-schema key {key} leaked into the audit record"
        );
    }
    // Nothing beyond the admitted set — no other section absorbed the rejects.
    assert_eq!(cache.len(), admitted.len());
    let serialized = serde_json::to_string(&records[0]).expect("record serializes");
    assert!(
        !serialized.contains("0123456789abcdef01234567"),
        "the staged cache key reached the record through another field"
    );
    assert!(
        !serialized.contains("who is the ceo of acme"),
        "off-schema metadata reached the record through another field"
    );
}

/// Oversized multi-instance chains must truncate the `cache` section in sorted
/// key order (not `HashMap` iteration order) so the surviving subset is stable,
/// and only along the per-instance axis: the fixed-name producer key
/// `request_deduplication.replayed` sorts after the whole `ai_semantic_cache.*`
/// block, so a plain sorted cut would drop the documented replay marker before
/// an eleventh cache instance's status.
#[tokio::test]
async fn cache_telemetry_section_caps_at_thirty_two_sorted_keys() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;

    // The one fixed-name key, sorting after the namespaced block.
    let fixed: &[(&str, &str)] = &[("request_deduplication.replayed", "true")];
    for &(key, value) in fixed {
        ctx.metadata.insert(key.to_string(), value.to_string());
    }
    // 40 instances against a 32-entry cap with 1 fixed-name key reserved
    // leaves a 31-entry budget on the per-instance axis.
    let mut expected_namespaced = std::collections::BTreeMap::new();
    for instance_id in 0..40u64 {
        let key = format!("ai_semantic_cache.{instance_id}.cache_status");
        let value = if instance_id % 2 == 0 { "HIT" } else { "MISS" };
        ctx.metadata.insert(key.clone(), value.to_string());
        expected_namespaced.insert(key, value.to_string());
    }
    let boundary = expected_namespaced.keys().nth(31).cloned();
    if let Some(boundary) = boundary {
        expected_namespaced.retain(|key, _| *key < boundary);
    }

    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let cache = records[0]["cache"]
        .as_object()
        .expect("cache section is an object");
    assert_eq!(cache.len(), 32);
    assert_eq!(expected_namespaced.len(), 31);
    for &(key, value) in fixed {
        assert_eq!(
            cache.get(key).and_then(|entry| entry.as_str()),
            Some(value),
            "the per-instance cap displaced fixed-name producer key {key}"
        );
    }
    for (key, value) in &expected_namespaced {
        assert_eq!(
            cache.get(key).and_then(|entry| entry.as_str()),
            Some(value.as_str()),
            "sorted truncation dropped or rewrote {key}"
        );
    }
    for key in cache.keys() {
        assert!(
            expected_namespaced.contains_key(key)
                || fixed.iter().any(|&(fixed_key, _)| fixed_key == key),
            "unsorted survivor {key} escaped the sorted cap"
        );
    }
}

// ---------------------------------------------------------------------------
// Review round: capture completeness, sink headers, privacy, fallbacks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn records_per_minute_limit_drops_excess() {
    // `max_records_per_minute` caps enqueues within the fixed window; excess
    // records are dropped under the default `on_buffer_full = drop`.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "sampling": { "max_records_per_minute": 1 } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    for _ in 0..3 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let result = plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        assert!(matches!(result, PluginResult::Continue));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let received = server.received_requests().await.unwrap_or_default();
    let total: usize = received
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .filter_map(|body| body.as_array().map(Vec::len))
        .sum();
    assert_eq!(
        total, 1,
        "records-per-minute cap must drop everything past the budget"
    );
}

#[tokio::test]
async fn sampled_error_sse_is_teed_and_captures_body() {
    // Streaming capture on, `always_capture_on_error` OFF, but the request is
    // sampled (rate 1.0). A 5xx SSE must still be teed so the sampled record
    // carries the response transcript instead of a body-less `log` fallback.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "always_capture_on_error": false, "rate": 1.0 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let inspector = audit_stream_inspector(&plugin, &mut ctx, 500, Some("text/event-stream"))
        .expect("sampled error SSE must be teed");
    let mut chain = chain_response_stream_inspectors(vec![inspector]).expect("inspector");
    let body = b"data: {\"error\":{\"message\":\"upstream boom\"}}\n\ndata: [DONE]\n\n";
    let _ = chain.on_chunk(&Bytes::copy_from_slice(body)).await;
    let _ = chain.on_end().await;
    drop(chain);
    plugin
        .on_response_stream_terminated(&mut ctx, 500, &BodyOutcome::success(body.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "sampled");
    assert_eq!(records[0]["status_code"], 500);
    assert!(records[0]["response_hash"].is_string());
    assert!(
        records[0]["response_body"]
            .as_str()
            .is_some_and(|body| body.contains("upstream boom")),
        "{:?}",
        records[0]["response_body"]
    );
}

#[tokio::test]
async fn buffered_sse_captured_when_buffered_json_capture_disabled() {
    // `capture.response = false` turns off buffered JSON capture, but streaming
    // capture is on. When the proxy (or another plugin) buffered the SSE stream,
    // this hook is the only path left to attach the transcript.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "capture": { "response": false, "streaming_response": true },
                "redaction": { "builtins": ["email"] }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let response_headers = content_type_headers("text/event-stream");
    let body = br#"data: {"choices":[{"delta":{"content":"reach me at jane.doe@example.com"}}]}

data: [DONE]

"#;
    plugin
        .capture_final_response_body(&mut ctx, 200, &response_headers, body)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"]
        .as_str()
        .expect("buffered SSE captured despite capture.response=false");
    assert!(!excerpt.contains("jane.doe@example.com"), "{excerpt}");
    assert!(records[0]["response_hash"].is_string());
}

#[tokio::test]
async fn buffered_json_response_not_captured_when_response_capture_disabled() {
    // With `capture.response = false`, a buffered *JSON* response is not
    // captured — only buffered SSE rides the streaming policy through this hook.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "response": false, "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let result = plugin
        .capture_final_response_body(&mut ctx, 200, &json_headers(), br#"{"choices":[]}"#)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.response_hash"),
        "JSON response must not be captured when capture.response=false"
    );
}

#[tokio::test]
async fn custom_sink_headers_materialize_allowlisted_secret_and_literals() {
    // A `${secret:NAME}` reference resolves ONLY FERRUM_TRANSCRIPT_SINK_SECRET_<NAME>,
    // and is materialized once at activation. Literal segments pass through.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "custom_headers": {
                "Authorization": "Bearer ${secret:AUDIT_TOKEN}",
                "x-fixed": "fleet-a"
            }
        }
    });
    // Materialize the secret into the worker while holding the env lock, then
    // drop the guard (restoring the env) before the async roundtrip — the worker
    // never re-reads the environment, so the header stays materialized.
    let plugin = {
        let env = EnvGuard::new(&["FERRUM_TRANSCRIPT_SINK_SECRET_AUDIT_TOKEN"]);
        env.set("FERRUM_TRANSCRIPT_SINK_SECRET_AUDIT_TOKEN", "s3cr3t-value");
        let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        plugin
    };
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let received = server.received_requests().await.unwrap_or_default();
    let request = received.last().expect("a sink request");
    let authorization = request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("authorization header present");
    assert_eq!(
        authorization, "Bearer s3cr3t-value",
        "secret must materialize"
    );
    let fixed = request
        .headers
        .get("x-fixed")
        .and_then(|value| value.to_str().ok())
        .expect("literal header present");
    assert_eq!(fixed, "fleet-a");
}

#[test]
fn unrelated_process_env_cannot_be_referenced_in_sink_headers() {
    // The core of #3047: no generic `${NAME}` interpolation. Every attempt to
    // reference an unrelated env var — Ferrum, database, cloud, or system — is a
    // hard config error at parse (no environment is read to decide this).
    let cfg = |value: &str| {
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "custom_headers": { "Authorization": value }
            }
        })
    };
    let client = loopback_http_client();
    for hostile in [
        "Bearer ${FERRUM_DATABASE_PASSWORD}",
        "${FERRUM_ADMIN_JWT_SECRET}",
        "${FERRUM_DB_URL}",
        "${AWS_SECRET_ACCESS_KEY}",
        "${AZURE_CLIENT_SECRET}",
        "${GOOGLE_APPLICATION_CREDENTIALS}",
        "${PATH}",
        "${HOME}",
        "${env:FERRUM_DB_URL}",
        "${secret:lowercase}",
        "${secret:}",
        "${secret:HAS SPACE}",
        "${secret:9LEADING_DIGIT}",
        // External secret-source suffixes are consumed by startup resolution;
        // the reference must name the materialized base, not the locator.
        "${secret:AUDIT_TOKEN_FILE}",
        "${secret:AUDIT_TOKEN_VAULT}",
        "${secret:AUDIT_TOKEN_AWS}",
        "${secret:AUDIT_TOKEN_AZURE}",
        "${secret:AUDIT_TOKEN_GCP}",
        "Bearer ${secret:UNCLOSED",
    ] {
        let result = AiTranscriptAudit::new(&cfg(hostile), client.clone());
        assert!(
            result.is_err(),
            "hostile/invalid header reference must be rejected at admission: {hostile}"
        );
    }
    // The one allowlisted, well-formed form parses (secret resolved later).
    let allowed = AiTranscriptAudit::new(&cfg("Bearer ${secret:AUDIT_TOKEN}"), client.clone());
    assert!(allowed.is_ok());
    // An empty literal value is also rejected.
    let empty = AiTranscriptAudit::new(&cfg(""), client);
    assert!(empty.is_err());
}

#[tokio::test]
async fn missing_empty_or_invalid_sink_secret_fails_activation() {
    // #3069: a referenced-but-unset/empty/invalid secret must fail activation
    // (start_background_tasks Err), so the plugin generation is never published
    // instead of the header being skipped and the batch sent anyway.
    let env = EnvGuard::new(&["FERRUM_TRANSCRIPT_SINK_SECRET_ACTIVATE"]);
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": "https://audit.example.com/x",
            "custom_headers": { "Authorization": "Bearer ${secret:ACTIVATE}" }
        }
    });

    // Unset -> activation fails.
    env.unset("FERRUM_TRANSCRIPT_SINK_SECRET_ACTIVATE");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(
        plugin.start_background_tasks().is_err(),
        "unset secret must fail activation"
    );

    // Empty -> activation fails.
    env.set("FERRUM_TRANSCRIPT_SINK_SECRET_ACTIVATE", "");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(
        plugin.start_background_tasks().is_err(),
        "empty secret must fail activation"
    );

    // A value that produces an invalid HeaderValue (embedded newline) -> fails.
    env.set("FERRUM_TRANSCRIPT_SINK_SECRET_ACTIVATE", "line1\nline2");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(
        plugin.start_background_tasks().is_err(),
        "secret that yields an invalid header value must fail activation"
    );

    // A valid value -> activation succeeds.
    env.set("FERRUM_TRANSCRIPT_SINK_SECRET_ACTIVATE", "good-token");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(
        plugin.start_background_tasks().is_ok(),
        "valid secret must activate"
    );
    plugin.commit_background_tasks();
}

#[tokio::test]
async fn first_request_fail_closed_when_required_sink_secret_missing() {
    // With on_sink_error=reject and a required auth secret that is not set,
    // activation fails. The plugin-cache generation containing this instance is
    // therefore rejected (start_background_tasks failure aborts the generation),
    // so admission never begins healthy and the first request is never admitted
    // and sent unauthenticated. Providing the secret lets activation proceed.
    let env = EnvGuard::new(&["FERRUM_TRANSCRIPT_SINK_SECRET_FIRSTREQ"]);
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": "https://audit.example.com/x",
            "on_sink_error": "reject",
            "custom_headers": { "Authorization": "Bearer ${secret:FIRSTREQ}" }
        }
    });

    env.unset("FERRUM_TRANSCRIPT_SINK_SECRET_FIRSTREQ");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(
        plugin.start_background_tasks().is_err(),
        "reject-on-error with a missing auth secret must fail activation before admission"
    );

    env.set("FERRUM_TRANSCRIPT_SINK_SECRET_FIRSTREQ", "token");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("config parses");
    assert!(plugin.start_background_tasks().is_ok());
    plugin.commit_background_tasks();
}

#[tokio::test]
async fn custom_sink_headers_validation_errors() {
    let cfg = |custom: Value| {
        json!({
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "custom_headers": custom
            }
        })
    };
    assert!(AiTranscriptAudit::new(&cfg(json!("nope")), loopback_http_client()).is_err());
    assert!(AiTranscriptAudit::new(&cfg(json!({ "x-audit": 5 })), loopback_http_client()).is_err());
    assert!(
        AiTranscriptAudit::new(&cfg(json!({ "bad name!": "v" })), loopback_http_client()).is_err()
    );
}

// ---------------------------------------------------------------------------
// Path privacy (#3068)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn privacy_modes_default_to_route_template_not_literal_path() {
    // #3068: metadata_only / redacted_body / hash_only must NOT export the
    // literal sensitive path by default — they export the route identifier.
    for mode in ["metadata_only", "redacted_body", "hash_only"] {
        let ctx = ctx_with_path(SENSITIVE_PATH, true);
        let records = capture_roundtrip_over_ctx(json!({ "mode": mode }), ctx).await;
        assert_eq!(records.len(), 1, "mode {mode}");
        assert_eq!(
            records[0]["path"], "/test",
            "mode {mode} must export the route template, not the literal path"
        );
        let serialized = records[0].to_string();
        assert!(
            !serialized.contains("alice@example.com") && !serialized.contains("SECRET-9f1c"),
            "mode {mode} leaked a sensitive path segment: {serialized}"
        );
    }
}

#[tokio::test]
async fn full_body_mode_defaults_to_raw_path() {
    // full_body is the deliberate raw-capture opt-in, so the literal path is
    // exported by default there (and only there).
    let records = capture_roundtrip_over_ctx(
        json!({ "mode": "full_body", "allow_full_body": true }),
        ctx_with_path(SENSITIVE_PATH, true),
    )
    .await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["path"], SENSITIVE_PATH);
}

#[tokio::test]
async fn explicit_path_modes_transform_sensitive_path() {
    // omit -> no path field at all.
    let records = capture_roundtrip_over_ctx(
        json!({ "privacy": { "path_mode": "omit" } }),
        ctx_with_path(SENSITIVE_PATH, true),
    )
    .await;
    assert_eq!(records.len(), 1);
    assert!(
        records[0].get("path").is_none(),
        "omit must not export a path"
    );

    // redact -> literal path with the PII redactor applied (email removed).
    let records = capture_roundtrip_over_ctx(
        json!({ "privacy": { "path_mode": "redact" } }),
        ctx_with_path(SENSITIVE_PATH, true),
    )
    .await;
    let path = records[0]["path"].as_str().expect("redacted path present");
    assert!(
        !path.contains("alice@example.com") && path.contains("[REDACTED"),
        "redact must remove the email: {path}"
    );

    // hash -> keyed HMAC-SHA256 hex digest, no literal leakage.
    let records = capture_roundtrip_over_ctx(
        json!({ "privacy": { "path_mode": "hash" } }),
        ctx_with_path(SENSITIVE_PATH, true),
    )
    .await;
    let path = records[0]["path"].as_str().expect("hashed path present");
    assert_eq!(path.len(), 64, "hex sha256 digest: {path}");
    assert!(
        path.bytes().all(|b| b.is_ascii_hexdigit()) && !path.contains("alice"),
        "hash must not leak segments: {path}"
    );

    // raw -> literal path verbatim (explicit opt-in).
    let records = capture_roundtrip_over_ctx(
        json!({ "privacy": { "path_mode": "raw" } }),
        ctx_with_path(SENSITIVE_PATH, true),
    )
    .await;
    assert_eq!(records[0]["path"], SENSITIVE_PATH);

    // template with no matched proxy -> omitted (no route identifier available),
    // never a fallback to the literal path.
    let records = capture_roundtrip_over_ctx(
        json!({ "privacy": { "path_mode": "template" } }),
        ctx_with_path(SENSITIVE_PATH, false),
    )
    .await;
    assert!(
        records[0].get("path").is_none(),
        "template without a route identifier must omit the path, not fall back to literal"
    );
}

#[test]
fn path_mode_redact_requires_a_redaction_pattern() {
    // A pass-through redactor would export the literal path while claiming
    // redaction, so redact mode requires at least one pattern.
    let config = json!({
        "mode": "hash_only",
        "redaction": { "builtins": [] },
        "privacy": { "path_mode": "redact" },
        "sink": { "type": "http", "endpoint_url": "https://audit.example.com/x" }
    });
    assert!(AiTranscriptAudit::new(&config, loopback_http_client()).is_err());
}

#[test]
fn invalid_path_mode_rejected() {
    let config = json!({
        "privacy": { "path_mode": "verbatim" },
        "sink": { "type": "http", "endpoint_url": "https://audit.example.com/x" }
    });
    assert!(AiTranscriptAudit::new(&config, loopback_http_client()).is_err());
}

#[tokio::test]
async fn privacy_client_ip_and_redacted_response_headers_captured() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "headers": true },
                "privacy": { "include_client_ip": true, "include_raw_headers": true }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let mut response_headers = json_headers();
    response_headers.insert("x-model-name".to_string(), "gpt-4o".to_string());
    response_headers.insert("authorization".to_string(), "Bearer sk-secret".to_string());
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &response_headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["client_ip"], "127.0.0.1");
    assert_eq!(records[0]["headers"]["x-model-name"], "gpt-4o");
    assert_ne!(
        records[0]["headers"]["authorization"], "Bearer sk-secret",
        "sensitive header value must be redacted by key"
    );
}

#[tokio::test]
async fn tool_names_extracted_from_tools_and_functions() {
    let body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"get_weather"}}],"functions":[{"name":"legacy_fn"}]}"#;
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let names: Vec<&str> = records[0]["tool_names"]
        .as_array()
        .expect("tool_names")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(names.contains(&"get_weather"), "{names:?}");
    assert!(names.contains(&"legacy_fn"), "{names:?}");
}

/// The record names the tools of every definition shape, also those that an
/// earlier turn added.
#[tokio::test]
async fn tool_names_cover_every_definition_shape() {
    let request = json!({
        "model": "gpt-5",
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"type": "function", "function": {"name": "chat_fn"}, "name": "flat_fn"},
            {"type": "custom", "custom": {"name": "custom_fn"}},
            {"type": "namespace", "name": "crm", "tools": [{"type": "function", "name": "nested_fn"}]},
            {"functionDeclarations": [{"name": "gemini_fn"}]},
            {"type": "code_interpreter"}
        ],
        "toolConfig": {"tools": [{"toolSpec": {"name": "bedrock_fn"}}]},
        "input": [{"type": "mcp_list_tools", "tools": [{"name": "listed_fn"}, {"name": "chat_fn"}]}]
    });
    let batch = json!({"requests": [
        {"custom_id": "a", "params": {"messages": [], "tools": [{"name": "first_fn"}]}},
        {"custom_id": "b", "params": {"messages": [], "tools": [{"name": "second_fn"}]}}
    ]});
    let all = json!([
        "bedrock_fn",
        "chat_fn",
        "crm",
        "custom_fn",
        "flat_fn",
        "gemini_fn",
        "listed_fn",
        "nested_fn"
    ]);
    for (body, expected) in [(request, all), (batch, json!(["first_fn", "second_fn"]))] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(&endpoint, json!({})),
            loopback_http_client(),
        )
        .unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        let headers = json_headers();
        let body = body.to_string();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["tool_names"], expected, "{body}");
    }
}

#[tokio::test]
async fn stream_end_without_on_end_omits_body() {
    // Bytes arrived but `on_end` never ran (abnormal end): the terminated hook
    // omits the body/hash and marks the capture truncated.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let _ = inspector
        .on_chunk(&Bytes::from_static(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
        ))
        .await;
    drop(inspector); // on_end never ran
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(32))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert!(records[0].get("response_body").is_none());
    assert!(records[0].get("response_hash").is_none());
    assert_eq!(records[0]["response_body_truncated"], true);
}

#[tokio::test]
async fn framed_grpc_response_does_not_export_body() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let response_headers = content_type_headers("application/grpc");
    plugin
        .capture_final_response_body(&mut ctx, 200, &response_headers, b"\x00\x00\x00\x00\x02hi")
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert!(records[0].get("response_body").is_none());
    assert!(records[0].get("response_hash").is_none());
}

#[tokio::test]
async fn log_fallback_emits_from_summary_envelope() {
    // When no response hook consumed the staging entry, `log` emits using the
    // `TransactionSummary` envelope (proxy/consumer/client_ip/status).
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "privacy": { "include_client_ip": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut summary = create_test_transaction_summary();
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["client_ip"], "127.0.0.1");
    assert_eq!(records[0]["consumer_username"], "testuser");
    assert_eq!(records[0]["proxy_id"], "test-proxy");
    // The log fallback has no response-body access.
    assert!(records[0].get("response_body").is_none());
}

#[tokio::test]
async fn log_fallback_template_path_uses_the_matched_route_identifier() {
    // (proxy `listen_path`, proxy name, exported `path`). The rule is the one
    // the response hooks apply: `listen_path`, else the proxy name.
    let cases = [
        (Some("/test"), Some("Test Proxy"), Some("/test")),
        (Some("/test"), None, Some("/test")),
        (None, Some("Test Proxy"), Some("Test Proxy")),
        (None, None, None),
    ];
    for (listen_path, name, expected) in cases {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(&endpoint, json!({ "privacy": { "path_mode": "template" } })),
            loopback_http_client(),
        )
        .unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut proxy = create_test_proxy();
        proxy.listen_path = listen_path.map(str::to_string);
        proxy.name = name.map(str::to_string);
        let mut ctx = ctx_with_path(SENSITIVE_PATH, false);
        ctx.matched_proxy = Some(Arc::new(proxy));
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
            .await;
        // A provider error answered without a response-body hook: `log` is the
        // only hook left that can export the record.
        let mut summary = create_test_transaction_summary();
        summary.request_path = SENSITIVE_PATH.to_string();
        summary.proxy_name = name.map(str::to_string);
        summary.response_status_code = 502;
        summary.metadata = ctx.metadata.clone();
        plugin.log(&summary).await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "{listen_path:?} {name:?}");
        assert_eq!(
            records[0].get("path").and_then(Value::as_str),
            expected,
            "{listen_path:?} {name:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Review round 2: staging retention, provider precedence, sampled field,
// per-instance stream sampling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sampled_validator_rejected_response_emits_committed_status_and_body() {
    // rate 1, backend 2xx: the sampled audit record is deferred. A later
    // validator replaces the response, and the committed hook must export that
    // client-visible rejection rather than the backend success.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "sampling": { "rate": 1.0 } })),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    // Sampled backend 2xx at the audit hook: not emitted until commit.
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    let rejection_body = br#"{"error":"response schema validation failed"}"#;
    plugin
        .on_response_committed(&mut ctx, 422, &headers, rejection_body)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["status_code"], 422);
    assert_eq!(
        records[0]["response_body"],
        "{\"error\":\"response schema validation failed\"}"
    );
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["sampled"], true);
}

#[tokio::test]
async fn provider_prefers_ai_provider_over_federation_name() {
    // `ai_federation` publishes both keys; the exported provider must be
    // deterministic (the provider type), not HashMap-iteration-order dependent.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    ctx.metadata.insert(
        "ai_federation_provider".to_string(),
        "prod-route".to_string(),
    );
    ctx.metadata
        .insert("ai_provider".to_string(), "anthropic".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["provider"], "anthropic");
}

#[tokio::test]
async fn sampled_field_reflects_roll_not_emit_on_guardrail_capture() {
    // rate 0 but a guardrail fires: the record is emitted (capture_reason
    // guardrail) yet its `sampled` field reflects the (false) sampling roll.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    ctx.metadata
        .insert("ai_shield_rejected".to_string(), "true".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "guardrail");
    assert_eq!(records[0]["sampled"], false);
}

#[tokio::test]
async fn stream_sampling_reads_instance_staging_not_shared_metadata() {
    // Two coexisting instances share the record id; the second overwrites the
    // shared `sample_hit` metadata with its own roll. Instance A must still tee
    // its sampled error stream by reading its own staged roll.
    let cfg = |rate: f64| {
        config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "always_capture_on_error": false, "rate": rate }
            }),
        )
    };
    let instance_a = AiTranscriptAudit::new(&cfg(1.0), loopback_http_client()).unwrap();
    let instance_a = Arc::new(instance_a);
    let instance_b = AiTranscriptAudit::new(&cfg(0.0), loopback_http_client()).unwrap();
    let instance_b = Arc::new(instance_b);
    let mut ctx = make_ctx();
    let body_str = std::str::from_utf8(ai_request_body()).unwrap();
    let mut headers = ctx.headers.clone();
    // Instance A stages first (rate 1.0 -> sample_hit true).
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    instance_a.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sample_hit")
            .map(String::as_str),
        Some("true")
    );
    // Instance B stages next (rate 0.0) and overwrites the shared sample_hit.
    instance_b.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sample_hit")
            .map(String::as_str),
        Some("false")
    );
    // A must still tee its sampled 5xx SSE, reading its own staged roll.
    assert!(
        audit_stream_inspector(&instance_a, &mut ctx, 500, Some("text/event-stream")).is_some(),
        "instance A must tee its sampled error stream despite B overwriting shared sample_hit"
    );
    // B (un-sampled, error capture off) does not tee.
    assert!(
        audit_stream_inspector(&instance_b, &mut ctx, 500, Some("text/event-stream")).is_none()
    );
}

/// Stream reserve/tee gates require THIS instance's staging entry. A peer's
/// shared `MD_CANDIDATE` / `MD_SAMPLE_HIT` metadata must not reserve stream
/// capacity, force reqwest dispatch, or install a stream inspector on a
/// saturated instance or change its retained-byte/reservation lifecycle;
/// `StreamingCapture::Off` never tees; a locally staged sampled winner may tee
/// and its own reservation must revoke and release normally.
#[tokio::test]
async fn instance_ownership_gates_stream_reserve_and_sampled_tee() {
    let saturated = AiTranscriptAudit::new(
        &json!({
            "capture": { "request": true, "response": false, "streaming_response": "sampled" },
            "sampling": { "rate": 0.0, "always_capture_on_guardrail": false },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x",
                "on_buffer_full": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    let saturated = Arc::new(saturated);
    let headers = json_headers();
    for _ in 0..4096 {
        let mut filler = make_ctx();
        saturated
            .on_final_request_body_with_context(&mut filler, &headers, ai_request_body())
            .await;
    }

    let peer = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": "sampled" },
                "sampling": { "rate": 1.0, "always_capture_on_guardrail": false },
                "limits": { "max_stream_reservation_secs": 1 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let peer = Arc::new(peer);
    let mut ctx = make_ctx();
    assert!(matches!(
        peer.on_final_request_body_with_context(&mut ctx, &headers, stream_request_body())
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sample_hit")
            .map(String::as_str),
        Some("true")
    );

    assert!(matches!(
        saturated
            .on_final_request_body_with_context(&mut ctx, &headers, stream_request_body())
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    ctx.metadata.insert(
        "ai_transcript_audit.sample_hit".to_string(),
        "true".to_string(),
    );

    // `on_response_stream_selected` -> `stream_commit_selected`: shared marker
    // without local staging must not reserve stream capacity or mutate retained
    // byte / expiry accounting.
    let saturated_before_peer_stream = saturated.status_snapshot();
    saturated.on_response_stream_selected(&ctx, 200, Some("text/event-stream"));
    assert!(
        !saturated.forces_reqwest_dispatch(&ctx),
        "peer sample_hit must not authorize stream dispatch without local staging"
    );
    assert!(
        audit_stream_inspector(&saturated, &mut ctx, 200, Some("text/event-stream")).is_none(),
        "peer marker must not tee on a saturated instance"
    );
    let saturated_after_peer_stream = saturated.status_snapshot();
    assert_eq!(
        saturated_after_peer_stream.retained_bytes, saturated_before_peer_stream.retained_bytes,
        "peer stream markers must not acquire a retained-byte owner"
    );
    assert_eq!(
        saturated_after_peer_stream.stream_reservations_expired,
        saturated_before_peer_stream.stream_reservations_expired,
        "peer stream markers must not create a revocable reservation"
    );

    // `StreamingCapture::Off` never tees, even when this instance staged.
    let off = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": false, "response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let off = Arc::new(off);
    let mut off_ctx = make_ctx();
    off.on_final_request_body_with_context(&mut off_ctx, &headers, ai_request_body())
        .await;
    assert!(
        !off.forces_reqwest_dispatch(&off_ctx),
        "streaming off must not force reqwest dispatch"
    );
    assert!(
        audit_stream_inspector(&off, &mut off_ctx, 200, Some("text/event-stream")).is_none(),
        "streaming off must not tee SSE"
    );

    // Sampled mode with an owned winning roll may tee. Its reservation owns
    // only this instance's accounting and expiry must synchronously revoke the
    // capture before releasing those bytes.
    assert!(
        peer.forces_reqwest_dispatch(&ctx),
        "locally staged sampled winner must tee"
    );
    let peer_before_reservation = peer.status_snapshot();
    peer.on_response_stream_selected(&ctx, 200, Some("text/event-stream"));
    let mut peer_inspector =
        audit_stream_inspector(&peer, &mut ctx, 200, Some("text/event-stream"))
            .expect("locally staged sampled winner must install a stream inspector");
    let peer_probe = peer
        .stream_capture_probe(&ctx)
        .expect("owned stream must publish a local lifecycle slot");
    let peer_chunk = vec![b'p'; 4096];
    let _ = peer_inspector
        .on_chunk(&Bytes::copy_from_slice(&peer_chunk))
        .await;
    let peer_during_reservation = peer.status_snapshot();
    assert!(
        peer_during_reservation
            .retained_bytes
            .saturating_sub(peer_before_reservation.retained_bytes)
            >= peer_during_reservation.max_entry_retained_bytes,
        "fail-open stream capture must reserve the complete retained-record charge before copying"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    let revoked = peer_probe
        .snapshot()
        .expect("the live inspector retains only its revoked slot");
    assert!(revoked.revoked);
    assert_eq!(revoked.retained_capture_bytes, 0);
    let peer_after_expiry = peer.status_snapshot();
    assert_eq!(peer_after_expiry.retained_bytes, 0);
    assert_eq!(peer_after_expiry.stream_reservations_expired, 1);

    drop(peer_inspector);
    peer.on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(4096))
        .await;
    assert!(
        peer_probe.snapshot().is_none(),
        "terminal claim must release the revoked slot after accounting is gone"
    );
}

// ---------------------------------------------------------------------------
// Review round 3: fail-closed status, stream:true buffering, short-circuit
// request refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fail_closed_record_carries_503_status() {
    // on_sink_error=reject: once the sink is unhealthy, the client-visible
    // outcome is a 503 from the plugin, so the recovery-probe record must carry
    // 503 — not the backend 200 that would misreport a fail-closed outage.
    let server = MockServer::start().await;
    // First flush fails (flips sink unhealthy); everything after succeeds so the
    // 503 probe records land.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "on_sink_error": "reject"
        }
    });
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    let mut saw_503 = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let _ = plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let received = server.received_requests().await.unwrap_or_default();
        for req in &received {
            if let Ok(body) = serde_json::from_slice::<Value>(&req.body)
                && let Some(arr) = body.as_array()
                && arr.iter().any(|r| r["status_code"] == 503)
            {
                saw_503 = true;
            }
        }
        if saw_503 {
            break;
        }
    }
    assert!(
        saw_503,
        "fail-closed audit record must carry the client-visible 503 status"
    );
}

#[tokio::test]
async fn stream_true_request_is_not_buffered() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    // A stream:true candidate expects SSE; it must NOT request response buffering.
    let mut ctx = make_ctx();
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), stream_body)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true")
    );
    assert!(!plugin.should_buffer_response_body(&ctx));

    // A non-stream candidate still buffers its (JSON) response.
    let mut ctx2 = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx2, &json_headers(), ai_request_body())
        .await;
    assert!(plugin.should_buffer_response_body(&ctx2));
}

#[tokio::test]
async fn non_2xx_short_circuit_refreshes_staged_request_via_after_proxy() {
    // full_body mode captures raw request bytes. A before_proxy terminator
    // redacted request_body and then returned a non-2xx RejectBinary (no final
    // request-body hook, no synthetic response-body hooks). after_proxy must
    // refresh the staged request so the record reflects the redacted request,
    // not the pre-redaction prompt.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "mode": "full_body", "allow_full_body": true }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    // Downstream terminator redacted the body, then surfaced a provider 502.
    let redacted =
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"my ssn is [REDACTED]"}]}"#;
    ctx.metadata
        .insert("request_body".to_string(), redacted.to_string());
    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 502, &mut response_headers)
        .await;
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 502;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(
        !excerpt.contains("123-45-6789"),
        "pre-redaction SSN must not leak: {excerpt}"
    );
    assert!(
        excerpt.contains("[REDACTED]"),
        "record must reflect the redacted request: {excerpt}"
    );
}

// ---------------------------------------------------------------------------
// Review round 5: keyed body hashes, request-derived metadata redaction,
// transaction-log sampled flag, guardrail-override stream tee
// ---------------------------------------------------------------------------

/// Reference redactor sharing `secret`, used to compute expected keyed hashes.
fn keyed_reference(secret: &str) -> PiiRedactor {
    PiiRedactor::from_config(
        &["ssn".to_string()],
        &[],
        "[REDACTED:{type}]",
        true,
        Some(secret),
        "test",
    )
    .expect("valid redactor")
}

#[tokio::test]
async fn body_hashes_are_keyed_hmac_not_plain_sha256() {
    // With a configured hash_secret, the exported request/response hashes must
    // be HMAC-SHA256 under that key — reusing the redaction-placeholder key —
    // and never the plain SHA-256 an offline attacker could brute-force through
    // a predictable JSON wrapper.
    let secret = "fleet-stable-hmac-key-0123456789ab";
    let resp_body: &[u8] = br#"{"choices":[{"message":{"content":"hi"}}]}"#;
    let records =
        capture_roundtrip(json!({ "redaction": { "hash_secret": secret } }), resp_body).await;
    assert_eq!(records.len(), 1);
    let reference = keyed_reference(secret);
    assert_eq!(
        records[0]["request_hash"],
        json!(reference.keyed_hash_hex(ai_request_body()))
    );
    assert_eq!(
        records[0]["response_hash"],
        json!(reference.keyed_hash_hex(resp_body))
    );
    use sha2::Digest;
    let plain_request = hex::encode(sha2::Sha256::digest(ai_request_body()));
    assert_ne!(
        records[0]["request_hash"],
        json!(plain_request),
        "exported body hash must not be an unkeyed SHA-256 oracle"
    );

    // hash_only mode uses the same keyed digest for consistency.
    let hash_only = capture_roundtrip(
        json!({ "mode": "hash_only", "redaction": { "hash_secret": secret } }),
        resp_body,
    )
    .await;
    assert_eq!(hash_only.len(), 1);
    assert_eq!(
        hash_only[0]["request_hash"],
        json!(reference.keyed_hash_hex(ai_request_body()))
    );
}

#[tokio::test]
async fn body_hashes_without_secret_use_process_wide_random_key() {
    // No hash_secret: the fallback key is a PROCESS-WIDE random key shared by
    // every redactor built without a secret (config reloads, multiple
    // instances), so the same body hashes identically across instances — the
    // documented "correlatable within one process lifetime" guarantee — while
    // still never being a stable public SHA-256.
    let resp_body: &[u8] = br#"{"ok":true}"#;
    let first = capture_roundtrip(json!({}), resp_body).await;
    let second = capture_roundtrip(json!({}), resp_body).await;
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert_eq!(
        first[0]["request_hash"], second[0]["request_hash"],
        "fallback-keyed hashes must correlate across instances within one process"
    );
    use sha2::Digest;
    let plain_request = hex::encode(sha2::Sha256::digest(ai_request_body()));
    assert_ne!(
        first[0]["request_hash"],
        json!(plain_request),
        "fallback-keyed hash must not be an unkeyed SHA-256 oracle"
    );
}

#[tokio::test]
async fn pii_redactor_fallback_key_is_shared_across_constructions() {
    // Direct check on the shared utility: two separately-constructed redactors
    // without a hash_secret (a config reload) must produce identical keyed
    // hashes and identical hashed placeholders.
    let make = || {
        PiiRedactor::from_config(
            &["ssn".to_string()],
            &[],
            "[REDACTED:{type}]",
            true,
            None,
            "test",
        )
        .expect("valid redactor")
    };
    let first = make();
    let second = make();
    assert_eq!(
        first.keyed_hash_hex(b"payload"),
        second.keyed_hash_hex(b"payload"),
        "process-wide fallback key must survive redactor reconstruction"
    );
    assert_eq!(
        first.redact("ssn 123-45-6789"),
        second.redact("ssn 123-45-6789"),
        "hashed placeholders must stay correlatable across reconstructions"
    );
}

#[tokio::test]
async fn stream_hash_is_incremental_keyed_hmac_over_teed_bytes() {
    let secret = "fleet-stable-hmac-key-0123456789ab";
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "redaction": { "hash_secret": secret }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let chunk_a: &[u8] = b"data: {\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\n";
    let chunk_b: &[u8] = b"data: [DONE]\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk_a)).await;
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk_b)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(
            &mut ctx,
            200,
            &BodyOutcome::success((chunk_a.len() + chunk_b.len()) as u64),
        )
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let mut full_stream = chunk_a.to_vec();
    full_stream.extend_from_slice(chunk_b);
    assert_eq!(
        records[0]["response_hash"],
        json!(keyed_reference(secret).keyed_hash_hex(&full_stream)),
        "streamed hash must be the keyed HMAC over the full teed byte sequence"
    );
}

#[tokio::test]
async fn request_derived_model_and_tool_names_are_redacted() {
    // `model` and tool names are copied straight from the user request body, so
    // PII smuggled into them must not bypass redaction via the metadata side
    // door — in redacted_body AND metadata_only modes. full_body (the explicit
    // raw-capture opt-in) keeps the raw values.
    let body: &[u8] = br#"{"model":"gpt-4o-ssn-123-45-6789","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup-123-45-6789"}}]}"#;
    for overrides in [json!({}), json!({ "mode": "metadata_only" })] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(&endpoint, overrides.clone()),
            loopback_http_client(),
        )
        .expect("valid config");
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        let headers = json_headers();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await;
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "overrides: {overrides}");
        let model = records[0]["model"].as_str().expect("model");
        assert!(
            !model.contains("123-45-6789"),
            "raw SSN leaked through the model field ({overrides}): {model}"
        );
        assert!(model.contains("[REDACTED:ssn:"), "got: {model}");
        let tool = records[0]["tool_names"][0].as_str().expect("tool name");
        assert!(
            !tool.contains("123-45-6789"),
            "raw SSN leaked through a tool name ({overrides}): {tool}"
        );
        assert!(tool.contains("[REDACTED:ssn:"), "got: {tool}");
    }

    // full_body keeps the raw request-derived values (deliberate opt-in).
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "mode": "full_body", "allow_full_body": true }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["model"], "gpt-4o-ssn-123-45-6789");
}

#[tokio::test]
async fn transaction_log_sampled_flag_carries_roll_not_emit() {
    // rate 0 + guardrail override: the record emits, but the transaction-log
    // `sampled` metadata must carry the losing sampling roll (matching the
    // exported record's `sampled` field) — `sink_status` already conveys
    // whether a record was emitted.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "sampling": { "rate": 0.0, "always_capture_on_guardrail": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    ctx.metadata
        .insert("ai_shield_rejected".to_string(), "true".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sampled")
            .map(String::as_str),
        Some("false"),
        "transaction-log sampled flag must be the roll, not the emit decision"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("queued")
    );
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["sampled"], false);
    assert_eq!(records[0]["capture_reason"], "guardrail");
}

#[tokio::test]
async fn tool_governor_request_decision_forces_request_only_capture_and_is_harvested() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": {
                    "request": true,
                    "response": false,
                    "streaming_response": false
                },
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": true,
                    "always_capture_on_error": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    ctx.metadata.insert(
        "ai_tool_governor.decision".to_string(),
        "require_approval".to_string(),
    );
    ctx.metadata.insert(
        "ai_tool_governor.tool_names".to_string(),
        "lookup_customer".to_string(),
    );
    ctx.metadata
        .insert("ai_tool_governor.risk".to_string(), "high".to_string());
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 200;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["sampled"], false);
    assert_eq!(records[0]["capture_reason"], "guardrail");
    assert_eq!(
        records[0]["guardrails"]["ai_tool_governor.decision"],
        "require_approval"
    );
    assert_eq!(
        records[0]["guardrails"]["ai_tool_governor.tool_names"],
        "lookup_customer"
    );
    assert_eq!(records[0]["guardrails"]["ai_tool_governor.risk"], "high");
}

struct TerminalToolGovernorDecision;

#[async_trait]
impl Plugin for TerminalToolGovernorDecision {
    fn name(&self) -> &str {
        "terminal_tool_governor_decision"
    }

    fn priority(&self) -> u16 {
        priority::AI_TOOL_GOVERNOR
    }

    async fn on_response_stream_terminated(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        _outcome: &BodyOutcome,
    ) {
        ctx.metadata
            .insert("ai_tool_governor.decision".to_string(), "deny".to_string());
    }
}

#[tokio::test]
async fn tool_governor_buffered_and_terminal_stream_decisions_force_capture_but_allow_does_not() {
    let overrides = json!({
        "capture": {
            "request": true,
            "response": true,
            "streaming_response": true
        },
        "sampling": {
            "rate": 0.0,
            "always_capture_on_guardrail": true,
            "always_capture_on_error": false
        }
    });

    let buffered_server = mock_sink().await;
    let buffered_endpoint = format!("{}/ingest", buffered_server.uri());
    let buffered = AiTranscriptAudit::new(
        &config_with_sink(&buffered_endpoint, overrides.clone()),
        loopback_http_client(),
    )
    .unwrap();
    buffered.start_background_tasks().expect("live start");
    buffered.commit_background_tasks();
    let headers = json_headers();
    let mut buffered_ctx = make_ctx();
    buffered
        .on_final_request_body_with_context(&mut buffered_ctx, &headers, ai_request_body())
        .await;
    buffered_ctx.metadata.insert(
        "ai_tool_governor.decision".to_string(),
        "dry_run".to_string(),
    );
    buffered_ctx.metadata.insert(
        "ai_tool_governor.policy_ids".to_string(),
        "sensitive-tools".to_string(),
    );
    buffered
        .capture_final_response_body(&mut buffered_ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let buffered_records = wait_for_records(&buffered_server).await;
    assert_eq!(buffered_records.len(), 1);
    assert_eq!(buffered_records[0]["capture_reason"], "guardrail");
    assert_eq!(
        buffered_records[0]["guardrails"]["ai_tool_governor.decision"],
        "dry_run"
    );

    let stream_server = mock_sink().await;
    let stream_endpoint = format!("{}/ingest", stream_server.uri());
    let streaming = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(&stream_endpoint, overrides),
            loopback_http_client(),
        )
        .unwrap(),
    );
    streaming.start_background_tasks().expect("live start");
    streaming.commit_background_tasks();
    let mut stream_ctx = make_ctx();
    streaming
        .on_final_request_body_with_context(&mut stream_ctx, &headers, ai_request_body())
        .await;
    let mut inspector =
        audit_stream_inspector(&streaming, &mut stream_ctx, 200, Some("text/event-stream"))
            .expect("streaming capture is enabled");
    let stream =
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;
    let termination_plugins: Vec<Arc<dyn Plugin>> =
        vec![streaming.clone(), Arc::new(TerminalToolGovernorDecision)];
    drop(inspector);
    run_response_stream_termination_hooks(
        &termination_plugins,
        &mut stream_ctx,
        200,
        &BodyOutcome::success(stream.len() as u64),
    )
    .await;
    let stream_records = wait_for_records(&stream_server).await;
    assert_eq!(stream_records.len(), 1);
    assert_eq!(stream_records[0]["capture_reason"], "guardrail");
    assert_eq!(
        stream_records[0]["guardrails"]["ai_tool_governor.decision"],
        "deny"
    );

    let allow_server = mock_sink().await;
    let allow_endpoint = format!("{}/ingest", allow_server.uri());
    let allow = AiTranscriptAudit::new(
        &config_with_sink(
            &allow_endpoint,
            json!({
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": true,
                    "always_capture_on_error": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    allow.start_background_tasks().expect("live start");
    allow.commit_background_tasks();
    let mut allow_ctx = make_ctx();
    allow
        .on_final_request_body_with_context(&mut allow_ctx, &headers, ai_request_body())
        .await;
    allow_ctx
        .metadata
        .insert("ai_tool_governor.decision".to_string(), "allow".to_string());
    allow
        .capture_final_response_body(&mut allow_ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        allow_server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "an ordinary allow decision must not override a losing sampling roll"
    );
}

/// A governor config whose policy for `policy_key` redacts `TICKET-` references.
fn ticket_governor_config(policy_key: &str) -> Value {
    let policy = json!({
        "action": "redact_args",
        "blocked_arg_patterns": [{"name": "ticket", "regex": "TICKET-[0-9]+"}]
    });
    json!({ "tools": { policy_key: policy } })
}

/// Run one buffered response with a call to each of `tools` through a governor
/// built from `governor`, and return its unsampled audit record. The backend sends
/// the reference `governed`; another transform turns it into `delivered` before
/// the governor redacts the body. `redaction` is the audit's own `redaction` block.
async fn governor_redacted_record(
    governor: Value,
    tools: &[&str],
    redaction: Value,
    governed: &str,
    delivered: &str,
) -> Value {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let audit = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "redaction": redaction,
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": true,
                    "always_capture_on_error": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    audit.start_background_tasks().expect("live start");
    audit.commit_background_tasks();
    let dry_run = governor["mode"] == "dry_run";
    let governor = AiToolGovernor::new(&governor, loopback_http_client()).expect("governor config");
    let response = |reference: &str| {
        let calls: Vec<Value> = tools
            .iter()
            .enumerate()
            .map(|(index, tool)| {
                json!({
                    "id": format!("call_{index}"),
                    "type": "function",
                    "function": {
                        "name": tool,
                        "arguments": json!({ "ref": reference }).to_string()
                    }
                })
            })
            .collect();
        json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": calls
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string()
    };

    let mut headers = json_headers();
    let mut ctx = make_ctx();
    audit
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    let result = governor
        .on_response_body(&mut ctx, 200, &mut headers, response(governed).as_bytes())
        .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let redacted = governor
        .transform_response_body_with_context(
            &mut ctx,
            response(delivered).as_bytes(),
            Some("application/json"),
            &headers,
        )
        .await;
    assert_eq!(
        redacted.is_some(),
        !dry_run,
        "only an enforcing governor rewrites the matched argument"
    );
    let sent = redacted.unwrap_or_else(|| response(delivered).into_bytes());
    let result = governor
        .on_final_response_body(&mut ctx, 200, &headers, &sent)
        .await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    audit
        .capture_final_response_body(&mut ctx, 200, &headers, &sent)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{tools:?}");
    records[0].clone()
}

#[tokio::test]
async fn arguments_redacted_by_the_tool_governor_force_capture() {
    for (tool, governed) in [
        ("lookup", "TICKET-4711"),
        // The list holds names, so no name reads as "not fired".
        ("false", "TICKET-4711"),
        // Only the governor's transform sees the matching argument.
        ("lookup", "none"),
    ] {
        let governor = ticket_governor_config(tool);
        let record =
            governor_redacted_record(governor, &[tool], json!({}), governed, "TICKET-4711").await;
        assert_eq!(record["sampled"], false, "{record}");
        assert_eq!(record["capture_reason"], "guardrail", "{record}");
        let guardrails = &record["guardrails"];
        assert_eq!(guardrails["ai_tool_governor.decision"], "allow", "{record}");
        assert_eq!(
            guardrails["ai_tool_governor.redacted_tools"], tool,
            "{record}"
        );
    }
}

/// A global `dry_run` reports the match without rewriting the arguments, and that
/// report forces capture like a redaction does.
#[tokio::test]
async fn arguments_a_dry_run_governor_would_redact_force_capture() {
    let mut governor = ticket_governor_config("lookup");
    governor["mode"] = json!("dry_run");
    let record =
        governor_redacted_record(governor, &["lookup"], json!({}), "TICKET-1", "TICKET-1").await;
    assert_eq!(record["sampled"], false, "{record}");
    assert_eq!(record["capture_reason"], "guardrail", "{record}");
    let guardrails = &record["guardrails"];
    assert_eq!(guardrails["ai_tool_governor.decision"], "allow", "{record}");
    assert_eq!(
        guardrails["ai_tool_governor.redacted_tools"], "lookup",
        "{record}"
    );
    let response = record["response_body"].as_str().expect("response excerpt");
    assert!(response.contains("TICKET-1"), "{response}");
}

#[tokio::test]
async fn governor_tool_names_are_redacted_in_the_exported_guardrails() {
    // The governor keeps 256 bytes of a name, which cuts the second number.
    let shortened = format!("lookup-{}-123-45-6789", "a".repeat(239));
    for (tool, exported) in [
        ("lookup-123-45-6789", "lookup-[REDACTED"),
        (shortened.as_str(), "[REDACTED]"),
    ] {
        // An exact policy key would put the name into the configuration.
        let governor = ticket_governor_config("lookup-*");
        let record =
            governor_redacted_record(governor, &[tool], json!({}), "TICKET-1", "TICKET-1").await;
        for key in [
            "ai_tool_governor.tool_names",
            "ai_tool_governor.redacted_tools",
        ] {
            let names = record["guardrails"][key].as_str().expect("tool names");
            assert!(names.starts_with(exported), "{key}: {names}");
        }
        assert_eq!(
            record["guardrails"]["ai_tool_governor.policy_ids"], "lookup-*",
            "{record}"
        );
        assert!(!record.to_string().contains("123-45-67"), "{record}");
    }
}

#[tokio::test]
async fn each_governor_tool_name_is_redacted_by_itself() {
    let redaction = json!({
        "builtins": [],
        "custom_patterns": [{ "name": "customer", "regex": "^CUST-[0-9]{8}$" }]
    });
    let tools = ["CUST-12345678", "lookup", "CUST-87654321"];
    let governor = ticket_governor_config("*");
    let record =
        governor_redacted_record(governor, &tools, redaction, "TICKET-1", "TICKET-1").await;
    for key in [
        "ai_tool_governor.tool_names",
        "ai_tool_governor.redacted_tools",
    ] {
        let ledger = record["guardrails"][key].as_str().expect("tool names");
        let names: Vec<&str> = ledger.split(',').collect();
        assert_eq!(names.len(), 3, "{key}: {ledger}");
        assert!(names[0].starts_with("[REDACTED"), "{key}: {ledger}");
        assert_eq!(names[1], "lookup", "{key}: {ledger}");
        assert!(names[2].starts_with("[REDACTED"), "{key}: {ledger}");
    }
}

/// A comma separates the names of a ledger, so a name that contains one is not
/// listed: its parts would match no pattern written for the whole name.
#[tokio::test]
async fn governor_values_with_a_comma_are_withheld() {
    let redaction = json!({
        "builtins": [],
        "custom_patterns": [{ "name": "customer", "regex": "^CUST,[0-9]{8}$" }]
    });
    let named = "CUST,12345678";
    let mut governor = ticket_governor_config(named);
    governor["default_action"] = json!("allow");
    let record = governor_redacted_record(
        governor,
        &[named, "lookup"],
        redaction,
        "TICKET-1",
        "TICKET-1",
    )
    .await;
    let guardrails = &record["guardrails"];
    for (key, ledger) in [
        ("ai_tool_governor.tool_names", "[WITHHELD:comma],lookup"),
        ("ai_tool_governor.policy_ids", "[WITHHELD:comma]"),
        ("ai_tool_governor.redacted_tools", "[WITHHELD:comma]"),
    ] {
        assert_eq!(guardrails[key], ledger, "{key}: {record}");
    }
    assert!(!guardrails.to_string().contains("12345678"), "{record}");
}

#[tokio::test]
async fn transcript_internal_lifecycle_state_never_reaches_transaction_log_metadata() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let logged = clone_log_metadata(&ctx);
    for key in logged.keys() {
        assert!(
            !matches!(
                key.as_str(),
                "ai_transcript_audit.candidate"
                    | "ai_transcript_audit.sample_hit"
                    | "ai_transcript_audit.stream_request"
                    | "ai_transcript_audit.final_req_seen"
            ),
            "internal transcript state leaked to logs: {key}"
        );
    }
    assert!(
        logged.contains_key("ai_transcript_audit.record_id"),
        "documented candidate correlation metadata must remain available"
    );
}

#[tokio::test]
async fn local_dedup_replay_is_staged_first_and_emits_exactly_one_marked_record() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let audit = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "sampling": { "rate": 1.0 } })),
        loopback_http_client(),
    )
    .unwrap();
    audit.start_background_tasks().expect("live start");
    audit.commit_background_tasks();
    let dedup = RequestDeduplication::new(
        &json!({ "scope_by_consumer": false }),
        loopback_http_client(),
    )
    .unwrap();
    assert!(
        audit.priority() < dedup.priority(),
        "audit staging must run before a replay can terminate the chain"
    );
    let request_body = ai_request_body();
    let response_body = br#"{"id":"chatcmpl-1","choices":[{"message":{"content":"ok"}}]}"#;

    let mut first = make_ctx();
    first.request_body_bytes = Some(Bytes::copy_from_slice(request_body));
    first.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(request_body.to_vec()).unwrap(),
    );
    let mut first_headers = json_headers();
    first_headers.insert(
        "idempotency-key".to_string(),
        "audit-replay-key".to_string(),
    );
    assert!(matches!(
        audit.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    dedup
        .on_final_response_body(&mut first, 200, &json_headers(), response_body)
        .await;
    audit
        .capture_final_response_body(&mut first, 200, &json_headers(), response_body)
        .await;

    let mut replay = make_ctx();
    replay.request_body_bytes = Some(Bytes::copy_from_slice(request_body));
    replay.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(request_body.to_vec()).unwrap(),
    );
    let mut replay_headers = json_headers();
    replay_headers.insert(
        "idempotency-key".to_string(),
        "audit-replay-key".to_string(),
    );
    assert!(matches!(
        audit.before_proxy(&mut replay, &mut replay_headers).await,
        PluginResult::Continue
    ));
    let replay_result = dedup.before_proxy(&mut replay, &mut replay_headers).await;
    let (status, headers, body) = match replay_result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
        } => (status_code, headers, body),
        other => panic!("expected cached replay, got {other:?}"),
    };
    assert_eq!(
        replay
            .metadata
            .get("request_deduplication.replayed")
            .map(String::as_str),
        Some("true")
    );
    audit
        .capture_final_response_body(&mut replay, status, &headers, &body)
        .await;

    let records = wait_for_total_records(&server, 2).await;
    assert_eq!(
        records.len(),
        2,
        "the original and replay must each emit exactly one record"
    );
    let replay_records: Vec<&Value> = records
        .iter()
        .filter(|record| record["cache"]["request_deduplication.replayed"].as_str() == Some("true"))
        .collect();
    assert_eq!(replay_records.len(), 1);
    assert_eq!(replay_records[0]["status_code"], 200);
    assert!(replay_records[0]["response_body"].is_string());
    assert_ne!(records[0]["record_id"], records[1]["record_id"]);
}

#[tokio::test]
async fn request_guardrail_after_staging_tees_unsampled_stream() {
    // capture.streaming_response = "sampled" with a losing roll: a request-side
    // guardrail (ai_prompt_shield 2925 / ai_semantic_firewall 2968 /
    // ai_request_guard 2975) fires AFTER this plugin staged at 2740 but BEFORE
    // the proxy's dispatch decision. The tee gate is evaluated at dispatch
    // time, so always_capture_on_guardrail still captures response evidence.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": "sampled" },
                "sampling": { "rate": 0.0, "always_capture_on_guardrail": true }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    // Losing roll, no guardrail yet: not teed.
    assert!(!plugin.forces_reqwest_dispatch(&ctx));
    // A request-side guardrail publishes its marker after staging.
    ctx.metadata
        .insert("ai_shield_redacted".to_string(), "true".to_string());
    assert!(
        plugin.forces_reqwest_dispatch(&ctx),
        "request-side guardrail hit must tee the un-sampled stream"
    );
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("guardrail-flagged un-sampled stream must get an inspector");
    let stream: &[u8] = b"data: {\"choices\":[{\"delta\":{\"content\":\"evidence\"}}]}\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "guardrail");
    assert!(
        records[0]["response_hash"].is_string(),
        "guardrail-teed stream must carry response evidence"
    );
    assert!(
        records[0]["response_body"]
            .as_str()
            .unwrap_or_default()
            .contains("evidence")
    );

    // With the guardrail override disabled, the same hit must NOT tee.
    let no_override = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": "sampled" },
                "sampling": { "rate": 0.0, "always_capture_on_guardrail": false }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let no_override = Arc::new(no_override);
    let mut ctx2 = make_ctx();
    no_override
        .on_final_request_body_with_context(&mut ctx2, &headers, ai_request_body())
        .await;
    ctx2.metadata
        .insert("ai_shield_redacted".to_string(), "true".to_string());
    assert!(!no_override.forces_reqwest_dispatch(&ctx2));
    assert!(
        audit_stream_inspector(&no_override, &mut ctx2, 200, Some("text/event-stream")).is_none()
    );
}

// ---------------------------------------------------------------------------
// Review round 6: content-type re-pin gate, non-retryable sink 4xx health,
// SSE delta reassembly, metadata_only empty-redactor, staged sampled flag,
// deferred sink_status
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stream_true_request_is_not_re_pinned_by_content_type_hook() {
    // `should_buffer_response_body_for_content_type` also runs when the proxy
    // re-evaluates buffer-vs-stream for a released response. It must honor the
    // same per-request `stream: true` opt-out as `should_buffer_response_body`,
    // or a co-located plugin's released non-SSE JSON stream response gets
    // re-pinned to the buffered path.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let headers = json_headers();
    let mut ctx = make_ctx();
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, stream_body)
        .await;
    assert!(
        !plugin.should_buffer_response_body_for_content_type(
            &ctx,
            Some("application/json"),
            200,
            &headers,
        ),
        "stream:true request must never be re-pinned to buffered by the content-type hook"
    );

    // A non-stream candidate still buffers a JSON response via this hook.
    let mut ctx2 = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx2, &headers, ai_request_body())
        .await;
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx2,
        Some("application/json"),
        200,
        &headers,
    ));
}

#[tokio::test]
async fn non_candidate_json_is_not_re_pinned_by_content_type_hook() {
    // Review round 7: a non-AI JSON POST is classified `candidate=false`; its
    // (possibly large) ordinary JSON response must not be re-pinned to the
    // buffered path by the content-type re-evaluation — `on_final_response_body`
    // would ignore it anyway. The hook must mirror `should_buffer_response_body`'s
    // full per-request decision, including the candidate tri-state.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let headers = json_headers();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, br#"{"order_id":42,"total":9.99}"#)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false")
    );
    assert!(
        !plugin.should_buffer_response_body_for_content_type(
            &ctx,
            Some("application/json"),
            200,
            &headers,
        ),
        "candidate=false must suppress content-type re-pinning of non-AI JSON responses"
    );
    // The two buffering hooks must agree on the classified non-AI request.
    assert!(!plugin.should_buffer_response_body(&ctx));

    // With no candidate marker at all (request never went through staging),
    // both hooks fall back to the same POST + JSON-request heuristic.
    let unstaged = make_ctx();
    assert!(plugin.should_buffer_response_body(&unstaged));
    assert!(
        plugin.should_buffer_response_body_for_content_type(
            &unstaged,
            Some("application/json"),
            200,
            &headers,
        ),
        "hooks must never disagree for an unstaged request"
    );
}

/// Drive one plugin through `count` audited transactions against a live sink.
async fn emit_audited_transactions(plugin: &AiTranscriptAudit, count: usize) {
    let headers = json_headers();
    for _ in 0..count {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        plugin
            .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
    }
}

/// Poll until the published `batch_discard` loss for this plugin has grown by
/// at least `expected`, then return the observed growth.
async fn wait_for_batch_discard_growth(before: u64, expected: u64) -> u64 {
    let mut grown = 0;
    for _ in 0..60 {
        let total = dropped_total("ai_transcript_audit", SinkLossReason::BatchDiscard);
        grown = total.saturating_sub(before);
        if grown >= expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    grown
}

/// A permanent 4xx discards the batch WITHOUT retrying, so the shared retry
/// loop returns success and never sees the loss. The plugin must publish it
/// itself, once per lost RECORD rather than once per discard event, or the
/// documented `ferrum_plugin_log_sink_records_dropped_total` stays at zero
/// while the collector is silently throwing audit records away.
#[tokio::test]
async fn permanent_4xx_discard_counts_every_lost_record() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &json!({
            "sink": {
                "type": "http",
                "endpoint_url": endpoint,
                "allow_insecure_loopback": true,
                "batch_size": 2,
                "flush_interval_ms": 100,
                "max_retries": 0
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let before = dropped_total("ai_transcript_audit", SinkLossReason::BatchDiscard);
    emit_audited_transactions(&plugin, 2).await;
    let grown = wait_for_batch_discard_growth(before, 2).await;
    assert!(
        grown >= 2,
        "both records lost to the permanent 400 must be published as batch_discard (grew by \
         {grown})"
    );
}

/// The terminal outcomes that DO return an error to the shared retry loop must
/// keep reaching the same counter: an exhausted retryable status, and a 2xx
/// whose acknowledgement fails validation (which is not a delivery).
#[tokio::test]
async fn exhausted_retry_and_failed_acknowledgement_count_lost_records() {
    let unavailable = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&unavailable)
        .await;
    let plugin = AiTranscriptAudit::new(
        &json!({
            "sink": {
                "type": "http",
                "endpoint_url": format!("{}/ingest", unavailable.uri()),
                "allow_insecure_loopback": true,
                "batch_size": 1,
                "flush_interval_ms": 100,
                "max_retries": 0
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let before = dropped_total("ai_transcript_audit", SinkLossReason::BatchDiscard);
    emit_audited_transactions(&plugin, 1).await;
    let grown = wait_for_batch_discard_growth(before, 1).await;
    assert!(
        grown >= 1,
        "a record lost after the retry budget is exhausted must be published (grew by {grown})"
    );

    // A 2xx whose acknowledgement body reports failure is an ambiguous
    // delivery: the batch is returned for retry and, once exhausted, lost.
    let bad_ack = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"status":"rejected"}"#))
        .mount(&bad_ack)
        .await;
    let ack_plugin = AiTranscriptAudit::new(
        &json!({
            "sink": {
                "type": "http",
                "endpoint_url": format!("{}/ingest", bad_ack.uri()),
                "allow_insecure_loopback": true,
                "batch_size": 1,
                "flush_interval_ms": 100,
                "max_retries": 0,
                "ack_policy": "json"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    ack_plugin.start_background_tasks().expect("live start");
    ack_plugin.commit_background_tasks();
    let before = dropped_total("ai_transcript_audit", SinkLossReason::BatchDiscard);
    emit_audited_transactions(&ack_plugin, 1).await;
    let grown = wait_for_batch_discard_growth(before, 1).await;
    assert!(
        grown >= 1,
        "a record whose acknowledgement failed validation must be published (grew by {grown})"
    );
}

#[tokio::test]
async fn non_retryable_sink_4xx_marks_sink_unhealthy_under_reject() {
    // A collector returning a non-retryable non-2xx (e.g. 401 from an expired
    // token) passes through the shared batch helper as Ok (batch discarded, no
    // retry) — but every record was lost, so under on_sink_error=reject the
    // sink must go unhealthy and subsequent buffered-response requests must be
    // rejected rather than flow unaudited.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "on_sink_error": "reject"
        }
    });
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    let mut saw_reject = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let result = plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        if matches!(
            result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ) {
            assert_eq!(
                ctx.metadata
                    .get("ai_transcript_audit.sink_status")
                    .map(String::as_str),
                Some("rejected")
            );
            saw_reject = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        saw_reject,
        "a 401-discarding collector must flip the sink unhealthy and reject audited traffic"
    );
}

/// The published phase list must name `after_proxy`, and that name must be
/// backed by an implemented hook rather than by prose.
///
/// `plugin_doc_parity_tests` already proves the execution-order table and the
/// parity registry agree with EACH OTHER — and both omitted the same
/// implemented hook, so mutual agreement is not evidence. This binds the
/// metadata to observable behaviour instead: the reject-path opt-ins, and an
/// `after_proxy` call that performs the short-circuit request capture no other
/// hook in the sequence performed.
#[tokio::test]
async fn active_phases_metadata_names_the_implemented_after_proxy_hook() {
    use ferrum_edge::plugins::builtin_plugin_parity_meta;

    let meta = builtin_plugin_parity_meta("ai_transcript_audit").expect("parity meta");
    assert!(
        meta.active_phases
            .split(',')
            .map(str::trim)
            .any(|phase| phase == "after_proxy"),
        "the parity registry must name the implemented after_proxy hook: {}",
        meta.active_phases
    );

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    assert!(plugin.applies_after_proxy_on_reject());
    assert!(plugin.may_replace_rejection_response());

    // A `before_proxy` short circuit never runs the final request-body hook, so
    // `after_proxy` is the only place the staged request is captured. The
    // published request hash is that capture's observable output.
    const REQUEST_HASH: &str = "ai_transcript_audit.request_hash";
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        std::str::from_utf8(ai_request_body()).unwrap().to_string(),
    );
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert!(
        !ctx.metadata.contains_key(REQUEST_HASH),
        "provisional staging must not hash the request"
    );

    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 503, &mut response_headers)
        .await;
    assert!(
        ctx.metadata.contains_key(REQUEST_HASH),
        "after_proxy must capture the staged request on a short-circuited transaction"
    );
}

/// `sampling.max_records_per_minute` is documented as a volume cap that drops
/// records and NEVER rejects traffic. Once the window is exhausted the record
/// can no longer be exported, so a fail-closed sink policy must not select a
/// `503` on its behalf: that denies traffic for an audit record which could not
/// have been written either way, and (with `on_buffer_full: reject`) burns a
/// queue permit and a retained-byte reservation a still-exportable record could
/// use.
#[tokio::test]
async fn exhausted_sampling_cap_never_rejects_under_fail_closed_sink() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &json!({
            "sampling": { "max_records_per_minute": 1 },
            "sink": {
                "type": "http",
                "endpoint_url": endpoint,
                "allow_insecure_loopback": true,
                "batch_size": 1,
                "flush_interval_ms": 100,
                "max_retries": 0,
                "on_buffer_full": "reject",
                "on_sink_error": "reject"
            }
        }),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    // The one record this window allows is captured, exported, and refused by
    // the collector, which flips the sink unhealthy.
    emit_audited_transactions(&plugin, 1).await;
    let mut unhealthy = false;
    for _ in 0..60 {
        if !plugin.status_snapshot().sink_healthy {
            unhealthy = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        unhealthy,
        "the 400-discarding collector must publish an unhealthy sink, or this test proves nothing"
    );

    // Every later transaction in the same window is over the cap, so no record
    // can be produced for it. Fail-closed admission must stand down on all
    // three gates instead of returning 503.
    for attempt in 0..3 {
        let mut ctx = make_ctx();
        let mut response_headers = headers.clone();
        let request_gate = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        assert!(
            matches!(request_gate, PluginResult::Continue),
            "attempt {attempt}: an over-cap request must not be rejected on the request path"
        );
        let after_proxy_gate = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        assert!(
            matches!(after_proxy_gate, PluginResult::Continue),
            "attempt {attempt}: an over-cap request must not be rejected in after_proxy"
        );
        let commit_gate = plugin
            .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        assert!(
            matches!(commit_gate, PluginResult::Continue),
            "attempt {attempt}: an over-cap request must not be rejected at buffered commit"
        );
        plugin
            .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        assert_ne!(
            ctx.metadata
                .get("ai_transcript_audit.sink_status")
                .map(String::as_str),
            Some("rejected"),
            "attempt {attempt}: an over-cap transaction must never report a sink rejection"
        );
    }

    // The sink is still unhealthy — the cap suppressed export, it did not
    // silently repair the collector.
    assert!(
        !plugin.status_snapshot().sink_healthy,
        "suppressing export must not fabricate sink health"
    );
}

#[tokio::test]
async fn unhealthy_sink_rejects_unsampled_candidate_that_may_emit_at_commit() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sampling": { "rate": 0.0, "always_capture_on_error": true },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint,
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    // Emit one error record so the collector 401 marks the sink unhealthy.
    let mut error_ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut error_ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut error_ctx, 500, &headers, br#"{"error":"backend"}"#)
        .await;

    let mut saw_reject = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let result = plugin
            .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        if matches!(
            result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ) {
            saw_reject = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        saw_reject,
        "an unsampled candidate that a later validator may turn into an error must fail closed"
    );
}

#[tokio::test]
async fn sink_2xx_after_4xx_restores_health() {
    // Recovery stays on the probe model: once the collector answers 2xx again,
    // the flushed probe records flip sink_healthy back and rejects stop.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(403))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "on_sink_error": "reject"
        }
    });
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    let mut saw_reject = false;
    let mut recovered = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let result = plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        match result {
            PluginResult::Reject { .. } => saw_reject = true,
            PluginResult::Continue if saw_reject => {
                recovered = true;
                break;
            }
            _ => {}
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        saw_reject,
        "the initial 403 must reject at least one request"
    );
    assert!(
        recovered,
        "a successful batch send must restore sink health and stop the rejects"
    );
}

#[tokio::test]
async fn sse_pii_split_across_deltas_is_redacted_in_reassembled_excerpt() {
    // PII split across `delta.content` fragments evades per-frame regexes; in
    // redacted_body mode the exported excerpt must be the redaction of the
    // REASSEMBLED per-choice completion text.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    // The SSN 123-45-6789 is split so no single frame matches the regex.
    let chunks: [&[u8]; 4] = [
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"your ssn is 123-\"}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"45-67\"}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"89 ok\"}}]}\n\n",
        b"data: [DONE]\n\n",
    ];
    let mut total = 0u64;
    for chunk in chunks {
        let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
        total += chunk.len() as u64;
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(total))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"].as_str().expect("excerpt");
    assert!(
        !excerpt.contains("123-45-6789") && !excerpt.contains("45-67"),
        "split-delta SSN must not survive reassembled redaction: {excerpt}"
    );
    assert!(
        excerpt.contains("[REDACTED:ssn:"),
        "reassembled excerpt must carry the redaction placeholder: {excerpt}"
    );
    assert!(
        excerpt.contains("sse_reassembled"),
        "SSE excerpt must be annotated as reassembled completion text: {excerpt}"
    );
    assert!(
        excerpt.contains("your ssn is"),
        "non-PII completion text must survive reassembly: {excerpt}"
    );
}

#[tokio::test]
async fn malformed_optional_sse_fields_do_not_bypass_split_pii_redaction() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let chunks: [&[u8]; 3] = [
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"alice@\"}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"finish_reason\":123,\"delta\":{\"content\":\"example.com\",\"tool_calls\":[{\"index\":0,\"id\":7,\"type\":false,\"function\":{\"name\":[],\"arguments\":{}}}]}}]}\n\n",
        b"data: [DONE]\n\n",
    ];
    let mut total = 0u64;
    for chunk in chunks {
        let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
        total += chunk.len() as u64;
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(total))
        .await;

    let records = wait_for_records(&server).await;
    let excerpt = records[0]["response_body"]
        .as_str()
        .expect("response excerpt");
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED:email"), "{excerpt}");
    assert!(!excerpt.contains("alice@") && !excerpt.contains("example.com"));
    // Skipped optional fields are reported rather than silently dropped, and
    // the report carries only compiled-in field paths.
    let parsed: Value = serde_json::from_str(excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["malformed_fields"],
        json!([
            "choices[].delta.tool_calls[].function.arguments",
            "choices[].delta.tool_calls[].function.name",
            "choices[].delta.tool_calls[].id",
            "choices[].delta.tool_calls[].type",
            "choices[].finish_reason",
        ]),
        "{excerpt}"
    );
    // A malformed `finish_reason` is ignorable, so no reason is claimed.
    assert!(parsed.get("finish_reason").is_none(), "{excerpt}");
}

/// Drive one SSE capture through the streaming tee and return the exported
/// response excerpt. Shared by the malformed-field regressions below, which all
/// differ only in the frames they feed.
async fn reassembled_sse_excerpt(frames: &[&str]) -> String {
    let record = sse_stream_record(json!({}), frames).await;
    record["response_body"]
        .as_str()
        .expect("response excerpt")
        .to_string()
}

/// The record of a streamed response that sent `frames`, captured under
/// `limits`.
async fn sse_stream_record(limits: Value, frames: &[&str]) -> Value {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true }, "limits": limits }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let mut total = 0u64;
    for frame in frames {
        let chunk = format!("data: {frame}\n\n");
        let _ = inspector
            .on_chunk(&Bytes::copy_from_slice(chunk.as_bytes()))
            .await;
        total += chunk.len() as u64;
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(total))
        .await;
    wait_for_records(&server).await[0].clone()
}

#[tokio::test]
async fn malformed_tool_arguments_never_reach_the_stream_audit_sink() {
    for arguments in [
        r#"{"password":"prefixfreecredential""#,
        "benign but incomplete",
    ] {
        let frame = json!({
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"tool_calls": [{
                "index": 0,
                "id": "call_a",
                "type": "function",
                "function": {"name": "lookup", "arguments": arguments}
            }]}}]
        })
        .to_string();
        let excerpt = reassembled_sse_excerpt(&[&frame, "[DONE]"]).await;
        assert!(!excerpt.contains("prefixfreecredential"));
        assert!(!excerpt.contains("benign but incomplete"));
        let parsed: Value = serde_json::from_str(&excerpt).unwrap();
        let function = &parsed["tool_calls"]["0"][0]["function"];
        assert_eq!(function["name"], "lookup");
        assert_eq!(function["arguments"], "[UNPARSEABLE]");
        assert_eq!(function["arguments_redaction_failed"], true);
    }
}

#[tokio::test]
async fn malformed_and_valid_tool_arguments_are_redacted_in_buffered_audit_records() {
    let server = mock_sink().await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&format!("{}/ingest", server.uri()), json!({})),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().unwrap();
    plugin.commit_background_tasks();
    let body = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "assistant", "tool_calls": [
            {"function": {"name": "broken", "arguments": "{\"password\":\"hiddenbroken\""}},
            {"function": {"name": "valid", "arguments": "{\"password\":\"hiddenvalid\"}"}}
        ]}]
    }))
    .unwrap();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), &body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &json_headers(), b"{}")
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let wire = serde_json::to_string(&records).unwrap();
    assert!(!wire.contains("hiddenbroken"));
    assert!(!wire.contains("hiddenvalid"));
    let request: Value =
        serde_json::from_str(records[0]["request_body"].as_str().unwrap()).unwrap();
    let calls = &request["messages"][0]["tool_calls"];
    assert_eq!(calls[0]["function"]["arguments"], "[UNPARSEABLE]");
    assert_eq!(calls[0]["function"]["arguments_redaction_failed"], true);
    let valid: Value =
        serde_json::from_str(calls[1]["function"]["arguments"].as_str().unwrap()).unwrap();
    assert!(valid["password"].as_str().unwrap().contains("REDACTED"));
    assert!(
        calls[1]["function"]
            .get("arguments_redaction_failed")
            .is_none()
    );
}

#[tokio::test]
async fn malformed_tool_call_array_element_does_not_force_raw_frame_fallback() {
    // A non-object `tool_calls` element carries no fragment at all, so it must
    // neither abort reassembly (per-frame redaction cannot see the email split
    // across the two `delta.content` fragments) nor mark the choice as holding
    // an unidentified call: the well-formed indexed sibling keeps full fidelity.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"carol@","tool_calls":[{"index":0,"id":"call_x","type":"function","function":{"name":"lookup","arguments":"{}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"example.net","tool_calls":[42]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED:email"), "{excerpt}");
    assert!(
        !excerpt.contains("carol@") && !excerpt.contains("example.net"),
        "split PII must not survive a malformed tool-call element: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["malformed_fields"],
        json!(["choices[].delta.tool_calls[]"]),
        "{excerpt}"
    );
    // The well-formed sibling call is still attributed normally.
    assert_eq!(parsed["tool_calls"]["0"][0]["id"], "call_x");
}

#[tokio::test]
async fn empty_tool_call_array_never_forces_the_raw_frame_fallback() {
    // An empty `tool_calls` array must not abort reassembly: the split email
    // spans two `delta.content` fragments and per-frame redaction cannot see
    // it. Empty arrays also must not count as contributing tool-call deltas,
    // or a later single indexless call would be poisoned into withholding
    // despite being unambiguous by construction.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"dave@","tool_calls":[]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"example.org","tool_calls":[{"id":"call_y","type":"function","function":{"name":"notify","arguments":"{}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED:email"), "{excerpt}");
    assert!(
        !excerpt.contains("dave@") && !excerpt.contains("example.org"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert!(parsed.get("malformed_fields").is_none(), "{excerpt}");
    // Position is exported as `position`, never as a fabricated `index`.
    assert_eq!(parsed["tool_calls"]["0"][0]["position"], 0, "{excerpt}");
    assert!(
        parsed["tool_calls"]["0"][0].get("index").is_none(),
        "{excerpt}"
    );
    assert!(
        parsed["tool_calls"]["0"][0]
            .get("arguments_withheld")
            .is_none(),
        "{excerpt}"
    );
    assert_eq!(parsed["tool_calls"]["0"][0]["id"], "call_y", "{excerpt}");
    assert_eq!(
        parsed["tool_calls"]["0"][0]["function"]["name"], "notify",
        "{excerpt}"
    );
    assert_eq!(
        parsed["tool_calls"]["0"][0]["function"]["arguments"], "{}",
        "{excerpt}"
    );
}

#[tokio::test]
async fn repeated_indexless_tool_calls_withhold_arguments_instead_of_falling_back() {
    // The real ambiguity case: a later indexless frame could continue any prior
    // call. Guessing would splice unrelated calls; falling back to raw frames
    // would export the two argument halves separately (and a sensitive key can
    // straddle them). Both fragments are therefore withheld behind the fixed
    // placeholder, and the capture stays on the reassembled path.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_z","function":{"arguments":"{\"client_secret\":"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"\"sk-live-zzz\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(
        !excerpt.contains("sk-live-zzz") && !excerpt.contains("client_secret"),
        "split tool arguments must not be exported piecemeal: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 1, "{excerpt}");
    assert_eq!(calls[0]["position"], 0, "{excerpt}");
    assert!(calls[0].get("index").is_none(), "{excerpt}");
    assert_eq!(calls[0]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(
        calls[0]["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
        "{excerpt}"
    );
    // Unidentified entries also drop their positionally merged scalars under
    // ambiguity — otherwise a provider-controlled id/name would still export.
    assert!(calls[0].get("id").is_none(), "{excerpt}");
    assert!(calls[0]["function"].get("name").is_none(), "{excerpt}");
    assert!(!excerpt.contains("call_z"), "{excerpt}");
}

#[tokio::test]
async fn malformed_choice_indices_never_share_one_unattributed_bucket() {
    // `index` is identity-bearing: coercing a malformed value to 0 would
    // concatenate unrelated completions, and routing every malformed value to
    // one shared bucket does the same thing one step removed. Each malformed
    // occurrence gets its own ordinal, including two collisions inside a single
    // frame, and the ambiguous payload is withheld rather than guessed.
    for malformed_index in ["\"0\"", "-1", "1.5", "null", "18446744073709551616", "{}"] {
        let same_frame_collision = format!(
            r#"{{"object":"chat.completion.chunk","choices":[{{"index":{malformed_index},"delta":{{"content":"beta"}}}},{{"index":{malformed_index},"delta":{{"content":"gamma"}}}}]}}"#
        );
        let excerpt = reassembled_sse_excerpt(&[
            r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"alpha"}}]}"#,
            same_frame_collision.as_str(),
            "[DONE]",
        ])
        .await;
        let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
        let completion_text = parsed["completion_text"]
            .as_object()
            .expect("completion text");
        // Three distinct buckets: the real choice plus two per-occurrence
        // unattributed buckets that must not have merged with each other.
        assert_eq!(
            completion_text.len(),
            3,
            "index {malformed_index} collapsed buckets: {excerpt}"
        );
        for key in ["0", "unattributed:0", "unattributed:1"] {
            assert_eq!(
                completion_text[key], "[REDACTED:ambiguous_choice]",
                "index {malformed_index} key {key}: {excerpt}"
            );
        }
        assert_eq!(
            parsed["choice_identity_ambiguous"], true,
            "index {malformed_index}: {excerpt}"
        );
        assert_eq!(
            parsed["completion_text_withheld"], true,
            "index {malformed_index}: {excerpt}"
        );
        assert_eq!(
            parsed["malformed_fields"],
            json!(["choices[].index"]),
            "index {malformed_index}: {excerpt}"
        );
    }
}

#[tokio::test]
async fn complete_sensitive_arguments_followed_by_junk_are_not_concatenated() {
    // The concrete leak a shared unattributed bucket creates: a *complete*
    // sensitive JSON argument concatenated with unrelated junk stops parsing as
    // JSON, so the recursive sensitive-key redaction never runs and the value
    // escapes through the generic-pattern fallback. Two malformed tool indices
    // must land in different buckets, and the ambiguity must withhold both.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":"x","function":{"arguments":"{\"password\":\"s3cr3t-value\"}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":"y","function":{"arguments":"trailing junk"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("s3cr3t-value"),
        "a complete sensitive argument must never be broken out of JSON shape by \
         an unrelated malformed-index fragment: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "malformed indices merged: {excerpt}");
    for (occurrence, call) in calls.iter().enumerate() {
        assert_eq!(call["index_unattributed"], true, "{excerpt}");
        assert_eq!(call["occurrence"], occurrence as u64, "{excerpt}");
        assert_eq!(call["arguments_withheld"], true, "{excerpt}");
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{excerpt}"
        );
    }
    assert_eq!(
        parsed["malformed_fields"],
        json!(["choices[].delta.tool_calls[].index"]),
        "{excerpt}"
    );
}

#[tokio::test]
async fn two_malformed_tool_indices_in_one_frame_stay_separate_and_redacted() {
    // Same-frame collision: two malformed indices inside one delta are distinct
    // array entries, so each keeps its own bucket and its own parseable
    // arguments. Concatenating them would break both JSON documents and defeat
    // sensitive-key redaction; a single delta is not ambiguous, so nothing is
    // withheld here.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":"a","function":{"arguments":"{\"password\":\"alpha-secret\"}"}},{"index":[],"function":{"arguments":"{\"password\":\"beta-secret\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("alpha-secret") && !excerpt.contains("beta-secret"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "same-frame merge: {excerpt}");
    for (occurrence, call) in calls.iter().enumerate() {
        assert_eq!(call["index_unattributed"], true, "{excerpt}");
        assert_eq!(call["occurrence"], occurrence as u64, "{excerpt}");
        assert!(call.get("arguments_withheld").is_none(), "{excerpt}");
        let raw_arguments = call["function"]["arguments"].as_str().expect("arguments");
        let arguments: Value = serde_json::from_str(raw_arguments).expect("bucket JSON");
        assert_eq!(arguments["password"], "[REDACTED]", "{excerpt}");
    }
}

#[tokio::test]
async fn absent_choice_index_is_positional_within_one_delta_only() {
    // An absent index is a well-formed omission, not a malformed value, but
    // position identifies a choice only inside the delta that carried it. Two
    // indexless choices in one frame are distinct and unambiguous, and neither
    // is exported under a fabricated provider `index`.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"delta":{"content":"first"}},{"delta":{"content":"second"}}]}"#,
        "[DONE]",
    ])
    .await;
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["completion_text"]["position:0"], "first",
        "{excerpt}"
    );
    assert_eq!(
        parsed["completion_text"]["position:1"], "second",
        "{excerpt}"
    );
    assert!(
        parsed["completion_text"].get("0").is_none(),
        "positional choices must not claim a provider index: {excerpt}"
    );
    assert!(parsed.get("malformed_fields").is_none(), "{excerpt}");
    assert!(
        parsed.get("choice_identity_ambiguous").is_none(),
        "{excerpt}"
    );
}

#[tokio::test]
async fn absent_choice_indices_across_frames_are_not_asserted_identity() {
    // Position is intra-delta identity: reusing it across frames would assert an
    // identity the provider never declared, and joining on that guess is what
    // makes the sensitive key in frame one adopt the value from frame two. The
    // bucket is withheld instead.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"delta":{"content":"{\"api_key\":"}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"delta":{"content":"\"leak-me-please\"}"}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("leak-me-please"),
        "cross-frame positional guessing must not export the fragments: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["completion_text"]["position:0"], "[REDACTED:ambiguous_choice]",
        "{excerpt}"
    );
    assert_eq!(parsed["choice_identity_ambiguous"], true, "{excerpt}");
    assert_eq!(parsed["completion_text_withheld"], true, "{excerpt}");
}

#[tokio::test]
async fn indexless_choice_mixed_with_an_indexed_one_withholds_completion_text() {
    // A positional bucket is only safe while nothing else in the stream could be
    // its other half. Here the sensitive key arrives in an indexless choice and
    // its value in an indexed one, so the two land in *different* buckets: no
    // single bucket sees a second delta, yet exporting both verbatim hands the
    // consumer `{"api_key":` and `"leak-me-please"}` as separate strings, and
    // neither parses, so the recursive sensitive-key redaction never runs. The
    // whole stream must be withheld.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"delta":{"content":"{\"api_key\":"}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"\"leak-me-please\"}"}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("leak-me-please"),
        "mixed indexed/indexless choices must not export the fragments apart: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["completion_text"]["position:0"], "[REDACTED:ambiguous_choice]",
        "{excerpt}"
    );
    assert_eq!(
        parsed["completion_text"]["0"], "[REDACTED:ambiguous_choice]",
        "the indexed half is withheld too — it may be the value of the other half: {excerpt}"
    );
    assert_eq!(parsed["choice_identity_ambiguous"], true, "{excerpt}");
    assert_eq!(parsed["completion_text_withheld"], true, "{excerpt}");
}

#[tokio::test]
async fn indexless_choice_mixed_with_an_indexed_one_withholds_tool_arguments() {
    // Same split, one level down: each choice bucket sees exactly one
    // `tool_calls` delta with a well-formed tool index, so per-choice tool
    // ambiguity alone would clear both. Choice identity is what is unasserted,
    // and it must withhold the arguments in every bucket.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"api_key\":"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"leak-me-please\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("leak-me-please"),
        "tool arguments split across choice buckets must be withheld: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    for key in ["position:0", "0"] {
        let call = &parsed["tool_calls"][key][0];
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{key}: {excerpt}"
        );
        assert_eq!(call["arguments_withheld"], true, "{key}: {excerpt}");
    }
    assert_eq!(parsed["choice_identity_ambiguous"], true, "{excerpt}");
}

#[tokio::test]
async fn malformed_tool_call_index_is_captured_unattributed_not_dropped_or_merged() {
    // Dropping a fragment whose index is malformed would let a provider keep
    // tool arguments out of the audit record entirely; merging it positionally
    // would splice it onto an unrelated call. It gets its own bucket, and
    // because a second delta contributed to a choice holding an unidentified
    // entry, every argument fragment in that choice is withheld.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_real","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"ok\"}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":-1,"function":{"arguments":"{\"password\":\"s3cr3t-value\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(
        !excerpt.contains("s3cr3t-value"),
        "unattributed arguments must not be exported: {excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    // Indexed slots sort before unattributed ones, and the real call keeps its
    // provider-declared identity even though its arguments are withheld.
    assert_eq!(calls[0]["index"], 0, "{excerpt}");
    assert_eq!(calls[0]["id"], "call_real", "{excerpt}");
    assert_eq!(calls[0]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(calls[1]["index_unattributed"], true, "{excerpt}");
    assert!(calls[1].get("index").is_none(), "{excerpt}");
    assert_eq!(calls[1]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(
        parsed["malformed_fields"],
        json!(["choices[].delta.tool_calls[].index"]),
        "{excerpt}"
    );
}

#[tokio::test]
async fn unattributed_tool_call_never_forces_the_raw_frame_fallback() {
    // A malformed tool index must not hand back the per-frame fallback: the
    // email is split across two `delta.content` fragments, whose choice is
    // properly indexed and therefore still joined and redacted. Only the
    // tool-call layer degrades to withholding.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"heidi@","tool_calls":[{"index":"nope","function":{"arguments":"{}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"example.net","tool_calls":[{"id":"call_w","type":"function","function":{"name":"notify","arguments":"{}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("[REDACTED:email"), "{excerpt}");
    assert!(
        !excerpt.contains("heidi@") && !excerpt.contains("example.net"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    // Choice identity is intact, so completion text is not withheld.
    assert!(
        parsed.get("choice_identity_ambiguous").is_none(),
        "{excerpt}"
    );
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    assert_eq!(calls[0]["position"], 0, "{excerpt}");
    assert_eq!(calls[1]["index_unattributed"], true, "{excerpt}");
    assert!(!excerpt.contains("call_w"), "{excerpt}");
    assert_eq!(
        parsed["malformed_fields"],
        json!(["choices[].delta.tool_calls[].index"]),
        "{excerpt}"
    );
}

#[tokio::test]
async fn fresh_indexed_choice_and_tool_progress_keeps_full_fidelity() {
    // The unambiguous path must not be collateral damage: provider-declared
    // indices correlate across deltas, so fragments join, sensitive keys are
    // redacted in place, and no withholding or diagnostic key appears.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"looking "}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"it up","tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"lookup","arguments":"{\"password\":"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"hunter2\"}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(!excerpt.contains("hunter2"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(parsed["completion_text"]["0"], "looking it up", "{excerpt}");
    assert_eq!(parsed["finish_reason"]["0"], "tool_calls", "{excerpt}");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 1, "{excerpt}");
    assert_eq!(calls[0]["index"], 0, "{excerpt}");
    assert_eq!(calls[0]["id"], "call_a", "{excerpt}");
    assert_eq!(calls[0]["function"]["name"], "lookup", "{excerpt}");
    let raw_arguments = calls[0]["function"]["arguments"]
        .as_str()
        .expect("arguments");
    let arguments: Value = serde_json::from_str(raw_arguments).expect("joined JSON");
    assert_eq!(arguments["password"], "[REDACTED]", "{excerpt}");
    for absent in [
        "malformed_fields",
        "choice_identity_ambiguous",
        "completion_text_withheld",
    ] {
        assert!(parsed.get(absent).is_none(), "{absent}: {excerpt}");
    }
    assert!(calls[0].get("arguments_withheld").is_none(), "{excerpt}");
}

#[tokio::test]
async fn single_delta_indexless_tool_call_is_reassembled_and_redacted() {
    // One contributing delta is unambiguous by construction: array positions
    // are distinct calls and nothing is joined across frames. Sensitive keys
    // are still recursively redacted after reassembly.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"id":"call_x","type":"function","function":{"name":"lookup","arguments":"{\"token\":\"AAA\",\"note\":\"keep\"}"}},{"id":"call_y","function":{"name":"other","arguments":"{\"note\":\"second\"}"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(!excerpt.contains("AAA"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    assert_eq!(calls[0]["position"], 0, "{excerpt}");
    assert!(calls[0].get("arguments_withheld").is_none(), "{excerpt}");
    assert_eq!(calls[0]["id"], "call_x", "{excerpt}");
    let first: Value = serde_json::from_str(
        calls[0]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("first arguments JSON");
    assert_eq!(first["token"], "[REDACTED]", "{excerpt}");
    assert_eq!(first["note"], "keep", "{excerpt}");
    assert_eq!(calls[1]["position"], 1, "{excerpt}");
    assert_eq!(calls[1]["id"], "call_y", "{excerpt}");
}

#[tokio::test]
async fn tool_call_ambiguity_is_scoped_to_one_choice() {
    // Choice 0 is correlated by provider `index` and stays reassembled; the
    // index-less repetition in choice 1 must not degrade it. Split secrets in
    // both choices must remain unexported.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","function":{"name":"n0","arguments":"{\"token\":\"AAA"}}]}},{"index":1,"delta":{"tool_calls":[{"id":"call_b","function":{"arguments":"{\"token\":\"CCC"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"BBB\"}"}}]}},{"index":1,"delta":{"tool_calls":[{"function":{"arguments":"DDD\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    for leaked in ["AAABBB", "AAA", "BBB", "CCC", "DDD"] {
        assert!(!excerpt.contains(leaked), "{leaked} in {excerpt}");
    }
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let unambiguous = parsed["tool_calls"]["0"].as_array().expect("choice 0");
    assert_eq!(unambiguous.len(), 1, "{excerpt}");
    assert!(
        unambiguous[0].get("arguments_withheld").is_none(),
        "{excerpt}"
    );
    let joined: Value = serde_json::from_str(
        unambiguous[0]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("choice 0 arguments JSON");
    assert_eq!(joined["token"], "[REDACTED]", "{excerpt}");
    let ambiguous = parsed["tool_calls"]["1"].as_array().expect("choice 1");
    assert_eq!(ambiguous.len(), 1, "{excerpt}");
    assert_eq!(ambiguous[0]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(
        ambiguous[0]["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
        "{excerpt}"
    );
}

#[tokio::test]
async fn indexed_tool_calls_survive_reordered_and_missing_frames() {
    // Provider-declared indices remain the trusted identity even when a call
    // is absent from a delta and the array order changes between deltas.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"a","arguments":"{\"token\":\"XX"}},{"index":1,"id":"c1","function":{"name":"b","arguments":"{\"note\":\"pu"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"bl"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"ic\"}"}},{"index":0,"function":{"arguments":"YY\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(!excerpt.contains("XXYY"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    assert!(calls[0].get("arguments_withheld").is_none(), "{excerpt}");
    let first: Value = serde_json::from_str(
        calls[0]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("call 0 arguments JSON");
    assert_eq!(first["token"], "[REDACTED]", "{excerpt}");
    let second: Value = serde_json::from_str(
        calls[1]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("call 1 arguments JSON");
    assert_eq!(second["note"], "public", "{excerpt}");
}

#[tokio::test]
async fn indexless_continuation_after_two_indexed_calls_withholds_arguments() {
    // Position cannot pick between two known calls, so an indexless continuation
    // must not be appended to whichever call sits at slot 0. That splice would
    // break both JSON documents and defeat sensitive-key redaction for the
    // split credential. Disjoint slots plus withholding close both directions.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_0","type":"function","function":{"name":"safe","arguments":"{}"}},{"index":1,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"password\":\"HEADFRAG"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"TAILFRAG\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(
        !excerpt.contains("HEADFRAG") && !excerpt.contains("TAILFRAG"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 3, "slots must stay disjoint: {excerpt}");
    for call in calls {
        assert_eq!(call["arguments_withheld"], true, "{excerpt}");
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{excerpt}"
        );
    }
    assert_eq!(calls[0]["index"], 0, "{excerpt}");
    assert_eq!(calls[1]["index"], 1, "{excerpt}");
    assert_eq!(calls[2]["position"], 0, "{excerpt}");
}

#[tokio::test]
async fn indexless_tool_call_never_continues_an_indexed_call() {
    // #3167 supersession: even a single known indexed call must not absorb a
    // later index-less fragment by positional guess. The two key spaces stay
    // disjoint, and both argument halves are withheld so a split `token` cannot
    // escape JSON-key redaction in either direction. (#3166's more permissive
    // "lone continuation of one known call" rule is intentionally superseded.)
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"notify","arguments":"{\"token\":\"AAA"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"BBB\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(!excerpt.contains("AAA"), "{excerpt}");
    assert!(!excerpt.contains("BBB"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "slots must stay disjoint: {excerpt}");
    // Provider-declared identity survives; its arguments do not.
    assert_eq!(calls[0]["index"], 0, "{excerpt}");
    assert_eq!(calls[0]["id"], "call_a", "{excerpt}");
    assert_eq!(calls[0]["function"]["name"], "notify", "{excerpt}");
    assert_eq!(calls[0]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(
        calls[0]["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
        "{excerpt}"
    );
    assert_eq!(calls[1]["position"], 0, "{excerpt}");
    assert!(calls[1].get("index").is_none(), "{excerpt}");
    assert_eq!(calls[1]["arguments_withheld"], true, "{excerpt}");
    assert_eq!(
        calls[1]["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
        "{excerpt}"
    );
}

#[tokio::test]
async fn malformed_tool_call_index_is_unidentified_not_a_capture_downgrade() {
    // #3167 supersession: a null or non-integer tool-call `index` must not let
    // a backend force the leaky raw-frame fallback. #3169 routes each malformed
    // occurrence to its own unattributed bucket (stricter than #3167's shared
    // positional treatment) and withholds every argument fragment once a second
    // delta contributes.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":null,"id":"call_1","function":{"name":"lookup","arguments":"{\"token\":\"AAA"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":"0","function":{"arguments":"BBB\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(!excerpt.contains("AAA"), "{excerpt}");
    assert!(!excerpt.contains("BBB"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(
        calls.len(),
        2,
        "malformed indices must not share a bucket: {excerpt}"
    );
    for (occurrence, call) in calls.iter().enumerate() {
        assert_eq!(call["index_unattributed"], true, "{excerpt}");
        assert_eq!(call["occurrence"], occurrence as u64, "{excerpt}");
        assert!(call.get("index").is_none(), "{excerpt}");
        assert_eq!(call["arguments_withheld"], true, "{excerpt}");
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{excerpt}"
        );
    }
    // Unidentified scalar identity is withheld under ambiguity.
    assert!(!excerpt.contains("call_1"), "{excerpt}");
    assert_eq!(
        parsed["malformed_fields"],
        json!(["choices[].delta.tool_calls[].index"]),
        "{excerpt}"
    );
}

#[tokio::test]
async fn frame_mixing_indexed_and_indexless_tool_calls_withholds_arguments() {
    // An index-less entry sharing a frame with an indexed one cannot use array
    // position as cross-frame identity, and the stream must not fall back to
    // per-frame redaction (which cannot see a value split across fragments).
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"password\":\"HEADFRAG"}}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"MIDFRAG"}},{"function":{"arguments":"TAILFRAG\"}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(
        !excerpt.contains("HEADFRAG")
            && !excerpt.contains("MIDFRAG")
            && !excerpt.contains("TAILFRAG"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    for call in calls {
        assert_eq!(call["arguments_withheld"], true, "{excerpt}");
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{excerpt}"
        );
    }
    assert_eq!(calls[0]["index"], 1, "{excerpt}");
    assert_eq!(calls[1]["position"], 1, "{excerpt}");
}

#[tokio::test]
async fn malformed_delta_and_tool_calls_containers_are_skipped_not_fatal() {
    // A non-object `delta` and a non-array `tool_calls` are ignorable: they
    // carry no attribution, so surrounding valid fragments must still join.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"erin@"}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":"not-an-object"}]}"#,
        r#"{"object":"chat.completion.chunk","choices":"not-an-array"}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":["split"],"tool_calls":"not-an-array"}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"example.io","tool_calls":[{"index":0,"function":"not-an-object"}]}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(excerpt.contains("[REDACTED:email"), "{excerpt}");
    assert!(
        !excerpt.contains("erin@") && !excerpt.contains("example.io"),
        "{excerpt}"
    );
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(
        parsed["malformed_fields"],
        json!([
            "choices",
            "choices[].delta",
            "choices[].delta.content",
            "choices[].delta.tool_calls",
            "choices[].delta.tool_calls[].function",
        ]),
        "{excerpt}"
    );
}

#[tokio::test]
async fn malformed_fields_never_carry_provider_values() {
    // The diagnostic must stay a list of compiled-in field paths: a malformed
    // value that is itself a secret must not be echoed into the record by the
    // very annotation that reports it.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"finish_reason":{"leak":"sk-live-deadbeef"},"delta":{"content":"hello","tool_calls":[{"index":0,"id":["sk-live-cafebabe"],"function":{"name":{"n":"sk-live-feedface"},"arguments":["sk-live-baddcafe"]}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    for secret in [
        "sk-live-deadbeef",
        "sk-live-cafebabe",
        "sk-live-feedface",
        "sk-live-baddcafe",
    ] {
        assert!(
            !excerpt.contains(secret),
            "malformed value {secret} leaked into the record: {excerpt}"
        );
    }
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(parsed["completion_text"]["0"], "hello", "{excerpt}");
    for field in parsed["malformed_fields"]
        .as_array()
        .expect("malformed_fields")
    {
        let field = field.as_str().expect("field path");
        assert!(
            field.starts_with("choices"),
            "unexpected diagnostic entry {field}: {excerpt}"
        );
    }
}

#[tokio::test]
async fn delta_members_the_excerpt_does_not_hold_are_listed() {
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hello","reasoning_content":"side words","tool_plan":"side words","audio":{"transcript":"side words"},"function_call":{"name":"side words"}}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"reasoning":"side words","thinking":["side words"],"refusal":{"why":"side words"},"reasoning_details":[{"text":"side words"}]}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"vendor_note":"side words","tool_calls":[{"index":0,"id":"call_c","type":"custom","custom":{"input":"side words"},"vendor_note":1,"function":{"name":"lookup","vendor_note":true}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(parsed["completion_text"]["0"], "hello", "{excerpt}");
    assert_eq!(
        parsed["unread_fields"],
        json!([
            "choices[].delta.*",
            "choices[].delta.audio",
            "choices[].delta.function_call",
            "choices[].delta.reasoning",
            "choices[].delta.reasoning_content",
            "choices[].delta.reasoning_details",
            "choices[].delta.refusal",
            "choices[].delta.thinking",
            "choices[].delta.tool_calls[].*",
            "choices[].delta.tool_calls[].custom",
            "choices[].delta.tool_calls[].function.*",
            "choices[].delta.tool_plan",
        ]),
        "{excerpt}"
    );
    for provider_text in ["vendor_note", "side words"] {
        assert!(
            !excerpt.contains(provider_text),
            "{provider_text}: {excerpt}"
        );
    }
}

#[tokio::test]
async fn empty_delta_members_are_not_listed_as_unread() {
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hello","refusal":null,"reasoning":"","reasoning_details":[],"audio":{}}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]}}]}"#,
        "[DONE]",
    ])
    .await;
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(parsed["completion_text"]["0"], "hello", "{excerpt}");
    assert!(parsed.get("unread_fields").is_none(), "{excerpt}");
}

/// Two reasoning details share one member name, so a joined text would no longer
/// parse as the JSON whose keys the redaction reads.
#[tokio::test]
async fn reasoning_details_never_show_a_value_under_a_sensitive_key() {
    let details = r#""reasoning_details":[{"type":"reasoning.text","index":0,"text":"{\"password\":\"orchid\"}"},{"type":"reasoning.text","index":1,"text":"Done."}]"#;
    let frame = |delta: &str| {
        format!(
            r#"{{"object":"chat.completion.chunk","choices":[{{"index":0,"delta":{{{delta}}}}}]}}"#
        )
    };
    let beside_the_answer = frame(&format!(r#""content":"hello",{details}"#));
    let alone = frame(details);

    let excerpt = reassembled_sse_excerpt(&[beside_the_answer.as_str(), "[DONE]"]).await;
    assert!(!excerpt.contains("orchid"), "{excerpt}");
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    assert_eq!(parsed["completion_text"]["0"], "hello", "{excerpt}");
    assert_eq!(
        parsed["unread_fields"],
        json!(["choices[].delta.reasoning_details"]),
        "{excerpt}"
    );

    // Without an answer the redacted frames are the excerpt.
    let excerpt = reassembled_sse_excerpt(&[alone.as_str(), "[DONE]"]).await;
    assert!(!excerpt.contains("orchid"), "{excerpt}");
    assert!(!excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("Done."), "{excerpt}");
}

/// The stream itself fits the limit; only its longer excerpt is cut.
#[tokio::test]
async fn reassembled_excerpt_over_the_capture_limit_is_reported_as_truncated() {
    let frame = r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"x","reasoning":"y"}}]}"#;
    let stream_bytes = format!("data: {frame}\n\n").len();
    for (limit, truncated) in [(stream_bytes, true), (4096, false)] {
        let record =
            sse_stream_record(json!({ "max_stream_capture_bytes": limit }), &[frame]).await;
        let excerpt = record["response_body"].as_str().expect("response excerpt");
        assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
        assert!(excerpt.len() <= limit, "{excerpt}");
        assert_eq!(record["response_body_truncated"], truncated, "{excerpt}");
        assert_eq!(
            serde_json::from_str::<Value>(excerpt).is_err(),
            truncated,
            "{excerpt}"
        );
    }
}

#[tokio::test]
async fn stream_without_any_text_keeps_its_raw_frames() {
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"vendor_note":"provider words"}}]}"#,
        "[DONE]",
    ])
    .await;
    assert!(!excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("provider words"), "{excerpt}");
}

#[tokio::test]
async fn duplicate_choice_indices_across_frames_still_join_one_bucket() {
    // The normal streaming case: repeated `index` for the same choice is a
    // continuation, and split PII across those fragments must be joined before
    // redaction even when interleaved with a second choice.
    let excerpt = reassembled_sse_excerpt(&[
        r#"{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"frank@"}},{"index":1,"delta":{"content":"grace@"}}]}"#,
        r#"{"object":"chat.completion.chunk","choices":[{"index":1,"delta":{"content":"example.co"}},{"index":0,"delta":{"content":"example.dev"}}]}"#,
        "[DONE]",
    ])
    .await;
    for fragment in ["frank@", "grace@", "example.co", "example.dev"] {
        assert!(
            !excerpt.contains(fragment),
            "cross-frame fragment {fragment} must be joined and redacted: {excerpt}"
        );
    }
    let parsed: Value = serde_json::from_str(&excerpt).expect("excerpt JSON");
    for choice in ["0", "1"] {
        let text = parsed["completion_text"][choice]
            .as_str()
            .expect("choice text");
        assert!(text.contains("[REDACTED:email"), "choice {choice}: {text}");
    }
    assert!(parsed.get("malformed_fields").is_none(), "{excerpt}");
}

#[tokio::test]
async fn mixed_sse_text_and_interleaved_tool_calls_are_reassembled_and_redacted() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let chunks: [&[u8]; 6] = [
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"I will look that up.\"}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_\",\"type\":\"function\",\"function\":{\"name\":\"lookup_\",\"arguments\":\"{\\\"pass\"}},{\"index\":1,\"id\":\"call_b\",\"type\":\"function\",\"function\":{\"name\":\"notify\",\"arguments\":\"{\\\"token\\\":\\\"abc\"}}]}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"function\":{\"arguments\":\"123\\\"}\"}},{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"customer\",\"arguments\":\"word\\\":\\\"secret-one\\\"}\"}}]}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"lookup_customer\",\"arguments\":\"\"}},{\"index\":1,\"id\":\"call_b\",\"type\":\"function\",\"function\":{\"name\":\"notify\",\"arguments\":\"\"}}]}}]}\n\n",
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        b"data: [DONE]\n\n",
    ];
    let mut total = 0u64;
    for chunk in chunks {
        let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
        total += chunk.len() as u64;
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(total))
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt: Value = serde_json::from_str(
        records[0]["response_body"]
            .as_str()
            .expect("response excerpt"),
    )
    .expect("reassembled excerpt JSON");
    assert_eq!(excerpt["sse_reassembled"], true);
    assert_eq!(excerpt["completion_text"]["0"], "I will look that up.");
    assert_eq!(excerpt["finish_reason"]["0"], "tool_calls");
    let calls = excerpt["tool_calls"]["0"]
        .as_array()
        .expect("choice tool calls");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["index"], 0);
    assert_eq!(calls[0]["id"], "call_a");
    assert_eq!(calls[0]["type"], "function");
    assert_eq!(calls[0]["function"]["name"], "lookup_customer");
    let first_args: Value = serde_json::from_str(
        calls[0]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("reassembled first arguments");
    assert_eq!(first_args["password"], "[REDACTED]");
    assert_eq!(calls[1]["index"], 1);
    assert_eq!(calls[1]["id"], "call_b");
    assert_eq!(calls[1]["function"]["name"], "notify");
    let second_args: Value = serde_json::from_str(
        calls[1]["function"]["arguments"]
            .as_str()
            .expect("arguments"),
    )
    .expect("reassembled second arguments");
    assert_eq!(second_args["token"], "[REDACTED]");
    let raw_excerpt = records[0]["response_body"].as_str().unwrap();
    assert!(!raw_excerpt.contains("secret-one"), "{raw_excerpt}");
    assert!(!raw_excerpt.contains("abc123"), "{raw_excerpt}");
}

#[tokio::test]
async fn tool_call_only_sse_uses_reassembled_shape() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let stream = b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":2,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_only\",\"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"id\\\":42}\"}}]}}]}\n\ndata: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":2,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;

    let records = wait_for_records(&server).await;
    let excerpt: Value = serde_json::from_str(
        records[0]["response_body"]
            .as_str()
            .expect("response excerpt"),
    )
    .expect("reassembled excerpt JSON");
    assert_eq!(excerpt["sse_reassembled"], true);
    assert!(excerpt.get("completion_text").is_none());
    assert_eq!(excerpt["tool_calls"]["2"][0]["id"], "call_only");
    assert_eq!(excerpt["finish_reason"]["2"], "tool_calls");
}

#[tokio::test]
async fn repeated_indexless_tool_call_frames_stay_reassembled_with_withheld_arguments() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let stream = b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"id\\\":\"}}]}}]}\n\ndata: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"42}\"}}]}}]}\n\ndata: [DONE]\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(stream)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(stream.len() as u64))
        .await;

    let records = wait_for_records(&server).await;
    let excerpt = records[0]["response_body"]
        .as_str()
        .expect("response excerpt");
    // Ambiguous indexless continuations are neither guessed nor dropped back to
    // the raw-frame path (which would export both argument halves separately):
    // the capture stays reassembled and the arguments are withheld.
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    let parsed: Value = serde_json::from_str(excerpt).expect("excerpt JSON");
    let calls = parsed["tool_calls"]["0"].as_array().expect("tool calls");
    assert_eq!(calls.len(), 2, "{excerpt}");
    for call in calls {
        assert_eq!(call["arguments_withheld"], true, "{excerpt}");
        assert_eq!(
            call["function"]["arguments"], "[REDACTED:ambiguous_tool_call]",
            "{excerpt}"
        );
    }
    // The indexed call keeps the identity the provider declared; the positional
    // one is exported as a position and its scalar identity is withheld.
    assert_eq!(calls[0]["index"], 0, "{excerpt}");
    assert_eq!(calls[0]["id"], "call_1", "{excerpt}");
    assert_eq!(calls[1]["position"], 0, "{excerpt}");
    assert!(calls[1].get("id").is_none(), "{excerpt}");
}

#[tokio::test]
async fn non_openai_sse_capture_keeps_per_frame_redacted_fallback() {
    // Frames that are not uniformly parseable OpenAI chunks keep the raw
    // per-frame-redacted excerpt (documented residual): whole-frame PII is
    // still redacted, and the frames are exported as captured.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    // Anthropic-style event frames: no object=chat.completion.chunk.
    let chunk: &[u8] =
        b"data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"ssn 123-45-6789\"}}\n\n";
    let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(chunk.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let excerpt = records[0]["response_body"].as_str().expect("excerpt");
    assert!(
        !excerpt.contains("sse_reassembled"),
        "non-OpenAI frames must not claim reassembly: {excerpt}"
    );
    assert!(
        !excerpt.contains("123-45-6789"),
        "whole-frame PII must still be redacted per-frame: {excerpt}"
    );
    assert!(excerpt.contains("content_block_delta"), "got: {excerpt}");
}

/// Drive raw SSE bytes through the streaming tee in the given transport chunks
/// and return the exported response excerpt.
async fn streamed_sse_excerpt(chunks: &[&[u8]]) -> String {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let mut total = 0u64;
    for chunk in chunks {
        let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
        total += chunk.len() as u64;
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(total))
        .await;
    let records = wait_for_records(&server).await;
    records[0]["response_body"]
        .as_str()
        .expect("response excerpt")
        .to_string()
}

/// Split `body` into transport chunks at every CRLF, so each CR ends one chunk
/// and its LF starts the next.
fn split_between_cr_and_lf(body: &str) -> Vec<&[u8]> {
    let bytes = body.as_bytes();
    let mut chunks = Vec::new();
    let mut start = 0;
    for (index, pair) in bytes.windows(2).enumerate() {
        if pair == b"\r\n" {
            chunks.push(&bytes[start..=index]);
            start = index + 1;
        }
    }
    chunks.push(&bytes[start..]);
    chunks
}

#[tokio::test]
async fn sse_split_pii_is_redacted_under_cr_mixed_and_bom_framing() {
    // Every capture below frames the same OpenAI chunks with a line-ending mix
    // an EventSource client decodes identically. Reassembly must split lines as
    // the shared SSE parser does; otherwise the excerpt falls back to raw-text
    // redaction, which cannot see an SSN split across `delta.content` fragments.
    let chunk = |content: &str| {
        json!({
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": content}}]
        })
        .to_string()
    };
    let [first, second, third] = ["your ssn is 123-", "45-67", "89 ok"].map(chunk);
    let mixed = [
        ": keepalive\r\n".to_string(),
        format!("data: {first}\r\n\r"),
        format!("data: {second}\r\r\n"),
        format!("data: {third}\n\r"),
        "data: [DONE]\r\n\r\n".to_string(),
    ]
    .concat();
    let captures = [
        (
            "cr",
            format!("data: {first}\r\rdata: {second}\r\rdata: {third}\r\rdata: [DONE]\r\r"),
        ),
        ("mixed", mixed),
        (
            "boms_cr",
            format!("\u{feff}\u{feff}data: {first}\r\rdata: {second}\r\rdata: {third}\r\r"),
        ),
    ];

    for (framing, capture) in captures {
        let excerpt = streamed_sse_excerpt(&split_between_cr_and_lf(&capture)).await;
        assert!(
            !excerpt.contains("123-45-6789") && !excerpt.contains("45-67"),
            "{framing}: split-delta SSN must not survive reassembled redaction: {excerpt}"
        );
        assert!(
            excerpt.contains("[REDACTED:ssn:"),
            "{framing}: reassembled excerpt must carry the redaction placeholder: {excerpt}"
        );
        assert!(
            excerpt.contains("sse_reassembled"),
            "{framing}: excerpt must be the reassembled completion text: {excerpt}"
        );
        assert!(
            excerpt.contains("your ssn is"),
            "{framing}: non-PII completion text must survive reassembly: {excerpt}"
        );
    }
}

#[tokio::test]
async fn per_frame_sse_redaction_splits_cr_mixed_and_bom_framing() {
    // Non-OpenAI frames keep per-frame redaction, which must still see each
    // frame as its own JSON document so field-name redaction applies to it.
    let first = r#"{"type":"message_start","message":{"id":"msg_1"}}"#;
    let second = r#"{"type":"content_block_delta","delta":{"password":"hunter2-plain-value"}}"#;
    let captures = [
        ("cr", format!("data: {first}\r\rdata: {second}\r\r")),
        ("mixed", format!("data: {first}\r\r\ndata: {second}\r\n\r")),
        (
            "bom_crlf",
            format!("\u{feff}data: {first}\r\n\r\ndata: {second}\r\n\r\n"),
        ),
    ];

    for (framing, capture) in captures {
        let excerpt = streamed_sse_excerpt(&split_between_cr_and_lf(&capture)).await;
        assert!(
            !excerpt.contains("hunter2-plain-value"),
            "{framing}: sensitive field must be redacted in every frame: {excerpt}"
        );
        assert!(
            excerpt.contains("content_block_delta") && excerpt.contains("message_start"),
            "{framing}: both frames must be exported: {excerpt}"
        );
        assert!(
            !excerpt.contains("sse_reassembled"),
            "{framing}: non-OpenAI frames must not claim reassembly: {excerpt}"
        );
    }
}

#[tokio::test]
async fn metadata_only_empty_redaction_patterns_rejected() {
    // metadata_only still exports the request-derived model/tool_names through
    // the redactor, so an explicitly emptied pattern set is rejected there too.
    // hash_only exports no request-derived strings and stays exempt.
    let base = json!({
        "mode": "metadata_only",
        "redaction": { "builtins": [] }
    });
    let err = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", base),
        loopback_http_client(),
    )
    .err()
    .expect("metadata_only with an empty pattern set must be rejected");
    assert!(err.contains("metadata_only"), "got: {err}");
    assert!(err.contains("full_body"), "got: {err}");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(err), &[]);
    assert!(rendered.contains("`mode` <redacted scalar>"), "{rendered}");
    assert!(rendered.contains("`redaction.builtins: []`"), "{rendered}");
    assert!(
        rendered.contains("unredacted request-derived data"),
        "{rendered}"
    );
    assert!(rendered.contains("`full_body`"), "{rendered}");
    assert!(!rendered.contains("metadata_only"), "{rendered}");

    let hash_only = json!({
        "mode": "hash_only",
        "redaction": { "builtins": [] }
    });
    assert!(
        AiTranscriptAudit::new(
            &config_with_sink("https://audit.example.com/x", hash_only),
            loopback_http_client(),
        )
        .is_ok(),
        "hash_only exports no request-derived strings; empty patterns stay allowed"
    );
}

#[tokio::test]
async fn sampled_flag_is_written_at_staging_for_streamed_and_request_only() {
    // The roll is known at staging: request-only configs and streamed
    // responses (which never reach the buffered response hook) must still
    // carry the documented `sampled` transaction-log field.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    // rate defaults to 1.0, so the roll always wins.
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sampled")
            .map(String::as_str),
        Some("true"),
        "sampled must be stamped at staging, not only on the buffered response path"
    );
    assert_eq!(
        ctx.metadata.get("ai_transcript_audit.sampled"),
        ctx.metadata.get("ai_transcript_audit.sample_hit"),
        "at staging the sampled flag is exactly the roll"
    );
}

#[tokio::test]
async fn unsampled_buffered_precommit_stamps_deferred_sink_status() {
    // rate 0, buffered 2xx, no overrides: staging is retained for a possible
    // later-validator error emission at commit, so the pre-commit sink_status
    // must remain the non-terminal `deferred`.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "sampling": { "rate": 0.0 } }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("deferred")
    );
}

#[tokio::test]
async fn fail_closed_rejected_then_unsampled_keeps_rejected_sink_status() {
    // A terminal fail-closed rejection must survive a later not-emitting commit
    // decision. Config: unsampled (rate 0) with `always_capture_on_error: false`
    // but the default `always_capture_on_guardrail: true`, so `commit_may_emit`
    // is true and the fail-closed admission runs, yet a plain error status does
    // NOT force emit at commit. Once an unhealthy sink under `on_sink_error:
    // reject` stamps `sink_status = "rejected"` and returns a 503, the observe-
    // only committed hook (which decides `emit = false` here) must not clobber
    // that terminal verdict with `"skipped"` — otherwise the client-visible 503
    // is mislogged and the fail-closed audit trail is lost.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sampling": { "rate": 0.0, "always_capture_on_error": false },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint,
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    // Emit one guardrail record (guardrail forces emit even with
    // always_capture_on_error=false) so the collector 401 flips the sink
    // unhealthy.
    let mut error_ctx = make_ctx();
    error_ctx.metadata.insert(
        "ai_semantic_firewall_rejected".to_string(),
        "true".to_string(),
    );
    plugin
        .on_final_request_body_with_context(&mut error_ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut error_ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    // Now drive an unsampled, no-guardrail candidate over the buffered committed
    // path. The fail-closed admission rejects (503) and stamps "rejected"; the
    // committed hook then runs with emit=false and must NOT overwrite it.
    let mut saw_reject = false;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        let result = plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        if matches!(
            result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ) {
            assert_eq!(
                ctx.metadata
                    .get("ai_transcript_audit.sink_status")
                    .map(String::as_str),
                Some("rejected"),
                "a fail-closed rejection must not be downgraded to skipped by the \
                 not-emitting committed decision"
            );

            // Replaying `after_proxy` over an already-fixed rejection cannot
            // replace that response: proxy core intentionally ignores Reject
            // results in this scoped pass. The audit hook must therefore skip a
            // fresh fail-closed admission instead of stamping `rejected` for a
            // 503 the client will not receive.
            let mut replay_ctx = make_ctx();
            plugin
                .on_final_request_body_with_context(&mut replay_ctx, &headers, ai_request_body())
                .await;
            replay_ctx
                .metadata
                .insert("ferrum:rejection_response".to_string(), "true".to_string());
            let replay_result = plugin
                .after_proxy(&mut replay_ctx, 403, &mut HashMap::new())
                .await;
            assert!(matches!(replay_result, PluginResult::Continue));
            assert_ne!(
                replay_ctx
                    .metadata
                    .get("ai_transcript_audit.sink_status")
                    .map(String::as_str),
                Some("rejected"),
                "reject-path after_proxy replay must not claim an ignored fail-closed 503"
            );
            saw_reject = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        saw_reject,
        "the unhealthy sink under on_sink_error=reject must fail closed for this candidate"
    );
}

async fn spawn_audit_keepalive_server(
    responses: Vec<(u16, &'static [u8])>,
) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let connections_task = Arc::clone(&connections);
    let requests_task = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            let responses = responses.clone();
            let requests = Arc::clone(&requests_task);
            tokio::spawn(async move {
                let mut index = 0usize;
                loop {
                    if !read_http11_request_headers(&mut socket).await {
                        break;
                    }
                    requests.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = responses[index % responses.len()];
                    index = index.saturating_add(1);
                    let headers = format!(
                        "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if socket.write_all(headers.as_bytes()).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    if socket.write_all(body).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (format!("http://{addr}/ingest"), connections, requests)
}

async fn wait_for_audit_count(counter: &AtomicUsize, expected: usize) {
    for _ in 0..100 {
        if counter.load(Ordering::SeqCst) >= expected {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for {expected} audit sink requests; saw {}",
        counter.load(Ordering::SeqCst)
    );
}

async fn audit_roundtrip(plugin: &AiTranscriptAudit) {
    let headers = json_headers();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn ai_transcript_audit_reuses_http11_connection_across_successful_batches() {
    let (endpoint, connections, requests) = spawn_audit_keepalive_server(vec![(200, b"OK")]).await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "metadata_only",
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    // Ensure sink batching settings from config_with_sink (batch_size 1).
    audit_roundtrip(&plugin).await;
    audit_roundtrip(&plugin).await;
    wait_for_audit_count(&requests, 2).await;
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "ai_transcript_audit must drain sink ACKs through the shared helper and reuse HTTP/1.1"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ai_transcript_audit_reuses_http11_connection_across_retry() {
    let (endpoint, connections, requests) =
        spawn_audit_keepalive_server(vec![(503, b"no"), (200, b"OK")]).await;
    let config = json!({
        "mode": "metadata_only",
        "sink": {
            "type": "http",
            "endpoint_url": endpoint,
            "allow_insecure_loopback": true,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 1,
            "retry_delay_ms": 1,
        }
    });
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    audit_roundtrip(&plugin).await;
    wait_for_audit_count(&requests, 2).await;
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "ai_transcript_audit must drain retryable sink bodies before reusing the connection"
    );
}

// Chunked oversized ACK capping is covered directly by
// `shared_helper_aborts_oversized_chunked_ack_body` in
// `http_batch_response_drain_tests.rs` (asserts `HttpBatchDrainOutcome::LimitExceeded`).
// A caller-level wall-clock check cannot distinguish capped abort from an
// uncapped EOF read of ~1.1 MiB, so the redundant audit fixture was removed.

// ---------------------------------------------------------------------------
// Capture hard maxima, aggregate admission, and bounded model/tool metadata
// (issues #3045 / #3046)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capture_limit_hard_maxima_boundary_admission() {
    let client = loopback_http_client();
    for (key, hard_max) in [
        ("max_request_bytes", HARD_MAX_REQUEST_BYTES),
        ("max_response_bytes", HARD_MAX_RESPONSE_BYTES),
        ("max_stream_capture_bytes", HARD_MAX_STREAM_CAPTURE_BYTES),
    ] {
        let below = config_with_sink(
            "https://audit.example.com/x",
            json!({ "limits": { (key): hard_max - 1 } }),
        );
        AiTranscriptAudit::new(&below, client.clone()).expect("below hard max must admit");

        let at = config_with_sink(
            "https://audit.example.com/x",
            json!({ "limits": { (key): hard_max } }),
        );
        AiTranscriptAudit::new(&at, client.clone()).expect("exact hard max must admit");

        let above = config_with_sink(
            "https://audit.example.com/x",
            json!({ "limits": { (key): hard_max + 1 } }),
        );
        let err = AiTranscriptAudit::new(&above, client.clone())
            .err()
            .expect("above hard max must reject");
        assert!(
            err.contains(key) && err.contains("hard maximum"),
            "got: {err}"
        );
    }
}

#[tokio::test]
async fn capture_limit_aggregate_admission_boundaries() {
    let client = loopback_http_client();
    // Individually under each hard max, aggregate exactly at the hard sum.
    let at = config_with_sink(
        "https://audit.example.com/x",
        json!({
            "limits": {
                "max_request_bytes": HARD_MAX_REQUEST_BYTES,
                "max_response_bytes": HARD_MAX_RESPONSE_BYTES - 1,
                "max_stream_capture_bytes": 1
            }
        }),
    );
    AiTranscriptAudit::new(&at, client.clone()).expect("exact aggregate must admit");

    let above = config_with_sink(
        "https://audit.example.com/x",
        json!({
            "limits": {
                "max_request_bytes": HARD_MAX_REQUEST_BYTES,
                "max_response_bytes": HARD_MAX_RESPONSE_BYTES,
                "max_stream_capture_bytes": 1
            }
        }),
    );
    let err = AiTranscriptAudit::new(&above, client.clone())
        .err()
        .expect("over-aggregate must reject");
    assert!(
        err.contains("must be <=") && err.contains(&HARD_MAX_CAPTURE_BYTES_AGGREGATE.to_string()),
        "got: {err}"
    );
}

#[tokio::test]
async fn platform_max_capture_limit_rejected_fail_closed() {
    let config = config_with_sink(
        "https://audit.example.com/x",
        json!({ "limits": { "max_request_bytes": u64::MAX } }),
    );
    let err = AiTranscriptAudit::new(&config, loopback_http_client())
        .err()
        .expect("platform-max limit must reject");
    assert!(
        err.contains("max_request_bytes") && err.contains("hard maximum"),
        "got: {err}"
    );
}

#[tokio::test]
async fn authenticated_status_exposes_admitted_limits_without_content() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 2048,
                    "max_stream_capture_bytes": 4096
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    let before = snapshots();
    assert!(
        !before.iter().any(|snap| snap.max_request_bytes == 1024
            && snap.max_response_bytes == 2048
            && snap.max_stream_capture_bytes == 4096),
        "uncommitted construction must not publish status"
    );

    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let snap = plugin.status_snapshot();
    assert_eq!(snap.max_request_bytes, 1024);
    assert_eq!(snap.max_response_bytes, 2048);
    assert_eq!(snap.max_stream_capture_bytes, 4096);
    assert_eq!(snap.hard_max_request_bytes, HARD_MAX_REQUEST_BYTES as u64);
    assert_eq!(
        snap.hard_max_capture_bytes_aggregate,
        HARD_MAX_CAPTURE_BYTES_AGGREGATE as u64
    );
    assert_eq!(snap.max_model_bytes, MAX_MODEL_BYTES as u64);
    assert_eq!(snap.max_tool_names, MAX_TOOL_NAMES as u64);
    assert_eq!(snap.max_tool_name_bytes, MAX_TOOL_NAME_BYTES as u64);
    assert_eq!(
        snap.max_tool_names_aggregate_bytes,
        MAX_TOOL_NAMES_AGGREGATE_BYTES as u64
    );
    assert_eq!(
        snap.max_retained_record_bytes,
        max_retained_record_bytes(1024, 2048, 4096) as u64
    );
    let published = snapshots();
    assert!(
        published
            .iter()
            .any(|entry| entry.instance_id == snap.instance_id),
        "committed instance must appear in authenticated snapshots"
    );
    let encoded = serde_json::to_string(&snap).expect("status serializes");
    assert!(!encoded.contains("gpt"));
    assert!(!encoded.contains("ssn"));
    assert!(!encoded.contains("messages"));
    drop(plugin);
    assert!(
        !snapshots()
            .iter()
            .any(|entry| entry.instance_id == snap.instance_id),
        "drop must unregister status"
    );
}

#[tokio::test]
async fn huge_model_is_bounded_with_truncation_hash() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &mock.uri(),
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "limits": { "max_request_bytes": 512 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // The excess bytes must differ from the retained prefix: a single-character
    // fixture cannot observe a bypass, because any slice past the ceiling is
    // trivially "contained" in the bounded prefix.
    let huge_model = "m".repeat(MAX_MODEL_BYTES) + &"z".repeat(4096);
    let body =
        format!(r#"{{"model":"{huge_model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let records = wait_for_records(&mock).await;
    let model = records[0]["model"].as_str().expect("model");
    assert_eq!(model.len(), MAX_MODEL_BYTES);
    assert!(!model.contains(&huge_model[MAX_MODEL_BYTES..MAX_MODEL_BYTES + 16]));
    assert_eq!(records[0]["model_truncated"], true);
    let hash = records[0]["model_hash"].as_str().expect("model_hash");
    assert_eq!(hash.len(), 64);
    assert!(records[0].get("request_body").is_some());
}

#[tokio::test]
async fn huge_tool_count_and_name_lengths_are_bounded() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &mock.uri(),
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "capture": { "tool_calls": true },
                "limits": { "max_request_bytes": 256 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // Excess bytes differ from the retained prefix so the per-name and
    // record-wide leak assertions below can actually observe a bypass.
    let long_name = "t".repeat(MAX_TOOL_NAME_BYTES) + &"z".repeat(64);
    let mut tools = Vec::new();
    for index in 0..(MAX_TOOL_NAMES + 32) {
        let name = if index == 0 {
            long_name.clone()
        } else {
            format!("tool_{index:04}")
        };
        tools.push(json!({"type":"function","function":{"name": name}}));
    }
    // Also add many large names that would blow the aggregate budget.
    for index in 0..64 {
        let name = format!("{}{index}", "a".repeat(MAX_TOOL_NAME_BYTES));
        tools.push(json!({"type":"function","function":{"name": name}}));
    }
    // Pad the prompt past `max_request_bytes` so the `full_body` raw request
    // excerpt (an explicit opt-in that legitimately keeps raw bytes) can never
    // reach the tool array; the record-wide assertion then only observes the
    // bounded `tool_names`.
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role":"user","content": "h".repeat(512)}],
        "tools": tools
    });
    let body_bytes = serde_json::to_vec(&body).unwrap();

    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body_bytes)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let records = wait_for_records(&mock).await;
    let names = records[0]["tool_names"].as_array().expect("tool_names");
    assert!(names.len() <= MAX_TOOL_NAMES);
    let mut aggregate = 0usize;
    for name in names {
        let name = name.as_str().expect("name str");
        assert!(name.len() <= MAX_TOOL_NAME_BYTES);
        aggregate += name.len();
        assert!(!name.contains(&long_name[MAX_TOOL_NAME_BYTES..]));
    }
    assert!(aggregate <= MAX_TOOL_NAMES_AGGREGATE_BYTES);
    assert_eq!(records[0]["tool_names_truncated"], true);
    assert!(records[0]["tool_names_omitted"].as_u64().unwrap() > 0);
    let hash = records[0]["tool_names_hash"].as_str().expect("hash");
    assert_eq!(hash.len(), 64);
    let encoded = serde_json::to_string(&records[0]).unwrap();
    assert!(!encoded.contains(&long_name[MAX_TOOL_NAME_BYTES..MAX_TOOL_NAME_BYTES + 8]));
}

#[tokio::test]
async fn truncation_metadata_stable_serialization_omits_false_flags() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &mock.uri(),
            json!({ "mode": "full_body", "allow_full_body": true }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    let headers = json_headers();
    let body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"get_weather"}}]}"#;
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&mock).await;
    assert!(records[0].get("model_truncated").is_none());
    assert!(records[0].get("model_hash").is_none());
    assert!(records[0].get("tool_names_truncated").is_none());
    assert!(records[0].get("tool_names_omitted").is_none());
    assert!(records[0].get("tool_names_hash").is_none());
    assert_eq!(records[0]["model"], "gpt-4o");
    assert_eq!(records[0]["tool_names"], json!(["get_weather"]));
}

#[tokio::test]
async fn metadata_only_mode_still_bounds_model_and_tools() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &mock.uri(),
            json!({
                "mode": "metadata_only",
                "capture": { "tool_calls": true },
                "limits": { "max_request_bytes": 64 }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let huge_model = "Z".repeat(MAX_MODEL_BYTES * 8);
    let tools: Vec<Value> = (0..(MAX_TOOL_NAMES + 8))
        .map(|index| json!({"type":"function","function":{"name": format!("fn_{index}")}}))
        .collect();
    let body = json!({
        "model": huge_model,
        "messages": [{"role":"user","content":"x"}],
        "tools": tools
    });
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body_bytes)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&mock).await;
    assert!(records[0].get("request_body").is_none());
    let model = records[0]["model"].as_str().unwrap();
    assert!(model.len() <= MAX_MODEL_BYTES);
    assert_eq!(records[0]["model_truncated"], true);
    assert!(records[0]["tool_names"].as_array().unwrap().len() <= MAX_TOOL_NAMES);
    assert_eq!(records[0]["tool_names_truncated"], true);
}

#[tokio::test]
async fn model_and_tool_pii_crossing_bound_is_redacted_before_truncation() {
    // Pad so the SSN straddles the model/tool ceilings: truncate-then-redact
    // would export the unmatched raw prefix ("123-45"). Protected modes must
    // redact the full observed string first; full_body may keep the raw prefix.
    let ssn = "123-45-6789";
    let model_pad = MAX_MODEL_BYTES - 6;
    let tool_pad = MAX_TOOL_NAME_BYTES - 6;
    // The pad ends on a non-word character so the SSN is a real `\b`-delimited
    // span: a digit run glued to word characters is not PII to the builtin
    // pattern, and the fixture would prove nothing about ordering.
    let model_lead = "m".repeat(model_pad - 1) + "/";
    let tool_lead = "t".repeat(tool_pad - 1) + "/";
    let huge_model = format!("{model_lead}{ssn}");
    let huge_tool = format!("{tool_lead}{ssn}");
    // Straddle check: the retained window ends mid-SSN.
    assert!(huge_model[..MAX_MODEL_BYTES].ends_with("123-45"));
    assert!(huge_tool[..MAX_TOOL_NAME_BYTES].ends_with("123-45"));

    let body = json!({
        "model": huge_model.clone(),
        "messages": [{"role":"user","content":"hi"}],
        "tools": [{"type":"function","function":{"name": huge_tool.clone()}}]
    });
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let secret = "fleet-stable-hmac-key-0123456789ab";

    for mode in [
        json!({ "mode": "redacted_body" }),
        json!({ "mode": "metadata_only" }),
    ] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let mut overrides = mode.clone();
        if let Some(obj) = overrides.as_object_mut() {
            obj.insert("capture".to_string(), json!({ "tool_calls": true }));
            obj.insert("redaction".to_string(), json!({ "hash_secret": secret }));
        }
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(&endpoint, overrides.clone()),
            loopback_http_client(),
        )
        .expect("valid config");
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        let headers = json_headers();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body_bytes)
            .await;
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "overrides: {overrides}");

        let model = records[0]["model"].as_str().expect("model");
        assert!(
            model.len() <= MAX_MODEL_BYTES,
            "model must stay hard-bounded ({overrides}): len={}",
            model.len()
        );
        assert!(
            !model.contains("123-45") && !model.contains("123-4"),
            "raw SSN prefix leaked through model after bound ({overrides}): {model}"
        );
        assert_eq!(records[0]["model_truncated"], true);
        assert_eq!(
            records[0]["model_hash"].as_str().expect("model_hash"),
            keyed_reference(secret).keyed_hash_hex(huge_model.as_bytes()),
            "truncation hash must cover the full original model ({overrides})"
        );

        let tool = records[0]["tool_names"][0].as_str().expect("tool name");
        assert!(
            tool.len() <= MAX_TOOL_NAME_BYTES,
            "tool name must stay hard-bounded ({overrides}): len={}",
            tool.len()
        );
        assert!(
            !tool.contains("123-45") && !tool.contains("123-4"),
            "raw SSN prefix leaked through tool name after bound ({overrides}): {tool}"
        );
        assert_eq!(records[0]["tool_names_truncated"], true);
        assert!(records[0]["tool_names_hash"].as_str().is_some());
    }

    // full_body keeps the bounded raw prefix (explicit opt-in), including the
    // unmatched SSN fragment that protected modes must not export.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "capture": { "tool_calls": true },
                "redaction": { "hash_secret": secret }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body_bytes)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let model = records[0]["model"].as_str().expect("model");
    assert_eq!(model, &huge_model[..MAX_MODEL_BYTES]);
    assert!(model.ends_with("123-45"));
    assert_eq!(records[0]["model_truncated"], true);
    assert_eq!(
        records[0]["model_hash"].as_str().expect("model_hash"),
        keyed_reference(secret).keyed_hash_hex(huge_model.as_bytes())
    );
    let tool = records[0]["tool_names"][0].as_str().expect("tool name");
    assert_eq!(tool, &huge_tool[..MAX_TOOL_NAME_BYTES]);
    assert!(tool.ends_with("123-45"));
    assert_eq!(records[0]["tool_names_truncated"], true);
}

#[tokio::test]
async fn custom_redaction_expansion_is_not_reapplied_after_bounding() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let placeholder = "X".repeat(MAX_MODEL_BYTES * 2);
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "metadata_only",
                "capture": { "tool_calls": true },
                "redaction": {
                    "builtins": [],
                    "custom_patterns": [{ "name": "every_char", "regex": "." }],
                    "placeholder": placeholder,
                    "hash_redacted_values": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid expanding redactor");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let body = serde_json::to_vec(&json!({
        "model": "m",
        "messages": [{"role":"user","content":"hi"}],
        "tools": [{"type":"function","function":{"name":"t"}}]
    }))
    .unwrap();
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let model = records[0]["model"].as_str().expect("model");
    let tool = records[0]["tool_names"][0].as_str().expect("tool");
    assert_eq!(model.len(), MAX_MODEL_BYTES);
    assert_eq!(tool.len(), MAX_TOOL_NAME_BYTES);
    assert!(model.bytes().all(|byte| byte == b'X'));
    assert!(tool.bytes().all(|byte| byte == b'X'));
    assert_eq!(records[0]["model_truncated"], true);
    assert_eq!(records[0]["tool_names_truncated"], true);
}

#[test]
fn retained_record_contract_matches_documented_formula() {
    assert_eq!(
        max_retained_record_bytes(65536, 65536, 65536),
        65536 + 65536 + MAX_MODEL_BYTES + MAX_TOOL_NAMES_AGGREGATE_BYTES
    );
    assert_eq!(
        max_retained_record_bytes(100, 50, 200),
        100 + 200 + MAX_MODEL_BYTES + MAX_TOOL_NAMES_AGGREGATE_BYTES
    );
}

// ---------------------------------------------------------------------------
// Acknowledgement drain/validation, retained-byte budget, stream reservation
// lifetime, bounded redaction, and capped streaming HMAC (#3048-#3052).
// ---------------------------------------------------------------------------

/// Drive one buffered request+response capture over `plugin` so exactly one
/// record reaches the sink.
async fn emit_one_record(plugin: &AiTranscriptAudit) -> RequestContext {
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    ctx
}

/// Poll the authenticated status snapshot until `sink_healthy` matches.
async fn wait_for_sink_health(plugin: &AiTranscriptAudit, expected: bool) -> bool {
    for _ in 0..100 {
        if plugin.status_snapshot().sink_healthy == expected {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

async fn assert_unhealthy_sink_rejects_next_candidate(plugin: &AiTranscriptAudit) {
    let mut ctx = make_ctx();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "on_sink_error=reject must reject after the complete acknowledgement attempt fails"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected")
    );
}

/// Serve 2xx headers advertising an acknowledgement body, then retain the
/// incomplete connection until the test releases it. This lets hosted tests
/// observe health after headers but before either timeout or transport EOF.
async fn spawn_incomplete_ack_server(
    reset_on_release: bool,
) -> (
    String,
    tokio::sync::oneshot::Receiver<()>,
    Arc<tokio::sync::Notify>,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind acknowledgement server");
    let addr = listener
        .local_addr()
        .expect("acknowledgement server address");
    let (headers_sent, headers_received) = tokio::sync::oneshot::channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let release_server = Arc::clone(&release);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            if !read_http11_request_headers(&mut socket).await {
                return;
            }
            if socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let _ = headers_sent.send(());
            release_server.notified().await;
            // Dropping with fewer than Content-Length bytes makes the
            // response-body stream fail without placing collector bytes in any
            // diagnostic.
            if reset_on_release && let Ok(std_socket) = socket.into_std() {
                let reset_socket = socket2::Socket::from(std_socket);
                let _ = reset_socket.set_linger(Some(std::time::Duration::ZERO));
            }
        })
        .await;
    });
    (format!("http://{addr}/ingest"), headers_received, release)
}

/// A 2xx whose acknowledgement body overruns the configured bound is an
/// ambiguous delivery: health must NOT publish from the status line, and
/// `on_sink_error: reject` must start rejecting.
#[tokio::test]
async fn oversized_acknowledgement_body_marks_sink_unhealthy_and_rejects() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("A".repeat(8192)))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "ack_max_bytes": 64,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    assert!(
        plugin.status_snapshot().sink_healthy,
        "a fresh instance starts healthy"
    );

    emit_one_record(&plugin).await;
    assert!(
        wait_for_sink_health(&plugin, false).await,
        "a 2xx whose acknowledgement exceeded ack_max_bytes must not publish healthy"
    );

    assert_unhealthy_sink_rejects_next_candidate(&plugin).await;
}

/// A successful status line does not publish health while its body is stalled.
/// Only the admitted acknowledgement timeout completes the attempt and flips
/// fail-closed admission to unhealthy.
#[tokio::test]
async fn stalled_2xx_acknowledgement_marks_sink_unhealthy_and_rejects() {
    let (endpoint, headers_received, release) = spawn_incomplete_ack_server(false).await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "ack_timeout_ms": 500,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    emit_one_record(&plugin).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), headers_received)
        .await
        .expect("collector should receive the batch")
        .expect("collector should publish 2xx headers");
    assert!(
        plugin.status_snapshot().sink_healthy,
        "2xx headers alone must not change sink health before acknowledgement timeout"
    );
    assert!(
        wait_for_sink_health(&plugin, false).await,
        "a stalled 2xx acknowledgement must become unhealthy at ack_timeout_ms"
    );
    release.notify_one();
    assert_unhealthy_sink_rejects_next_candidate(&plugin).await;
}

/// A 2xx acknowledgement whose declared body is cut off by transport failure
/// is an ambiguous delivery and immediately closes fail-closed admission.
#[tokio::test]
async fn reset_2xx_acknowledgement_transport_marks_sink_unhealthy_and_rejects() {
    let (endpoint, headers_received, release) = spawn_incomplete_ack_server(true).await;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "ack_timeout_ms": 1000,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    emit_one_record(&plugin).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), headers_received)
        .await
        .expect("collector should receive the batch")
        .expect("collector should publish 2xx headers");
    assert!(
        plugin.status_snapshot().sink_healthy,
        "2xx headers alone must not change sink health before body transport completes"
    );
    release.notify_one();
    assert!(
        wait_for_sink_health(&plugin, false).await,
        "an incomplete 2xx acknowledgement body must publish unhealthy"
    );
    assert_unhealthy_sink_rejects_next_candidate(&plugin).await;
}

/// `ack_policy: json` rejects a 2xx acknowledgement that reports lost records,
/// and accepts a clean one. Neither path may leak acknowledgement bytes.
#[tokio::test]
async fn json_acknowledgement_policy_distinguishes_reported_failures_from_success() {
    for (body, expect_healthy) in [
        (r#"{"status":"ok","errors":0}"#, true),
        (r#"{"status":"ok","errors":3}"#, false),
        (r#"{"status":"partial_failure"}"#, false),
        (r#"{"status":"partial_ok"}"#, false),
        // A present non-string status is ambiguous and must not count as success.
        (r#"{"status":true}"#, false),
        (r#"{"status":1}"#, false),
        (r#"{"status":null}"#, false),
        ("not json at all", false),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "sink": {
                        "type": "http",
                        "endpoint_url": endpoint.clone(),
                        "allow_insecure_loopback": true,
                        "batch_size": 1,
                        "flush_interval_ms": 100,
                        "max_retries": 0,
                        "ack_policy": "json"
                    }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config");
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        emit_one_record(&plugin).await;
        // Wait for the batch to be delivered before reading health, so the
        // "healthy" case is not just the untouched startup default.
        let _ = wait_for_records(&server).await;
        assert!(
            wait_for_sink_health(&plugin, expect_healthy).await,
            "acknowledgement {body:?} should publish sink_healthy={expect_healthy}"
        );
    }
}

/// The aggregate retained-byte budget bounds queued records even though the
/// record COUNT capacity is nowhere near full.
#[tokio::test]
async fn retained_byte_budget_bounds_queued_records_before_count_capacity() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "buffer_max_bytes": 180000
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    // Count capacity stays far above what the byte budget admits.
                    "buffer_capacity": 10000,
                    "max_retries": 0
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut dropped = 0usize;
    for _ in 0..256 {
        let ctx = emit_one_record(&plugin).await;
        if ctx
            .metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str)
            == Some("dropped")
        {
            dropped += 1;
        }
    }
    let snapshot = plugin.status_snapshot();
    assert!(
        dropped > 0,
        "aggregate retained bytes must bound admission before the count capacity does"
    );
    assert!(
        snapshot.retained_byte_drops > 0,
        "budget saturation must be observable on authenticated status"
    );
    assert!(
        snapshot.retained_bytes <= snapshot.buffer_max_bytes,
        "charged bytes {} exceeded the budget {}",
        snapshot.retained_bytes,
        snapshot.buffer_max_bytes
    );
}

/// Queue admission serializes once under the entry cap, charges the exact
/// escaped JSON bytes for both retained copies, and sends that immutable
/// representation without reqwest re-serializing it.
#[tokio::test]
async fn serialized_record_bytes_are_exactly_charged_during_delivery() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "limits": {
                    "max_request_bytes": 4096,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "buffer_max_bytes": 1048576
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let escape_heavy = "\\\"\n".repeat(1024);
    let body = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": escape_heavy}]
    }))
    .expect("body");
    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let mut request_body = None;
    for _ in 0..100 {
        if let Some(requests) = server.received_requests().await
            && let Some(request) = requests.last()
        {
            request_body = Some(request.body.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let request_body = request_body.expect("collector request");
    let batch: Value = serde_json::from_slice(&request_body).expect("JSON batch");
    let record = &batch.as_array().expect("batch")[0];
    let serialized_record_bytes = serde_json::to_vec(record).expect("record JSON").len();
    assert_eq!(
        request_body.len(),
        serialized_record_bytes + 2,
        "the HTTP body must be the admitted record plus exact single-entry array framing"
    );
    assert_eq!(
        plugin.status_snapshot().retained_bytes,
        accounted_record_bytes(serialized_record_bytes) as u64,
        "the live lease must cover the queued payload, HTTP body, framing, and delivery state"
    );
}

/// Refusing refresh growth must never retain newly enlarged model/tool strings
/// without a covering lease: the old staged entry stays small, the budget has
/// When the aggregate retained-byte budget has no headroom for a first Final
/// capture charge, the plugin withholds the request excerpt (and any uncharged
/// growth) rather than retaining unaccounted bytes. Capture-once admission
/// means provisional `before_proxy` staging charges zero; the Final capture is
/// the only request-side charge point.
#[tokio::test]
async fn refresh_growth_refusal_does_not_retain_uncharged_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "buffer_max_bytes": 180000
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "buffer_capacity": 10000,
                    "max_retries": 0
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let small_body = br#"{"model":"a","messages":[{"role":"user","content":"hi"}]}"#;
    let headers = json_headers();

    // Capture many small Final candidates first so the aggregate budget has no
    // headroom for a later large capture charge.
    let mut fillers = Vec::new();
    for _ in 0..240 {
        let mut filler = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut filler, &headers, small_body)
            .await;
        if filler
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str)
            != Some("true")
        {
            break;
        }
        fillers.push(filler);
        let snap = plugin.status_snapshot();
        if snap.buffer_max_bytes.saturating_sub(snap.retained_bytes) < 4_096 {
            break;
        }
    }
    let before = plugin.status_snapshot();
    assert!(
        before
            .buffer_max_bytes
            .saturating_sub(before.retained_bytes)
            < 4_096,
        "budget must be near saturation before the oversized capture attempt"
    );

    let grown_model = "m".repeat(MAX_MODEL_BYTES);
    let mut tools = Vec::new();
    let mut aggregate = 0usize;
    let mut index = 0usize;
    while aggregate < MAX_TOOL_NAMES_AGGREGATE_BYTES.saturating_sub(MAX_TOOL_NAME_BYTES)
        && tools.len() < MAX_TOOL_NAMES
    {
        let name = format!("tool_{index:04}_{}", "t".repeat(96));
        aggregate = aggregate.saturating_add(name.len().min(MAX_TOOL_NAME_BYTES));
        tools.push(json!({"type":"function","function":{"name": name}}));
        index += 1;
    }
    let large_body = serde_json::to_vec(&json!({
        "model": grown_model,
        "messages": [{"role":"user","content":"x".repeat(512)}],
        "tools": tools,
    }))
    .expect("large body");

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &large_body)
        .await;
    let after = plugin.status_snapshot();
    assert!(
        after.retained_bytes <= after.buffer_max_bytes,
        "oversized capture must not push retained_bytes past the budget"
    );

    // Finish the transaction; if capture was admitted under pressure the
    // exported request body must either be present within budget or omitted
    // with the retained-byte reason — never an uncharged full excerpt.
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    // Drain any queued record and inspect omission reason when present.
    let records = wait_for_records(&server).await;
    if let Some(record) = records.first()
        && record.get("request_body").is_none()
    {
        assert_eq!(
            record
                .get("request_body_omitted_reason")
                .and_then(|v| v.as_str()),
            Some("retained_byte_budget"),
            "withheld excerpt must use the compiled-in retained-byte reason"
        );
    }
    let final_snap = plugin.status_snapshot();
    assert!(
        final_snap.retained_bytes <= final_snap.buffer_max_bytes,
        "retained_bytes {} must stay within budget {}",
        final_snap.retained_bytes,
        final_snap.buffer_max_bytes
    );
}

/// A refused retained-byte staging admission must not publish this instance's
/// shared candidate / sampling / stream / request-hash metadata, and must not
/// erase a co-located peer instance's valid shared markers. Publishing those
/// keys before `try_acquire` + local staging insert would leave stale markers
/// that `discard_staged_candidate` deliberately refuses to clear when this
/// instance owns no staging entry.
#[tokio::test]
async fn retained_budget_staging_refusal_leaves_no_stale_or_peer_erasing_metadata() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "sampling": { "rate": 1.0 },
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "buffer_max_bytes": 180000
                },
                "capture": { "request": true, "response": true },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "buffer_capacity": 10000,
                    "max_retries": 0,
                    "on_buffer_full": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let small_body = br#"{"model":"a","messages":[{"role":"user","content":"hi"}]}"#;
    let headers = json_headers();
    // Hold Final staging leases until the aggregate budget has no room for
    // another non-zero staging charge (`STAGING_ENTRY_OVERHEAD_BYTES`).
    let mut fillers = Vec::new();
    for _ in 0..240 {
        let mut filler = make_ctx();
        let result = plugin
            .on_final_request_body_with_context(&mut filler, &headers, small_body)
            .await;
        if !matches!(result, PluginResult::Continue)
            || filler
                .metadata
                .get("ai_transcript_audit.candidate")
                .map(String::as_str)
                != Some("true")
        {
            break;
        }
        fillers.push(filler);
        let snap = plugin.status_snapshot();
        if snap.buffer_max_bytes.saturating_sub(snap.retained_bytes) < 1_024 {
            break;
        }
    }
    let before = plugin.status_snapshot();
    assert!(
        before
            .buffer_max_bytes
            .saturating_sub(before.retained_bytes)
            < 1_024,
        "budget must be saturated below one staging overhead charge"
    );
    assert!(
        !fillers.is_empty(),
        "fillers must hold the retained-byte leases"
    );

    // Fresh context: refusal must leave no candidate/hash/stream metadata from
    // this failing instance (final-phase fallback must not see a false owner).
    let mut refused = make_ctx();
    let refused_result = plugin
        .on_final_request_body_with_context(&mut refused, &headers, stream_request_body())
        .await;
    assert!(
        matches!(
            refused_result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "saturated retained-byte staging must fail closed: {refused_result:?}"
    );
    assert_ne!(
        refused
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "refused admission must not publish MD_CANDIDATE=true"
    );
    assert!(
        !refused
            .metadata
            .contains_key("ai_transcript_audit.record_id"),
        "refused admission must not publish MD_RECORD_ID"
    );
    assert!(
        !refused
            .metadata
            .contains_key("ai_transcript_audit.request_hash"),
        "refused admission must not publish MD_REQUEST_HASH"
    );
    assert!(
        !refused
            .metadata
            .contains_key("ai_transcript_audit.stream_request"),
        "refused admission must not publish MD_STREAM_REQUEST"
    );
    assert!(
        !refused
            .metadata
            .contains_key("ai_transcript_audit.sample_hit"),
        "refused admission must not publish sampling flags"
    );
    assert_eq!(
        refused
            .metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("rejected")
    );
    let after_refuse = plugin.status_snapshot();
    assert_eq!(
        after_refuse.retained_bytes, before.retained_bytes,
        "refused staging must not retain a leaked byte lease"
    );
    assert!(
        !plugin.should_buffer_response_body(&refused),
        "no local staging means this instance must not buffer from stale markers"
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&refused),
        "no local staging means this instance must not force stream dispatch"
    );

    // Peer already owns shared markers + its own staging. A saturated sibling
    // must leave those markers intact so the peer can still tee/export.
    let peer = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "request": true, "response": true, "streaming_response": true },
                "sampling": { "rate": 1.0 }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid peer");
    let peer = Arc::new(peer);
    peer.start_background_tasks().expect("peer live start");
    peer.commit_background_tasks();
    let mut peer_ctx = make_ctx();
    assert!(matches!(
        peer.on_final_request_body_with_context(&mut peer_ctx, &headers, stream_request_body())
            .await,
        PluginResult::Continue
    ));
    let peer_record_id = peer_ctx
        .metadata
        .get("ai_transcript_audit.record_id")
        .cloned()
        .expect("peer publishes record_id after successful staging");
    let peer_hash = peer_ctx
        .metadata
        .get("ai_transcript_audit.request_hash")
        .cloned()
        .expect("peer publishes request_hash after successful staging");
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true")
    );

    let peer_attack = plugin
        .on_final_request_body_with_context(&mut peer_ctx, &headers, stream_request_body())
        .await;
    assert!(
        matches!(
            peer_attack,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "saturated instance must still fail closed against a peer-owned context"
    );
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "failed local admission must not erase a peer's MD_CANDIDATE"
    );
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.record_id")
            .map(String::as_str),
        Some(peer_record_id.as_str()),
        "failed local admission must not replace a peer's MD_RECORD_ID"
    );
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.request_hash")
            .map(String::as_str),
        Some(peer_hash.as_str()),
        "failed local admission must not erase a peer's MD_REQUEST_HASH"
    );
    assert_eq!(
        peer_ctx
            .metadata
            .get("ai_transcript_audit.stream_request")
            .map(String::as_str),
        Some("true"),
        "failed local admission must not erase a peer's MD_STREAM_REQUEST"
    );
    assert!(
        peer.forces_reqwest_dispatch(&peer_ctx),
        "peer must retain stream dispatch after a sibling's refused admission"
    );
    assert!(
        audit_stream_inspector(&peer, &mut peer_ctx, 200, Some("text/event-stream")).is_some(),
        "peer must still tee its owned stream after a sibling refusal"
    );
    assert!(
        !plugin.forces_reqwest_dispatch(&peer_ctx),
        "saturated sibling must not claim the peer's stream markers"
    );
    let after_peer = plugin.status_snapshot();
    assert_eq!(
        after_peer.retained_bytes, before.retained_bytes,
        "peer-context refusal must not leak a retained-byte lease on the saturated instance"
    );

    // Keep fillers alive through the assertions above.
    assert_eq!(
        plugin.status_snapshot().retained_bytes,
        before.retained_bytes
    );
    drop(fillers);
}

/// Fail-closed pre-commit admission reserves the complete maximum serialized
/// delivery charge, so late metadata growth cannot make the eventual queue
/// publication under-accounted.
#[tokio::test]
async fn fail_closed_reservation_covers_the_full_serialized_entry_charge() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "buffer_max_bytes": 180000
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "buffer_capacity": 10000,
                    "max_retries": 0,
                    "on_buffer_full": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    let staged_bytes = plugin.status_snapshot().retained_bytes;
    // Take the fail-closed commit reservation before the response is immutable.
    let admission = plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert!(
        matches!(admission, PluginResult::Continue),
        "pre-commit admission must succeed: {admission:?}"
    );
    let reserved = plugin.status_snapshot();
    assert_eq!(
        reserved.retained_bytes - staged_bytes,
        reserved.max_entry_retained_bytes,
        "fail-closed admission must reserve the full queue + delivery charge"
    );

    // Grow harvested metadata after the reservation was taken. Exact bounded
    // serialization must shrink the full reservation, not reacquire or queue
    // attacker-shaped data outside the lease.
    ctx.metadata
        .insert("ai_prompt_shield.decision".to_string(), "G".repeat(4_096));

    plugin
        .on_response_committed(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("queued"),
        "the fully reserved record should remain admissible"
    );
    let snap = plugin.status_snapshot();
    assert!(
        snap.retained_bytes <= snap.buffer_max_bytes,
        "exact serialization must stay within the aggregate retained-byte budget"
    );
}

/// A record that is delivered releases its retained-byte lease.
#[tokio::test]
async fn delivered_record_releases_its_retained_bytes() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    emit_one_record(&plugin).await;
    assert_eq!(wait_for_records(&server).await.len(), 1);

    let mut released = false;
    for _ in 0..100 {
        if plugin.status_snapshot().retained_bytes == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(released, "a delivered record must release its byte lease");
}

/// An active stream that never terminates cannot hold its staging entry and
/// reserved commit permit forever.
#[tokio::test]
async fn active_selected_stream_without_inspector_expires_without_sweep_trigger() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "limits": { "max_stream_reservation_secs": 1 },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "on_buffer_full": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut stuck = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut stuck, &json_headers(), ai_request_body())
        .await;
    // Reaching stream selection with a reserved commit permit is exactly the
    // state the old sweeper exempted from the TTL unconditionally.
    plugin.on_response_stream_selected(&stuck, 200, Some("text/event-stream"));
    let held = plugin.status_snapshot().retained_bytes;
    assert!(held > 0, "an active stream reservation charges bytes");
    assert_eq!(plugin.status_snapshot().stream_reservations_expired, 0);

    // The stream never terminates: no terminal hook, no `on_end`, and no later
    // request is allowed to trigger the repair sweep.
    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;

    let snapshot = plugin.status_snapshot();
    assert_eq!(
        snapshot.stream_reservations_expired, 1,
        "the staging-owned exact deadline must reclaim and count an active selection with no inspector"
    );
    assert_eq!(
        snapshot.retained_bytes, 0,
        "expiry must release staging, queue, and byte owners without a later sweep trigger"
    );
    assert_eq!(snapshot.max_stream_reservation_secs, 1);
}

/// Normal inspector completion can deliberately retain staging for the
/// transaction-log fallback. Losing that fallback must not cancel the original
/// reservation deadline or pin its owners indefinitely.
#[tokio::test]
async fn terminal_handoff_lost_before_log_fallback_still_expires_staging() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "capture": { "streaming_response": true },
                    "sampling": { "rate": 0.0 },
                    "limits": { "max_stream_reservation_secs": 1 }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("inspector");
    let _ = inspector.on_end().await;
    drop(inspector);
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &BodyOutcome::success(0)).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.sink_status")
            .map(String::as_str),
        Some("deferred"),
        "normal unsampled completion must retain staging for the immediate log fallback"
    );
    assert!(
        plugin.status_snapshot().retained_bytes > 0,
        "the fallback handoff still owns staged request bytes"
    );

    // Simulate cancellation/loss of transaction logging. No request or sweep
    // trigger follows.
    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    let snapshot = plugin.status_snapshot();
    assert_eq!(snapshot.stream_reservations_expired, 1);
    assert_eq!(
        snapshot.retained_bytes, 0,
        "the original selection deadline must remain armed through terminal handoff"
    );
}

/// When the transaction-log fallback consumes retained staging normally, its
/// cancellation owner wakes the exact deadline task promptly and the request
/// is never later counted as expired.
#[tokio::test]
async fn normal_log_fallback_consumption_cancels_stream_deadline() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "capture": { "streaming_response": true },
                    "sampling": { "rate": 0.0 },
                    "limits": { "max_stream_reservation_secs": 1 }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("inspector");
    let _ = inspector.on_end().await;
    drop(inspector);
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &BodyOutcome::success(0)).await;

    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 200;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    assert_eq!(
        plugin.status_snapshot().retained_bytes,
        0,
        "normal fallback consumption must release staging immediately"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    assert_eq!(
        plugin.status_snapshot().stream_reservations_expired,
        0,
        "normal staging consumption must cancel rather than merely outwait the deadline task"
    );
}

/// Expiry synchronously revokes inspector-owned bytes and HMAC work before it
/// releases reservation accounting. Later chunks still forward byte-for-byte.
#[tokio::test]
async fn expired_stream_revokes_capture_and_hash_work_while_forwarding() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "mode": "full_body",
                    "allow_full_body": true,
                    "capture": {
                        "streaming_response": true,
                        "stream_hash": "full"
                    },
                    "limits": {
                        "max_stream_capture_bytes": 8192,
                        "max_stream_reservation_secs": 1
                    },
                    "sink": {
                        "type": "http",
                        "endpoint_url": endpoint.clone(),
                        "allow_insecure_loopback": true,
                        "batch_size": 1,
                        "flush_interval_ms": 100,
                        "on_buffer_full": "reject"
                    }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let mut stuck = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut stuck, &json_headers(), ai_request_body())
        .await;
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut stuck, 200, Some("text/event-stream"))
            .expect("inspector");
    let probe = plugin
        .stream_capture_probe(&stuck)
        .expect("registered capture probe");
    let first = vec![b'a'; 4096];
    match inspector.on_chunk(&Bytes::copy_from_slice(&first)).await {
        ResponseStreamAction::Forward(forwarded) => {
            assert_eq!(forwarded.as_ref(), first.as_slice())
        }
        action => panic!("audit inspector must not cut the stream: {action:?}"),
    }
    let before = probe.snapshot().expect("live capture state");
    assert_eq!(before.retained_capture_bytes, 4096);
    assert_eq!(before.hashed_bytes, 4096);
    assert!(!before.revoked);

    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;

    let revoked = probe.snapshot().expect("revoked inspector still owns slot");
    assert!(revoked.revoked);
    assert_eq!(
        revoked.retained_capture_bytes, 0,
        "expiry must take and drop the inspector Vec before accounting releases"
    );
    assert_eq!(revoked.hashed_bytes, before.hashed_bytes);
    assert_eq!(plugin.status_snapshot().stream_reservations_expired, 1);

    let after_expiry = vec![b'b'; 4096];
    match inspector
        .on_chunk(&Bytes::copy_from_slice(&after_expiry))
        .await
    {
        ResponseStreamAction::Forward(forwarded) => {
            assert_eq!(forwarded.as_ref(), after_expiry.as_slice())
        }
        action => panic!("revocation must not alter forwarding: {action:?}"),
    }
    assert_eq!(
        probe.snapshot(),
        Some(revoked),
        "revoked inspectors must neither recapture nor resume full-stream HMAC work"
    );
}

/// Repeated cohorts that outlive the reservation bound cannot leave captured
/// bytes behind while fresh cohorts consume the released accounting.
#[tokio::test]
async fn repeated_expired_stream_cohorts_cannot_bypass_retained_capacity() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "mode": "full_body",
                    "allow_full_body": true,
                    "capture": {
                        "streaming_response": true,
                        "stream_hash": "full"
                    },
                    "limits": {
                        "max_stream_capture_bytes": 8192,
                        "max_stream_reservation_secs": 1
                    },
                    "sink": {
                        "type": "http",
                        "endpoint_url": endpoint.clone(),
                        "allow_insecure_loopback": true,
                        "batch_size": 1,
                        "flush_interval_ms": 100,
                        "on_buffer_full": "reject"
                    }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let mut contexts = Vec::new();
    let mut inspectors = Vec::new();
    let mut probes = Vec::new();
    for _ in 0..3 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
            .await;
        let mut inspector =
            create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
                .expect("cohort inspector");
        let cohort_chunk = vec![b'c'; 8192];
        let _ = inspector
            .on_chunk(&Bytes::copy_from_slice(&cohort_chunk))
            .await;
        probes.push(
            plugin
                .stream_capture_probe(&ctx)
                .expect("cohort capture probe"),
        );
        contexts.push(ctx);
        inspectors.push(inspector);
    }
    assert!(
        probes.iter().all(|probe| {
            probe
                .snapshot()
                .is_some_and(|snapshot| snapshot.retained_capture_bytes == 8192)
        }),
        "the first cohort must actually retain capture windows"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    let mut second_cohort = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second_cohort, &json_headers(), ai_request_body())
        .await;
    assert_eq!(plugin.status_snapshot().stream_reservations_expired, 3);
    assert!(
        probes.iter().all(|probe| {
            probe
                .snapshot()
                .is_some_and(|snapshot| snapshot.revoked && snapshot.retained_capture_bytes == 0)
        }),
        "every expired inspector must release its capture window"
    );

    // Released staging/queue capacity admits a new cohort, while chunks sent to
    // every old live stream remain forwarding-only and cannot regrow memory.
    let mut second_inspector = create_response_stream_inspector(
        &plugins,
        &mut second_cohort,
        200,
        Some("text/event-stream"),
    )
    .expect("second cohort must be admitted");
    let second_probe = plugin
        .stream_capture_probe(&second_cohort)
        .expect("second cohort probe");
    let second_chunk = vec![b'd'; 8192];
    let _ = second_inspector
        .on_chunk(&Bytes::copy_from_slice(&second_chunk))
        .await;
    for inspector in &mut inspectors {
        let forwarded = vec![b'e'; 8192];
        match inspector
            .on_chunk(&Bytes::copy_from_slice(&forwarded))
            .await
        {
            ResponseStreamAction::Forward(bytes) => {
                assert_eq!(bytes.as_ref(), forwarded.as_slice())
            }
            action => panic!("expired stream must still forward: {action:?}"),
        }
    }
    assert!(
        probes.iter().all(|probe| {
            probe
                .snapshot()
                .is_some_and(|snapshot| snapshot.revoked && snapshot.retained_capture_bytes == 0)
        }),
        "old cohorts must not recapture after their accounting was released"
    );
    assert_eq!(
        second_probe
            .snapshot()
            .expect("second cohort capture")
            .retained_capture_bytes,
        8192
    );
    let snapshot = plugin.status_snapshot();
    assert!(snapshot.retained_bytes <= snapshot.buffer_max_bytes);
}

/// A stream that finishes normally after expiry emits one bounded fallback
/// without resurrecting any released permit or stale body/hash evidence.
#[tokio::test]
async fn late_normal_termination_emits_exactly_one_safe_expiry_fallback() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "mode": "full_body",
                    "allow_full_body": true,
                    "capture": { "streaming_response": true },
                    "limits": { "max_stream_reservation_secs": 1 },
                    "sink": {
                        "type": "http",
                        "endpoint_url": endpoint.clone(),
                        "allow_insecure_loopback": true,
                        "batch_size": 1,
                        "flush_interval_ms": 100,
                        "on_buffer_full": "reject"
                    }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let request_marker = "expired-request-MUST-NOT-EXPORT";
    let response_marker = "expired-response-MUST-NOT-EXPORT";
    let request = format!(r#"{{"model":"gpt","messages":[{{"content":"{request_marker}"}}]}}"#);
    let response = format!("data: {{\"content\":\"{response_marker}\"}}\n\n");
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), request.as_bytes())
        .await;
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("inspector");
    let _ = inspector
        .on_chunk(&Bytes::copy_from_slice(response.as_bytes()))
        .await;

    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    let _ = inspector.on_end().await;
    drop(inspector);

    let outcome = BodyOutcome::success(response.len() as u64);
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &outcome).await;
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &outcome).await;

    let records = wait_for_total_records(&server, 1).await;
    assert_eq!(records.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let records = received_records(&server).await;
    assert_eq!(records.len(), 1, "terminal fallback must be single-fire");
    let record = &records[0];
    for field in [
        "request_body",
        "response_body",
        "request_hash",
        "response_hash",
        "response_hash_scope",
        "response_hash_bytes",
    ] {
        assert!(
            record.get(field).is_none(),
            "revoked fallback must omit {field}: {record}"
        );
    }
    let encoded = serde_json::to_string(record).expect("record JSON");
    assert!(!encoded.contains(request_marker));
    assert!(!encoded.contains(response_marker));
}

/// Abnormal inspector drop after expiry uses the same single-fire safe
/// fallback and releases the request-owned lifecycle state after termination.
#[tokio::test]
async fn abnormal_post_expiry_drop_cannot_leak_or_double_emit() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "mode": "full_body",
                    "allow_full_body": true,
                    "capture": { "streaming_response": true },
                    "limits": { "max_stream_reservation_secs": 1 }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("inspector");
    let _ = inspector
        .on_chunk(&Bytes::from_static(b"abnormal-secret"))
        .await;
    let probe = plugin.stream_capture_probe(&ctx).expect("capture probe");

    tokio::time::sleep(std::time::Duration::from_millis(1_400)).await;
    drop(inspector);
    let outcome = BodyOutcome::client_disconnect(15);
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &outcome).await;
    run_response_stream_termination_hooks(&plugins, &mut ctx, 200, &outcome).await;

    let records = wait_for_total_records(&server, 1).await;
    assert_eq!(records.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(received_records(&server).await.len(), 1);
    assert!(
        probe.snapshot().is_none(),
        "terminal claim must release every slot owner"
    );
}

/// An oversized redacted JSON POST is conservatively audited without JSON
/// parsing/model/tool extraction. Even malformed JSON cannot disappear as
/// "non-AI", and fail-closed byte admission still applies.
#[tokio::test]
async fn oversized_redacted_json_skips_parse_work_and_remains_fail_closed() {
    let payload_marker = "OVERSIZED-PAYLOAD-MUST-NOT-EXPORT";
    let body = format!(
        r#"{{"model":"MODEL-MUST-NOT-EXTRACT","tools":[{{"function":{{"name":"TOOL-MUST-NOT-EXTRACT"}}}}],"messages":[{{"content":"{}{}""#,
        payload_marker,
        "z".repeat(16_384)
    );
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "limits": {
                    "max_request_bytes": 1024,
                    "max_response_bytes": 1024,
                    "max_stream_capture_bytes": 1024,
                    "max_redaction_scan_bytes": 4096,
                    "buffer_max_bytes": 180000
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint.clone(),
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "on_buffer_full": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8(ai_request_body().to_vec()).expect("UTF-8 request"),
    );
    let mut headers = json_headers();
    let initial = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(initial, PluginResult::Continue),
        "the initial candidate should stage"
    );
    // Exercise the refresh path with the final backend-visible body. If refresh
    // parsed this intentionally malformed payload, it would discard the
    // candidate as non-JSON instead of preserving omission evidence.
    let admission = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
        .await;
    assert!(
        matches!(admission, PluginResult::Continue),
        "the first conservative candidate should reserve fail-closed capacity"
    );
    assert!(
        !plugin.should_buffer_response_body(&ctx),
        "an unparsed oversized request is conservatively treated as potentially streaming"
    );
    plugin.on_response_stream_selected(&ctx, 200, Some("application/json"));

    // Stream selection must not release the first candidate's full fail-closed
    // serialized-entry reservation. The response is already committed by the
    // time the log fallback runs, so a late admission failure cannot reject it.
    // A second oversized request must therefore remain rejected here.
    let mut saturated = make_ctx();
    let rejected = plugin
        .on_final_request_body_with_context(&mut saturated, &headers, body.as_bytes())
        .await;
    assert!(
        matches!(
            rejected,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "oversized conservative classification must still enforce fail-closed byte admission"
    );

    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert!(
        record.get("request_body").is_none(),
        "an over-limit body must not be parsed, redacted, or exported: {record}"
    );
    assert_eq!(
        record["request_body_omitted_reason"],
        "redaction_scan_limit"
    );
    assert_eq!(record["request_body_truncated"], true);
    assert!(
        record["request_hash"].is_string(),
        "the keyed request hash still exports"
    );
    assert!(
        record.get("model").is_none(),
        "parse-dependent model extraction must be skipped"
    );
    assert!(
        record.get("tool_names").is_none(),
        "parse-dependent tool extraction must be skipped"
    );
    assert!(
        !serde_json::to_string(record)
            .unwrap()
            .contains(payload_marker),
        "no part of the oversized payload may reach the sink"
    );
}

/// Streaming redaction copies at most the independent scan bound. Crossing it
/// records the fixed omission reason while keyed hashing keeps the configured
/// stream scope.
#[tokio::test]
async fn redacted_stream_accumulation_stops_at_scan_bound() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "mode": "redacted_body",
                "capture": { "streaming_response": true },
                "limits": {
                    "max_stream_capture_bytes": 8192,
                    "max_redaction_scan_bytes": 4096
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    plugin.on_response_stream_selected(&ctx, 200, Some("text/event-stream"));
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let probe = plugin.stream_capture_probe(&ctx).expect("capture probe");
    let chunk = vec![b'r'; 6000];
    match inspector.on_chunk(&Bytes::copy_from_slice(&chunk)).await {
        ResponseStreamAction::Forward(forwarded) => {
            assert_eq!(forwarded.as_ref(), chunk.as_slice())
        }
        action => panic!("audit inspector must forward unchanged: {action:?}"),
    }
    let snapshot = probe.snapshot().expect("live capture state");
    assert_eq!(
        snapshot.retained_capture_bytes, 4096,
        "the smaller redaction bound must cap streaming copies"
    );
    assert_eq!(
        snapshot.hashed_bytes, 6000,
        "hashing keeps capture.stream_hash semantics until lifecycle revocation"
    );

    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(chunk.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert!(record.get("response_body").is_none());
    assert_eq!(
        record["response_body_omitted_reason"],
        "redaction_scan_limit"
    );
    assert_eq!(record["response_body_truncated"], true);
    assert_eq!(record["response_hash_scope"], "full");
    assert_eq!(record["response_hash_bytes"], 6000);
}

/// The streamed keyed digest stops at the documented capture bound by default,
/// and a capped digest is explicitly marked, byte-counted, and domain-separated
/// from the full-stream digest of the same prefix.
#[tokio::test]
async fn streaming_hash_is_capped_by_default_and_marked_partial() {
    async fn stream_record(stream_hash: &str, chunk: &[u8]) -> Value {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({
                    "capture": { "streaming_response": true, "stream_hash": stream_hash },
                    "limits": {
                        "max_request_bytes": 1024,
                        "max_response_bytes": 1024,
                        "max_stream_capture_bytes": 1024
                    }
                }),
            ),
            loopback_http_client(),
        )
        .expect("valid config");
        let plugin = Arc::new(plugin);
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
            .await;
        let mut inspector =
            audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
                .expect("inspector");
        let _ = inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await;
        let _ = inspector.on_end().await;
        drop(inspector);
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(chunk.len() as u64))
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1);
        records[0].clone()
    }

    let chunk = vec![b'd'; 8192];
    let capped = stream_record("capped", &chunk).await;
    assert_eq!(capped["response_hash_scope"], "partial");
    assert_eq!(capped["response_hash_bytes"], 1024);
    assert_eq!(capped["response_body_truncated"], true);
    assert_eq!(
        capped["response_body_omitted_reason"],
        "stream_truncation_boundary"
    );

    let full = stream_record("full", &chunk).await;
    assert_eq!(full["response_hash_scope"], "full");
    assert_eq!(full["response_hash_bytes"], 8192);
    assert_ne!(
        capped["response_hash"], full["response_hash"],
        "a capped digest must be domain-separated from a full-stream digest"
    );
}

/// The new bounds are admitted, range-checked, and cross-checked.
#[tokio::test]
async fn new_bound_configuration_is_range_checked() {
    for overrides in [
        json!({ "capture": { "stream_hash": "everything" } }),
        json!({ "limits": { "max_redaction_scan_bytes": 16 } }),
        json!({ "limits": { "max_redaction_scan_bytes": 99_999_999 } }),
        json!({ "limits": { "max_stream_reservation_secs": 0 } }),
        json!({ "limits": { "max_stream_reservation_secs": 999_999 } }),
        json!({ "limits": { "max_entry_bytes": 2048 } }),
        json!({ "limits": { "buffer_max_bytes": 1024 } }),
    ] {
        let config = config_with_sink("https://audit.example.com/x", overrides.clone());
        assert!(
            AiTranscriptAudit::new(&config, loopback_http_client()).is_err(),
            "out-of-range bound must fail closed: {overrides}"
        );
    }
    for sink_override in [
        json!({ "ack_policy": "maybe" }),
        json!({ "ack_max_bytes": 8 }),
        json!({ "ack_max_bytes": 99_999_999 }),
        json!({ "ack_timeout_ms": 0 }),
        json!({ "ack_timeout_ms": 999_999 }),
    ] {
        let mut sink = json!({
            "type": "http",
            "endpoint_url": "https://audit.example.com/x"
        });
        for (key, value) in sink_override.as_object().expect("object") {
            sink.as_object_mut()
                .expect("object")
                .insert(key.clone(), value.clone());
        }
        assert!(
            AiTranscriptAudit::new(&json!({ "sink": sink }), loopback_http_client()).is_err(),
            "out-of-range acknowledgement bound must fail closed: {sink_override}"
        );
    }

    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .expect("defaults are admissible");
    let snapshot = plugin.status_snapshot();
    assert_eq!(snapshot.stream_hash_scope, "capped");
    assert_eq!(snapshot.ack_policy, "drain");
    assert_eq!(snapshot.ack_max_bytes, 65_536);
    assert_eq!(snapshot.ack_timeout_ms, 1_000);
    assert_eq!(snapshot.max_stream_reservation_secs, 900);
    assert_eq!(snapshot.max_redaction_scan_bytes, 1_048_576);
    assert_eq!(
        snapshot.max_entry_bytes,
        max_serialized_record_bytes(snapshot.max_retained_record_bytes as usize + 8_192) as u64
    );
    assert_eq!(
        snapshot.max_entry_retained_bytes,
        accounted_record_bytes(snapshot.max_entry_bytes as usize) as u64
    );
    assert!(snapshot.buffer_max_bytes >= snapshot.max_entry_retained_bytes);
}

// ---------------------------------------------------------------------------
// Capture admission and one-pass request hashing (issues #3067, #3053)
// ---------------------------------------------------------------------------

const CANDIDATE_KEY: &str = "ai_transcript_audit.candidate";
const HASH_KEY: &str = "ai_transcript_audit.request_hash";
const SINK_KEY: &str = "ai_transcript_audit.sink_status";

/// One `ai_transcript_audit.*` transaction-metadata value, owned.
fn audit_meta(ctx: &RequestContext, key: &str) -> Option<String> {
    ctx.metadata.get(key).cloned()
}

/// Fill the pre-`before_proxy` buffered request-body metadata slot.
fn set_prebuffered_body(ctx: &mut RequestContext, body: &[u8]) {
    let text = String::from_utf8(body.to_vec()).expect("utf8 body");
    ctx.metadata.insert("request_body".to_string(), text);
}

/// `sampling.rate: 0` with both overrides disabled means no record can ever be
/// emitted, so the request body must never reach the keyed HMAC, the redactor,
/// the excerpt shaper, or the model/tool extractors. `capture_counters()`
/// reports `(captures_performed, captures_skipped)`.
#[tokio::test]
async fn unemittable_candidate_pays_no_capture_work() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": false,
                    "always_capture_on_error": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    set_prebuffered_body(&mut ctx, ai_request_body());
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    // The candidate is still staged (a bounded slot plus correlation metadata)
    // so buffer/dispatch decisions and the log fallback stay coherent.
    assert_eq!(audit_meta(&ctx, CANDIDATE_KEY).as_deref(), Some("true"));

    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (0, 1),
        "an unemittable candidate must not reach the capture helpers"
    );
    assert_eq!(audit_meta(&ctx, HASH_KEY), None, "no HMAC, no hash");

    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(audit_meta(&ctx, SINK_KEY).as_deref(), Some("skipped"));
    assert_eq!(plugin.capture_counters(), (0, 1));
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(requests.is_empty(), "no record may be exported");
}

/// An unchanged request body is HMACed exactly once across the whole hook
/// chain: staging defers it, the final request-body hook performs it, and the
/// reject-path and synthetic-short-circuit refresh hooks are no-ops instead of
/// a second cryptographic pass followed by an equality comparison.
#[tokio::test]
async fn unchanged_request_body_is_hmaced_once_across_every_hook() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let secret = "fleet-stable-hmac-key-0123456789ab-once";
    let overrides = json!({ "redaction": { "hash_secret": secret } });
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    set_prebuffered_body(&mut ctx, ai_request_body());
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_eq!(
        plugin.capture_counters(),
        (0, 0),
        "staging must not hash the pre-transform body"
    );

    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    assert_eq!(plugin.capture_counters(), (1, 0));
    let reference = keyed_reference(secret);
    let expected = reference.keyed_hash_hex(ai_request_body());
    assert_eq!(audit_meta(&ctx, HASH_KEY).as_deref(), Some(&*expected));

    // The reject-path refresh and the synthetic-short-circuit refresh both see
    // the same bytes again; neither may re-hash them.
    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    let synthetic = "ferrum:synthetic_short_circuit".to_string();
    ctx.metadata.insert(synthetic, "true".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (1, 0),
        "an unchanged body must be HMACed exactly once"
    );

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["request_hash"], json!(expected));
    assert_eq!(records[0]["model"], "gpt-4o");
}

/// A `before_proxy` short-circuit never reaches the final request-body hook, so
/// `after_proxy` performs the single capture over the provider-visible body and
/// the later synthetic response hook does not repeat it.
#[tokio::test]
async fn short_circuit_capture_runs_once_on_the_reject_path() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    set_prebuffered_body(&mut ctx, ai_request_body());
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_eq!(plugin.capture_counters(), (0, 0));

    // A terminator rewrote the provider-visible body before responding.
    let terminated =
        br#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"terminator"}]}"#;
    set_prebuffered_body(&mut ctx, terminated);
    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 502, &mut response_headers)
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (1, 0),
        "the short-circuit path must capture the final body once"
    );

    let synthetic = "ferrum:synthetic_short_circuit".to_string();
    ctx.metadata.insert(synthetic, "true".to_string());
    let headers = json_headers();
    plugin
        .capture_final_response_body(&mut ctx, 502, &headers, br#"{"error":"x"}"#)
        .await;
    assert_eq!(plugin.capture_counters(), (1, 0));

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["model"], "gpt-4o-mini");
    let excerpt = records[0]["request_body"].as_str().expect("request body");
    assert!(excerpt.contains("terminator"), "got: {excerpt}");
}

/// A saturated `max_records_per_minute` window stops paying capture cost: the
/// limiter atomically reserves when the backend-visible body arrives, so dropped
/// transactions never hash, redact, excerpt, or assemble anything — and no
/// hash-less envelope is exported in their place. The first record's reservation
/// is committed at enqueue (not acquired again), which is why it can still queue
/// after the window count is already 1.
#[tokio::test]
async fn saturated_records_per_minute_skips_capture_before_hashing() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "sampling": { "max_records_per_minute": 1 } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    let mut outcomes = Vec::new();
    for _ in 0..3 {
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
            .await;
        plugin
            .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        let status = audit_meta(&ctx, SINK_KEY).unwrap_or_default();
        let hashed = audit_meta(&ctx, HASH_KEY).is_some();
        outcomes.push((status, hashed));
    }

    assert_eq!(
        plugin.capture_counters(),
        (1, 2),
        "only the record that reserves window budget may pay capture cost"
    );
    assert_eq!(outcomes[0], ("queued".to_string(), true));
    assert_eq!(outcomes[1], ("dropped".to_string(), false));
    assert_eq!(outcomes[2], ("dropped".to_string(), false));

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let received = server.received_requests().await.unwrap_or_default();
    let total: usize = received
        .iter()
        .filter_map(|request| serde_json::from_slice::<Value>(&request.body).ok())
        .filter_map(|body| body.as_array().map(Vec::len))
        .sum();
    assert_eq!(total, 1, "no body-less envelope may be exported");
}

/// `streaming_response: true` tees every staged candidate — except one whose
/// record can never be emitted. Hashing and accumulating an SSE prefix for it
/// would be pure amplification, and it must also stay off the reqwest-pinned
/// dispatch path.
#[tokio::test]
async fn unemittable_candidate_is_not_teed_with_streaming_capture_on() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({
                "capture": { "streaming_response": true },
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": false,
                    "always_capture_on_error": false
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let plugin = Arc::new(plugin);
    let mut ctx = make_ctx();
    set_prebuffered_body(&mut ctx, ai_request_body());
    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(audit_meta(&ctx, CANDIDATE_KEY).as_deref(), Some("true"));
    assert!(!plugin.forces_reqwest_dispatch(&ctx));
    let sse = Some("text/event-stream");
    assert!(audit_stream_inspector(&plugin, &mut ctx, 200, sse).is_none());

    // A sampled candidate under the same streaming policy still tees.
    let sampled = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let sampled = Arc::new(sampled);
    let mut hit = make_ctx();
    set_prebuffered_body(&mut hit, ai_request_body());
    let mut hit_headers = hit.headers.clone();
    sampled.before_proxy(&mut hit, &mut hit_headers).await;
    assert!(sampled.forces_reqwest_dispatch(&hit));
    assert!(audit_stream_inspector(&sampled, &mut hit, 200, sse).is_some());
}

/// Two candidates may reach capture admission before either enqueues. With
/// `max_records_per_minute = 1`, only the admitted/reserved candidate may pay
/// capture cost; the loser's staging carries `capture_skipped` so streaming
/// capture neither pins reqwest dispatch nor installs an SSE inspector. The
/// reserved winner must still enqueue by committing its existing reservation
/// (a second limiter acquisition would fail because the window count is already
/// 1), while an independently configured admissible candidate still tees.
#[tokio::test]
async fn rate_limited_candidate_is_not_teed_with_streaming_capture_on() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let stream_body =
        br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"stream":true}"#;
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": { "streaming_response": true },
                "sampling": { "max_records_per_minute": 1 }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();
    let sse = Some("text/event-stream");

    // Concurrent-admission window: both reach capture before either enqueues.
    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &headers, ai_request_body())
        .await;
    assert_eq!(plugin.capture_counters(), (1, 0));
    assert!(audit_meta(&first, HASH_KEY).is_some());

    let mut limited = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut limited, &headers, stream_body)
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (1, 1),
        "only the reserved candidate may capture once the window is saturated"
    );
    assert_eq!(audit_meta(&limited, HASH_KEY), None);
    assert!(
        !plugin.forces_reqwest_dispatch(&limited),
        "rate-limited candidate must not pin reqwest dispatch"
    );
    assert!(
        audit_stream_inspector(&plugin, &mut limited, 200, sse).is_none(),
        "rate-limited candidate must not install an SSE inspector"
    );

    // The reserved first record commits its existing reservation at enqueue —
    // it must not attempt a second acquisition against the already-full window.
    plugin
        .capture_final_response_body(&mut first, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(audit_meta(&first, SINK_KEY).as_deref(), Some("queued"));
    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "reserved capture must still be exportable"
    );

    let admissible = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let admissible = Arc::new(admissible);
    let mut hit = make_ctx();
    set_prebuffered_body(&mut hit, stream_body);
    let mut hit_headers = hit.headers.clone();
    admissible.before_proxy(&mut hit, &mut hit_headers).await;
    admissible
        .on_final_request_body_with_context(&mut hit, &headers, stream_body)
        .await;
    assert!(admissible.forces_reqwest_dispatch(&hit));
    assert!(audit_stream_inspector(&admissible, &mut hit, 200, sse).is_some());
}

/// A sampling loser that may emit only through `always_capture_on_error` must
/// not reserve finite RPM budget before its response is known. Otherwise a slow
/// successful request can occupy the only slot and suppress a concurrent error
/// record before the successful request releases its speculative reservation.
#[tokio::test]
async fn inflight_unsampled_success_does_not_suppress_concurrent_error_audit() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "sampling": {
                    "rate": 0.0,
                    "always_capture_on_guardrail": false,
                    "always_capture_on_error": true,
                    "max_records_per_minute": 1
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let headers = json_headers();

    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &headers, ai_request_body())
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (1, 0),
        "override-eligible loser is captured without precluding a later error"
    );

    let mut second = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut second, &headers, ai_request_body())
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (2, 0),
        "concurrent override candidates must retain request evidence"
    );
    plugin
        .capture_final_response_body(&mut second, 500, &headers, br#"{"error":"x"}"#)
        .await;
    assert_eq!(audit_meta(&second, SINK_KEY).as_deref(), Some("queued"));

    plugin
        .capture_final_response_body(&mut first, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(
        audit_meta(&first, SINK_KEY).as_deref(),
        Some("skipped"),
        "successful response without error/guardrail must not emit"
    );
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "error");
}

/// A streamed (`stream: true`) transaction also pays exactly one request
/// capture: staging classifies, the final request-body hook captures, and the
/// SSE tee plus the stream-terminal record assembly add none.
#[tokio::test]
async fn streamed_transaction_pays_one_request_capture() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": { "streaming_response": true } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let streamed =
        br#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let mut ctx = make_ctx();
    set_prebuffered_body(&mut ctx, streamed);
    let mut proxy_headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_eq!(plugin.capture_counters(), (0, 0));

    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), streamed)
        .await;
    assert_eq!(plugin.capture_counters(), (1, 0));

    let sse = Some("text/event-stream");
    let inspector =
        audit_stream_inspector(&plugin, &mut ctx, 200, sse).expect("sampled SSE must be teed");
    let mut chain = chain_response_stream_inspectors(vec![inspector]).expect("chain");
    let body = b"data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
    let _ = chain.on_chunk(&Bytes::copy_from_slice(body)).await;
    let _ = chain.on_end().await;
    let outcome = BodyOutcome::success(body.len() as u64);
    drop(chain);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &outcome)
        .await;
    assert_eq!(
        plugin.capture_counters(),
        (1, 0),
        "the response path must not re-capture the request"
    );

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert!(records[0]["request_hash"].is_string());
    assert!(records[0]["response_hash"].is_string());
}

// ---------------------------------------------------------------------------
// Sink endpoint credential redaction — advisory GHSA-8594-2xhc-8g38
//
// `sink.endpoint_url` may legitimately carry a reusable collector credential in
// its path or query. It must never reach a diagnostic surface.
// ---------------------------------------------------------------------------

const SINK_PATH_SENTINEL: &str = "transcript-path-token-canary";
const SINK_QUERY_SENTINEL: &str = "transcript-query-key-canary";

fn sentinel_sink_endpoint(base: &str) -> String {
    format!("{base}/audit/{SINK_PATH_SENTINEL}?apikey={SINK_QUERY_SENTINEL}")
}

fn assert_sink_sentinels_absent(logs: &str, context: &str) {
    super::plugin_utils::assert_no_secrets(
        logs,
        context,
        &[SINK_PATH_SENTINEL, SINK_QUERY_SENTINEL],
    );
}

#[tokio::test]
async fn sink_endpoint_url_rejects_userinfo_credentials() {
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url":
                format!("https://audit:{SINK_PATH_SENTINEL}@collector.example.com/ingest"),
        }
    });
    let err = match AiTranscriptAudit::new(&config, loopback_http_client()) {
        Ok(_) => panic!("userinfo credentials must be rejected at construction"),
        Err(err) => err,
    };

    assert!(
        err.contains("must not contain user information"),
        "rejection must name the problem: {err}"
    );
    assert_sink_sentinels_absent(&err, "ai_transcript_audit userinfo rejection");
}

#[tokio::test]
async fn malformed_sink_endpoint_rejection_does_not_echo_credentials() {
    let config = json!({
        "sink": {
            "type": "http",
            "endpoint_url": sentinel_sink_endpoint("ftp://collector.example.com"),
        }
    });
    let err = match AiTranscriptAudit::new(&config, loopback_http_client()) {
        Ok(_) => panic!("non-HTTP scheme must be rejected"),
        Err(err) => err,
    };

    assert!(err.contains("http:// or https://"), "got: {err}");
    assert_sink_sentinels_absent(&err, "ai_transcript_audit scheme rejection");
}

/// Connect failure, retry, and slow-call diagnostics on a dead loopback port.
///
/// `slow_threshold_ms = 0` forces the slow-call warning and `max_retries = 2`
/// forces the retry warning on the same failing request, so one fixture covers
/// three of the advisory's failure classes at once.
#[tokio::test(flavor = "current_thread")]
async fn sink_delivery_failure_diagnostics_are_redacted() {
    let (logs, guard) = super::plugin_utils::capture_logs();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let client = PluginHttpClient::from_pool_config_with_settings(
        &PoolConfig::default(),
        0, // every call is "slow"
        2, // retries enabled
        1,
    );
    let endpoint = sentinel_sink_endpoint(&format!("http://{addr}"));
    let plugin = AiTranscriptAudit::new(&config_with_sink(&endpoint, json!({})), client)
        .expect("sentinel endpoint is a valid configuration");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    for _ in 0..100 {
        if logs.contents().contains("ai_transcript_audit") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    drop(plugin);
    drop(guard);

    let captured = logs.contents();
    assert!(
        !captured.is_empty(),
        "the failing flush must produce a diagnostic to inspect"
    );
    assert_sink_sentinels_absent(&captured, "ai_transcript_audit delivery failure");
    assert!(
        !captured.contains("/audit/"),
        "no raw credential-bearing path may survive: {captured}"
    );
}

// ══════════════════════════════════════════════════════════════════════
// Native gRPC capture (issue #3304)
// ══════════════════════════════════════════════════════════════════════

fn grpc_descriptor_path() -> String {
    format!(
        "{}/tests/fixtures/test_validator.bin",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn hello_request_bytes(name: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(grpc_descriptor_path()).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("test.HelloRequest").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("name", Value::String(name.to_string()));
    msg.set_field_by_name("age", Value::I32(42));
    msg.encode_to_vec()
}

fn hello_response_bytes(message: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(grpc_descriptor_path()).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("test.HelloResponse").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("message", Value::String(message.to_string()));
    msg.set_field_by_name("success", Value::Bool(true));
    msg.encode_to_vec()
}

fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn gzip_grpc_frame(payload: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(payload).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut frame = Vec::with_capacity(5 + compressed.len());
    frame.push(1);
    frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
    frame.extend_from_slice(&compressed);
    frame
}

fn grpc_ctx(method: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        method.to_string(),
    );
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::HttpFlavor::Grpc,
    );
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    ctx
}

fn grpc_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers
}

fn grpc_audit_overrides() -> Value {
    json!({
        "redaction": {
            "builtins": ["email", "api_key", "aws_key"],
            "hash_redacted_values": false
        },
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {
                    "request_type": "test.HelloRequest",
                    "response_type": "test.HelloResponse"
                }
            }
        }
    })
}

fn grpc_audit_plugin(overrides: Value) -> AiTranscriptAudit {
    AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", overrides),
        loopback_http_client(),
    )
    .expect("valid grpc audit config")
}

#[test]
fn grpc_block_extends_supported_protocols_and_buffering() {
    let plugin = grpc_audit_plugin(grpc_audit_overrides());
    let protocols = plugin.supported_protocols();
    assert!(protocols.contains(&ProxyProtocol::Http));
    assert!(protocols.contains(&ProxyProtocol::Grpc));
    assert_eq!(
        protocols, HTTP_GRPC_PROTOCOLS,
        "grpc enrollment must advertise the shared HTTP+gRPC matrix"
    );

    let enrolled = grpc_ctx("/test.Greeter/SayHello");
    assert!(plugin.should_buffer_request_body(&enrolled));
    assert!(plugin.should_buffer_response_body(&enrolled));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &enrolled,
        Some("application/grpc"),
        200,
        &grpc_headers(),
    ));

    // The request-body gate is CONSERVATIVE for native gRPC: the enrollment
    // verdict is not decidable before `on_backend_path_resolved`, and answering
    // `false` here pins the request to the streaming fast path where no final
    // request-body hook can ever re-decide. Response buffering is decided after
    // that hook, so it stays enrollment-scoped.
    let other = grpc_ctx("/test.Greeter/Other");
    assert!(plugin.should_buffer_request_body(&other));
    assert!(!plugin.should_buffer_response_body(&other));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &other,
        Some("application/grpc"),
        200,
        &grpc_headers(),
    ));

    // Ordinary HTTP traffic on the same gRPC-enrolled instance keeps the
    // JSON-POST fast path: a non-JSON POST is still not buffered.
    let mut http_on_grpc_instance = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat".to_string(),
    );
    http_on_grpc_instance
        .headers
        .insert("content-type".to_string(), "text/plain".to_string());
    assert!(!plugin.should_buffer_request_body(&http_on_grpc_instance));

    let http_only = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .unwrap();
    assert_eq!(http_only.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    // An instance WITHOUT a `grpc` block never pays the conservative gate, even
    // for a native gRPC request.
    assert!(!http_only.should_buffer_request_body(&grpc_ctx("/test.Greeter/SayHello")));
}

/// A fail-closed instance with a `grpc` block refuses an unenrolled call that
/// the backend answered in ordinary HTTP: nothing recorded that exchange. A
/// gRPC answer, an answer that is not a success, and a fail-open instance are
/// unaffected.
#[tokio::test]
async fn fail_closed_grpc_block_refuses_an_unenrolled_call_answered_without_grpc() {
    let fail_closed = |policy: &str| {
        let mut config = config_with_sink("https://audit.example.com/x", grpc_audit_overrides());
        config["sink"][policy] = json!("reject");
        AiTranscriptAudit::new(&config, loopback_http_client()).expect("fail-closed audit config")
    };
    let refused = |plugin: AiTranscriptAudit, status: u16, content_type: &'static str| async move {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(plugin)];
        let mut ctx = grpc_ctx("/test.Greeter/Other");
        let mut head = HashMap::from([("content-type".to_string(), content_type.to_string())]);
        ferrum_edge::_test_support::run_after_proxy_hooks_reject_for_test(
            &plugins, &mut ctx, status, &mut head,
        )
        .await
        .map(|(status, _, _)| status)
    };

    for policy in ["on_buffer_full", "on_sink_error"] {
        assert_eq!(
            refused(fail_closed(policy), 200, "application/json").await,
            Some(502),
            "{policy}"
        );
        assert_eq!(
            refused(fail_closed(policy), 200, "application/grpc").await,
            None,
            "{policy}"
        );
        assert_eq!(
            refused(fail_closed(policy), 500, "application/json").await,
            None,
            "{policy}"
        );
    }
    assert_eq!(
        refused(
            grpc_audit_plugin(grpc_audit_overrides()),
            200,
            "application/json"
        )
        .await,
        None,
        "a fail-open instance never refuses traffic"
    );
}

#[test]
fn grpc_config_validation_fail_closed() {
    let base_sink = json!({
        "type": "http",
        "endpoint_url": "https://audit.example.com/x"
    });
    for bad in [
        json!({"sink": base_sink, "grpc": {}}),
        json!({"sink": base_sink, "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {}}}),
        json!({"sink": base_sink, "grpc": {
            "descriptor_path": "/tmp/x.bin",
            "methods": {"not-a-path": {"request_type": "test.HelloRequest"}}
        }}),
        json!({"sink": base_sink, "grpc": {
            "descriptor_path": "/tmp/x.bin",
            "methods": {"/test.Greeter/SayHello": {}}
        }}),
        json!({"sink": base_sink, "grpc": {
            "descriptor_path": "/tmp/x.bin",
            "unknown": 1,
            "methods": {"/test.Greeter/SayHello": {"request_type": "test.HelloRequest"}}
        }}),
    ] {
        assert!(
            AiTranscriptAudit::new(&bad, loopback_http_client()).is_err(),
            "expected rejection for {bad}"
        );
    }

    // Shape-only admission must not need the node-local descriptor.
    assert!(
        AiTranscriptAudit::validate_config(
            &json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": "https://audit.example.com/x"
                },
                "grpc": {
                    "descriptor_path": "/nonexistent/descriptor.bin",
                    "methods": {
                        "/test.Greeter/SayHello": {
                            "request_type": "test.HelloRequest",
                            "response_type": "test.HelloResponse"
                        }
                    }
                }
            }),
            loopback_http_client(),
        )
        .is_ok()
    );

    // Shared validate_plugin_config must also stay shape-only.
    assert!(
        validate_plugin_config(
            "ai_transcript_audit",
            &json!({
                "sink": {
                    "type": "http",
                    "endpoint_url": "https://audit.example.com/x"
                },
                "grpc": {
                    "descriptor_path": "/nonexistent/descriptor.bin",
                    "methods": {
                        "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
                    }
                }
            }),
        )
        .is_ok()
    );
}

/// `grpc.max_message_bytes` / `grpc.max_messages` are operator-facing frame
/// budgets, and the decoded-byte scan budget does NOT bound them: a body of
/// legal zero-length 5-byte frames consumes no decoded bytes at all, so an
/// unbounded `max_messages` would let one request drive an equally unbounded
/// `Vec<GrpcFrame>`. Both carry immutable deployment maxima, accepted exactly
/// at the bound and refused one above it.
#[test]
fn grpc_frame_budgets_are_bounded_by_deployment_maxima() {
    let descriptor = grpc_descriptor_path();
    let config = |key: &str, value: usize| {
        let mut config = json!({
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/x"
            },
            "grpc": {
                "descriptor_path": descriptor,
                "methods": {
                    "/test.Greeter/SayHello": {"request_type": "test.HelloRequest"}
                }
            }
        });
        config["grpc"][key] = json!(value);
        config
    };

    for (key, hard_max) in [
        ("max_message_bytes", HARD_MAX_GRPC_MAX_MESSAGE_BYTES),
        ("max_messages", HARD_MAX_GRPC_MAX_MESSAGES),
    ] {
        let at_bound = config(key, hard_max);
        assert!(
            AiTranscriptAudit::new(&at_bound, loopback_http_client()).is_ok(),
            "'grpc.{key}' must accept exactly {hard_max}"
        );
        // Shape-only admission (Admin/CP) must refuse it too, so an
        // over-budget policy never reaches a data-plane node.
        assert!(
            AiTranscriptAudit::validate_config(&at_bound, loopback_http_client()).is_ok(),
            "shape-only validation must accept exactly {hard_max} for 'grpc.{key}'"
        );

        let over_bound = config(key, hard_max + 1);
        let error = AiTranscriptAudit::new(&over_bound, loopback_http_client())
            .err()
            .expect("above the deployment hard maximum must fail closed");
        assert!(
            error.contains(key) && error.contains(&hard_max.to_string()),
            "the diagnostic must name the field and its ceiling: {error}"
        );
        assert!(
            validate_plugin_config("ai_transcript_audit", &over_bound).is_err(),
            "shared shape-only validation must refuse 'grpc.{key}' above {hard_max}"
        );
    }

    // The ceilings stay tied to the constants they were derived from.
    assert_eq!(
        HARD_MAX_GRPC_MAX_MESSAGE_BYTES, 8_388_608,
        "per-message ceiling must match the 8 MiB aggregate scan ceiling"
    );
    assert_eq!(HARD_MAX_GRPC_MAX_MESSAGES, 1_024);
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_unary_roundtrip_redacts_credential_in_payload() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    let resp = grpc_frame(&hello_response_bytes(
        "token=AKIAIOSFODNN7EXAMPLE keep secret",
    ));
    let headers = grpc_headers();

    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    let record = &records[0];
    let request_body = record
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let response_body = record
        .get("response_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        !request_body.contains("agent@example.com"),
        "request excerpt leaked email: {request_body}"
    );
    assert!(
        !response_body.contains("AKIAIOSFODNN7EXAMPLE"),
        "response excerpt leaked aws key: {response_body}"
    );
    assert!(
        request_body.contains("grpc_method") && response_body.contains("grpc_method"),
        "excerpts must be schema-shaped JSON: req={request_body} resp={response_body}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_malformed_and_oversized_frames_omit_excerpt() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "redaction": { "builtins": ["email"], "hash_redacted_values": false },
                "grpc": {
                    "descriptor_path": grpc_descriptor_path(),
                    "max_message_bytes": 16,
                    "max_messages": 1,
                    "methods": {
                        "/test.Greeter/SayHello": {
                            "request_type": "test.HelloRequest",
                            "response_type": "test.HelloResponse"
                        }
                    }
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let payload = hello_request_bytes("hello");
    let mut truncated = grpc_frame(&payload);
    truncated.pop();
    let oversized = grpc_frame(&payload); // payload + frame > 16-byte message ceiling
    let mut multi = grpc_frame(&hello_response_bytes("one"));
    multi.extend_from_slice(&grpc_frame(&hello_response_bytes("two")));

    // Truncated request → omit with framing reason, still emit a record.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &truncated)
        .await;
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &headers,
            &grpc_frame(&hello_response_bytes("ok")),
        )
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let omitted = records[0]
        .get("request_body_omitted_reason")
        .and_then(Value::as_str);
    let req_body = records[0]
        .get("request_body")
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        omitted == Some("grpc_framing_error")
            || omitted == Some("grpc_message_limit")
            || req_body.is_null()
            || records[0]
                .get("request_body_truncated")
                .and_then(Value::as_bool)
                == Some(true),
        "truncated frame must omit/flag excerpt: record={} omitted={omitted:?}",
        records[0]
    );

    // Oversized declared length / multi-frame above max_messages on response.
    let server2 = mock_sink().await;
    let endpoint2 = format!("{}/ingest", server2.uri());
    let plugin2 = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint2,
            json!({
                "redaction": { "builtins": ["email"], "hash_redacted_values": false },
                "grpc": {
                    "descriptor_path": grpc_descriptor_path(),
                    "max_messages": 1,
                    "methods": {
                        "/test.Greeter/SayHello": {
                            "request_type": "test.HelloRequest",
                            "response_type": "test.HelloResponse"
                        }
                    }
                }
            }),
        ),
        loopback_http_client(),
    )
    .unwrap();
    plugin2.start_background_tasks().unwrap();
    plugin2.commit_background_tasks();
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    let req = grpc_frame(&hello_request_bytes("clean"));
    plugin2
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    plugin2
        .capture_final_response_body(&mut ctx, 200, &headers, &multi)
        .await;
    let records = wait_for_records(&server2).await;
    assert_eq!(records.len(), 1);
    let resp_omitted = records[0]
        .get("response_body_omitted_reason")
        .and_then(Value::as_str);
    let resp_body = records[0]
        .get("response_body")
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        resp_omitted == Some("grpc_message_limit")
            || resp_body.is_null()
            || records[0]
                .get("response_body_truncated")
                .and_then(Value::as_bool)
                == Some(true),
        "max_messages overflow must omit response excerpt: {}",
        records[0]
    );

    // Keep oversized local binding used (construction with max_message_bytes).
    let _ = oversized;
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_compressed_identity_and_unsupported_encoding() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().unwrap();
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let req = gzip_grpc_frame(&hello_request_bytes("ops@example.com"));
    let resp = gzip_grpc_frame(&hello_response_bytes("clean"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        !request_body.contains("ops@example.com"),
        "gzip frame must still be redacted: {request_body}"
    );

    // Unsupported encoding omits rather than exporting compressed bytes.
    let server2 = mock_sink().await;
    let endpoint2 = format!("{}/ingest", server2.uri());
    let plugin2 = AiTranscriptAudit::new(
        &config_with_sink(&endpoint2, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .unwrap();
    plugin2.start_background_tasks().unwrap();
    plugin2.commit_background_tasks();
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "snappy".to_string());
    let body = gzip_grpc_frame(&hello_request_bytes("secret@example.com"));
    plugin2
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    plugin2
        .capture_final_response_body(
            &mut ctx,
            200,
            &grpc_headers(),
            &grpc_frame(&hello_response_bytes("ok")),
        )
        .await;
    let records = wait_for_records(&server2).await;
    assert_eq!(records.len(), 1);
    let request_body = records[0]
        .get("request_body")
        .cloned()
        .unwrap_or(Value::Null);
    let omitted = records[0]
        .get("request_body_omitted_reason")
        .and_then(Value::as_str);
    assert_eq!(
        omitted,
        Some("grpc_framing_error"),
        "unsupported encoding must omit with grpc_framing_error: {}",
        records[0]
    );
    assert!(
        request_body.is_null(),
        "an omitted framing failure must export no request body: {request_body}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_unenrolled_method_never_stages() {
    let plugin = grpc_audit_plugin(grpc_audit_overrides());
    let mut ctx = grpc_ctx("/test.Greeter/Other");
    let headers = grpc_headers();
    let body = grpc_frame(&hello_request_bytes("agent@example.com"));
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !ctx.metadata
            .get("ai_transcript_audit.candidate")
            .is_some_and(|v| v == "true"),
        "unenrolled methods must not become audit candidates"
    );
}

/// `grpc_method_router` publishes `grpc_full_method` WITHOUT a leading slash
/// (`parse_grpc_path` strips it and `grpc_method_metadata` rejoins
/// `service + "/" + method`), while every enrollment key is normalized to
/// `/package.Service/Method`. Preferring that metadata verbatim would make it
/// unable to match any enrolled key while still suppressing the `ctx.path`
/// fallback, so a proxy running both plugins would silently capture nothing.
#[tokio::test(flavor = "current_thread")]
async fn grpc_full_method_metadata_without_leading_slash_still_enrolls() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // The client path is deliberately NOT enrolled: only the router-published
    // method (which is also what reflects a method rewrite) can select capture.
    let mut ctx = grpc_ctx("/rewritten.Client/Path");
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );

    assert!(
        plugin.should_buffer_request_body(&ctx),
        "a slash-less grpc_full_method must still select the enrolled method"
    );
    assert!(plugin.should_buffer_response_body(&ctx));

    let headers = grpc_headers();
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    let resp = grpc_frame(&hello_response_bytes("ok"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "an enrolled router-rewritten method must stage an audit candidate"
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "enrolled gRPC capture must not be silently disabled, got {records:?}"
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "the excerpt must report the normalized enrolled method: {request_body}"
    );
    assert!(
        !request_body.contains("agent@example.com"),
        "captured excerpt leaked an email: {request_body}"
    );
}

/// Provisional (client-path) method UNENROLLED -> backend-effective method
/// ENROLLED.
///
/// `should_buffer_request_body` and `before_proxy` both run before
/// `on_backend_path_resolved`, so they only see the client path. A client path
/// like `/prefix/SayHello` names no enrolled method, yet listen-path stripping
/// plus `backend_path` assembly makes the backend-effective method the enrolled
/// `/test.Greeter/SayHello`. If the buffer gate answered `false` there, the
/// request would ride the native-gRPC streaming fast path and no final
/// request-body hook would ever run — a silent, total capture loss.
#[tokio::test(flavor = "current_thread")]
async fn grpc_backend_effective_method_enrolls_after_unenrolled_client_path() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/prefix/SayHello");
    // The provisional publication from `grpc_method_router::on_request_received`
    // is absent, because the client path does not parse as `/service/method`.
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "a native gRPC request must buffer before the backend-effective method \
         is known, or it can never be re-decided"
    );

    let mut headers = grpc_headers();
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    let staged = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(staged, PluginResult::Continue));
    assert!(
        !ctx.metadata
            .get("ai_transcript_audit.candidate")
            .is_some_and(|value| value == "true"),
        "an unenrolled client-path method must not stage in before_proxy"
    );

    // `grpc_method_router::on_backend_path_resolved` republishes the
    // backend-effective method (without a leading slash).
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );

    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the backend-effective method enrolls this call, so it must be captured"
    );

    let resp = grpc_frame(&hello_response_bytes("ok"));
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "a backend-effective enrolled method must emit exactly one record, got {records:?}"
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "the excerpt must report the normalized enrolled method: {request_body}"
    );
    assert!(
        !request_body.contains("agent@example.com"),
        "captured excerpt leaked an email: {request_body}"
    );
}

/// Before routing, the audit's provisional view is EXACT, not canonicalized:
/// a provisional enrollment reaches rejecting request admission in
/// `before_proxy`, so a prefixed client path such as
/// `/api/test.Greeter/SayHello` must not provisionally enroll (and, under a
/// fail-closed sink policy, refuse) a call whose backend method may be
/// unenrolled. The bound backend path stays authoritative once it exists.
#[tokio::test(flavor = "current_thread")]
async fn grpc_pre_bind_prefixed_client_path_does_not_stage_or_refuse_provisionally() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let mut config = config_with_sink(&endpoint, grpc_audit_overrides());
    config["sink"]["on_sink_error"] = json!("reject");
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    let mut ctx = grpc_ctx("/api/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    let early = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(early, PluginResult::Continue),
        "no provisional admission may refuse an unbound prefixed path"
    );
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a prefixed client path does not provisionally enroll"
    );

    // The backend-effective method is a different, unenrolled one.
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/other.Service/SayHello",
    );
    let resolved = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
}

/// Plugin-writable `grpc_full_method` metadata never outranks the private bound
/// backend path, and the bound path selects on its canonical trailing
/// `/Service/Method` (the `body_validator` #6845 rule).
#[tokio::test(flavor = "current_thread")]
async fn grpc_bound_backend_path_outranks_plugin_writable_method_metadata() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));

    // Metadata naming an unenrolled method cannot hide the enrolled method the
    // backend actually serves from capture.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/SayHello",
    );
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/Other".to_string(),
    );
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the bound enrolled method must be captured whatever the metadata says"
    );

    // Nor can metadata enroll a backend method that is not enrolled.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/Other",
    );
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "metadata must not enroll an unenrolled backend method"
    );

    // An upstream base path in front of the method does not hide it, at the
    // backend-path boundary or in the final hook.
    let mut ctx = grpc_ctx("/audit/SayHello");
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let resolved = plugin
        .on_backend_path_resolved(&mut ctx, "/base/test.Greeter/SayHello")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a base-path prefix must not un-enroll the backend method at the boundary"
    );
    let mut ctx = grpc_ctx("/audit/SayHello");
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/base/test.Greeter/SayHello",
    );
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a base-path prefix must not un-enroll the backend method"
    );
}

/// Provisional (client-path) method ENROLLED -> backend-effective method
/// UNENROLLED.
///
/// `before_proxy` legitimately stages against the client path (that view is
/// authoritative for a pre-routing short circuit), but once the authoritative
/// backend-effective method refutes enrollment the provisional entry must be
/// discarded: no record for the refuted method, and the protobuf frames must
/// never be reinterpreted through the HTTP/JSON capture path.
#[tokio::test(flavor = "current_thread")]
async fn grpc_backend_effective_method_refutes_enrolled_client_path() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the provisional client-path method is enrolled, so before_proxy stages"
    );

    // A route override / upstream target path makes the backend-effective
    // method a different, unenrolled one.
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/Other".to_string(),
    );

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false"),
        "a refuted backend-effective method must discard the provisional candidate"
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_transcript_audit.request_hash"),
        "no request hash may survive a refuted enrollment"
    );

    let resp = grpc_frame(&hello_response_bytes("ok"));
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let records = received_records(&server).await;
    assert!(
        records.is_empty(),
        "a method the authoritative view does not enroll must emit no record, got {records:?}"
    );
}

// ══════════════════════════════════════════════════════════════════════
// gRPC name-based redaction parity with the HTTP JSON contract
// ══════════════════════════════════════════════════════════════════════
//
// The checked-in `test_validator.bin` fixture has no repeated, map, or nested
// message fields, so these tests encode a proto3 `FileDescriptorSet` directly
// from `descriptor.proto` wire shapes — no `protoc` run and no new checked-in
// fixture binary.
//
// ```proto
// syntax = "proto3";
// package audit;
// message Credentials { string display_name = 1; }
// message Payload {
//   string prompt = 1;
//   repeated string api_keys = 2;
//   map<string, string> metadata = 3;
//   Credentials credentials = 4;
//   string tool_arguments = 5;
//   map<string, string> labels = 6;
// }
// message Ack { string status = 1; }
// ```

const PB3_LABEL_OPTIONAL: u64 = 1;
const PB3_LABEL_REPEATED: u64 = 3;
const PB3_TYPE_STRING: u64 = 9;
const PB3_TYPE_MESSAGE: u64 = 11;
const PB3_CREDENTIALS: &str = ".audit.Credentials";
const PB3_METADATA_ENTRY: &str = ".audit.Payload.MetadataEntry";
const PB3_LABELS_ENTRY: &str = ".audit.Payload.LabelsEntry";

fn pb3_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn pb3_tag(out: &mut Vec<u8>, field: u32, wire: u64) {
    pb3_varint(out, (u64::from(field) << 3) | wire);
}

fn pb3_len_field(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pb3_tag(&mut out, field, 2);
    pb3_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn pb3_str_field(field: u32, value: &str) -> Vec<u8> {
    pb3_len_field(field, value.as_bytes())
}

fn pb3_varint_field(field: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    pb3_tag(&mut out, field, 0);
    pb3_varint(&mut out, value);
    out
}

/// One `FieldDescriptorProto`.
fn pb3_field(name: &str, number: u32, label: u64, kind: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pb3_str_field(1, name));
    out.extend(pb3_varint_field(3, u64::from(number)));
    out.extend(pb3_varint_field(4, label));
    out.extend(pb3_varint_field(5, kind));
    out
}

/// A message-typed `FieldDescriptorProto` (`type_name` is field 6).
fn pb3_message_field(name: &str, number: u32, label: u64, ty: &str) -> Vec<u8> {
    let mut out = pb3_field(name, number, label, PB3_TYPE_MESSAGE);
    out.extend(pb3_str_field(6, ty));
    out
}

/// One `DescriptorProto`.
fn pb3_message(name: &str, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = pb3_str_field(1, name);
    for field in fields {
        out.extend(pb3_len_field(2, field));
    }
    out
}

fn pb3_with_nested(mut message: Vec<u8>, nested: &[u8]) -> Vec<u8> {
    message.extend(pb3_len_field(3, nested));
    message
}

/// Set `MessageOptions.map_entry` (options is field 7; map_entry is field 7).
fn pb3_as_map_entry(mut message: Vec<u8>) -> Vec<u8> {
    let options = pb3_varint_field(7, 1);
    message.extend(pb3_len_field(7, &options));
    message
}

/// A synthetic `map<string, string>` entry message.
fn pb3_string_map_entry(name: &str) -> Vec<u8> {
    let key = pb3_field("key", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let value = pb3_field("value", 2, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    pb3_as_map_entry(pb3_message(name, &[key, value]))
}

fn audit_descriptor_set() -> Vec<u8> {
    let display_name = pb3_field("display_name", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let credentials_msg = pb3_message("Credentials", &[display_name]);

    let prompt = pb3_field("prompt", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let api_keys = pb3_field("api_keys", 2, PB3_LABEL_REPEATED, PB3_TYPE_STRING);
    let metadata = pb3_message_field("metadata", 3, PB3_LABEL_REPEATED, PB3_METADATA_ENTRY);
    let credentials = pb3_message_field("credentials", 4, PB3_LABEL_OPTIONAL, PB3_CREDENTIALS);
    let tool_arguments = pb3_field("tool_arguments", 5, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let label_map = pb3_message_field("labels", 6, PB3_LABEL_REPEATED, PB3_LABELS_ENTRY);
    let fields = vec![
        prompt,
        api_keys,
        metadata,
        credentials,
        tool_arguments,
        label_map,
    ];
    let payload = pb3_message("Payload", &fields);
    let payload = pb3_with_nested(payload, &pb3_string_map_entry("MetadataEntry"));
    let payload = pb3_with_nested(payload, &pb3_string_map_entry("LabelsEntry"));

    let status = pb3_field("status", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let ack = pb3_message("Ack", &[status]);

    let mut file = pb3_str_field(1, "audit.proto");
    file.extend(pb3_str_field(2, "audit"));
    for message in [credentials_msg, payload, ack] {
        file.extend(pb3_len_field(4, &message));
    }
    file.extend(pb3_str_field(12, "proto3"));
    pb3_len_field(1, &file)
}

fn audit_descriptor_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let bytes = audit_descriptor_set();
    std::fs::write(dir.path().join("audit.bin"), bytes).expect("write pb set");
    dir
}

fn audit_descriptor_path(dir: &tempfile::TempDir) -> String {
    dir.path().join("audit.bin").to_string_lossy().to_string()
}

/// Only `email` is enabled, so no built-in pattern can match a bearer token,
/// an `sk-`-free opaque key, or the embedded-JSON secret: the field-name
/// policy is the only thing that can keep them out of the excerpt.
fn audit_grpc_overrides(dir: &tempfile::TempDir) -> Value {
    json!({
        "redaction": { "builtins": ["email"], "hash_redacted_values": false },
        "grpc": {
            "descriptor_path": audit_descriptor_path(dir),
            "methods": {
                "/audit.Sink/Ingest": {
                    "request_type": "audit.Payload",
                    "response_type": "audit.Ack"
                }
            }
        }
    })
}

#[derive(Default)]
struct AuditPayload<'a> {
    prompt: Option<&'a str>,
    api_keys: Vec<&'a str>,
    metadata: Vec<(&'a str, &'a str)>,
    display_name: Option<&'a str>,
    tool_arguments: Option<&'a str>,
    labels: Vec<(&'a str, &'a str)>,
}

fn audit_string_list(values: &[&str]) -> prost_reflect::Value {
    use prost_reflect::Value;

    let items = values
        .iter()
        .map(|v| Value::String(v.to_string()))
        .collect();
    Value::List(items)
}

fn audit_string_map(entries: &[(&str, &str)]) -> prost_reflect::Value {
    use prost_reflect::{MapKey, Value};

    let map = entries
        .iter()
        .map(|(k, v)| (MapKey::String(k.to_string()), Value::String(v.to_string())))
        .collect();
    Value::Map(map)
}

fn audit_payload_bytes(dir: &tempfile::TempDir, payload: AuditPayload<'_>) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(audit_descriptor_path(dir)).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("audit.Payload").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    if let Some(prompt) = payload.prompt {
        msg.set_field_by_name("prompt", Value::String(prompt.to_string()));
    }
    if !payload.api_keys.is_empty() {
        msg.set_field_by_name("api_keys", audit_string_list(&payload.api_keys));
    }
    if !payload.metadata.is_empty() {
        msg.set_field_by_name("metadata", audit_string_map(&payload.metadata));
    }
    if let Some(display_name) = payload.display_name {
        let credentials = pool.get_message_by_name("audit.Credentials").unwrap();
        let mut inner = DynamicMessage::new(credentials);
        inner.set_field_by_name("display_name", Value::String(display_name.to_string()));
        msg.set_field_by_name("credentials", Value::Message(inner));
    }
    if let Some(arguments) = payload.tool_arguments {
        msg.set_field_by_name("tool_arguments", Value::String(arguments.to_string()));
    }
    if !payload.labels.is_empty() {
        msg.set_field_by_name("labels", audit_string_map(&payload.labels));
    }
    msg.encode_to_vec()
}

fn audit_ack_bytes(dir: &tempfile::TempDir, status: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(audit_descriptor_path(dir)).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("audit.Ack").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("status", Value::String(status.to_string()));
    msg.encode_to_vec()
}

/// Run one enrolled unary gRPC roundtrip and return the exported request
/// excerpt (the `request_body` field of the single emitted audit record).
async fn audit_grpc_request_excerpt(payload: AuditPayload<'_>) -> String {
    let dir = audit_descriptor_dir();
    let request = grpc_frame(&audit_payload_bytes(&dir, payload));
    let response = grpc_frame(&audit_ack_bytes(&dir, "ok"));

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, audit_grpc_overrides(&dir)),
        loopback_http_client(),
    )
    .expect("valid audit grpc config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/audit.Sink/Ingest");
    let headers = grpc_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// A `map<string, string>` keyed `authorization` is the severe case: the
/// exported label is an ordinal path (`metadata.0`), whose leaf segment is not
/// a sensitive name, and no built-in pattern matches a generic bearer token.
/// Only consulting the map key keeps the credential out of the sink.
#[tokio::test(flavor = "current_thread")]
async fn grpc_sensitive_map_key_redacts_value_without_exporting_the_key() {
    let payload = AuditPayload {
        prompt: Some("summarize the ticket"),
        metadata: vec![("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.body.sig")],
        labels: vec![("note", "second pass")],
        ..AuditPayload::default()
    };
    let excerpt = audit_grpc_request_excerpt(payload).await;

    assert!(
        !excerpt.contains("eyJhbGciOiJIUzI1NiJ9"),
        "a map value keyed `authorization` leaked a bearer token: {excerpt}"
    );
    assert!(
        !excerpt.contains("Bearer "),
        "a map value keyed `authorization` leaked a bearer token: {excerpt}"
    );
    assert!(
        excerpt.contains("[REDACTED]"),
        "the sensitive map value must export the placeholder: {excerpt}"
    );
    assert!(
        !excerpt.contains("authorization"),
        "map keys must stay out of the exported transcript label: {excerpt}"
    );
    assert!(
        excerpt.contains("second pass"),
        "a benign map value must still be captured: {excerpt}"
    );
    assert!(
        excerpt.contains("summarize the ticket"),
        "a benign string field must still be captured: {excerpt}"
    );
}

/// Every entry of one protobuf map must survive under a collision-free ordinal
/// path. Emitting every value under the same `metadata.*` label let later
/// `fields.insert` overwrite earlier entries, so a map with a benign value and
/// a sensitive-keyed value could keep only one of them.
#[tokio::test(flavor = "current_thread")]
async fn grpc_same_map_preserves_benign_and_redacted_entries_without_exporting_keys() {
    let payload = AuditPayload {
        prompt: Some("summarize the ticket"),
        metadata: vec![
            ("note", "benign-map-value-keep"),
            ("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.same-map.sig"),
        ],
        ..AuditPayload::default()
    };
    let excerpt = audit_grpc_request_excerpt(payload).await;

    assert!(
        excerpt.contains("benign-map-value-keep"),
        "a benign same-map value must survive ordinal export: {excerpt}"
    );
    assert!(
        !excerpt.contains("eyJhbGciOiJIUzI1NiJ9"),
        "a sensitive same-map value leaked a bearer token: {excerpt}"
    );
    assert!(
        !excerpt.contains("Bearer "),
        "a sensitive same-map value leaked a bearer token: {excerpt}"
    );
    assert!(
        excerpt.contains("[REDACTED]"),
        "the sensitive same-map value must export the placeholder: {excerpt}"
    );
    assert!(
        !excerpt.contains("authorization"),
        "literal map key `authorization` must not be exported: {excerpt}"
    );
    assert!(
        !excerpt.contains("\"note\""),
        "literal map key `note` must not be exported: {excerpt}"
    );
    // Ordinal path segments distinguish entries without naming the keys.
    assert!(
        excerpt.contains("metadata.0") || excerpt.contains("metadata.1"),
        "map values must export under ordinal paths: {excerpt}"
    );
}

/// On H1/H2 the final-body hook receives an authoritative backend-visible
/// header map while `ctx.headers` can be a stale lightweight clone. Framing
/// must read `grpc-encoding` from the hook map so a compressed request is not
/// parsed as identity.
#[tokio::test(flavor = "current_thread")]
async fn grpc_final_hook_headers_are_authoritative_for_request_framing() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().unwrap();
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    // Stale context map: no grpc-encoding (would be treated as identity).
    ctx.headers.remove("grpc-encoding");
    let mut hook_headers = grpc_headers();
    hook_headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let req = gzip_grpc_frame(&hello_request_bytes("ops@example.com"));
    let resp = grpc_frame(&hello_response_bytes("clean"));

    plugin
        .on_final_request_body_with_context(&mut ctx, &hook_headers, &req)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &grpc_headers(), &resp)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        !request_body.is_empty(),
        "gzip framing from hook headers must produce a real excerpt: {}",
        records[0]
    );
    assert!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str)
            .is_none(),
        "hook-header gzip must not omit the request excerpt: {}",
        records[0]
    );
    assert!(
        !request_body.contains("ops@example.com"),
        "decoded gzip excerpt must still redact the email: {request_body}"
    );
    assert!(
        request_body.contains("[REDACTED:email"),
        "decoded gzip excerpt must export a redacted placeholder, not merely omit the secret: {request_body}"
    );
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "decoded gzip excerpt must report the enrolled method: {request_body}"
    );
}

/// Unsupported finalized `grpc-encoding` must omit with the exact framing
/// reason — a null body alone is not enough evidence of fail-closed behavior.
#[tokio::test(flavor = "current_thread")]
async fn grpc_final_hook_unsupported_encoding_omits_with_framing_reason() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .unwrap();
    plugin.start_background_tasks().unwrap();
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    // Stale context claims gzip; the authoritative hook map says snappy.
    ctx.headers
        .insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut hook_headers = grpc_headers();
    hook_headers.insert("grpc-encoding".to_string(), "snappy".to_string());
    let body = gzip_grpc_frame(&hello_request_bytes("secret@example.com"));

    plugin
        .on_final_request_body_with_context(&mut ctx, &hook_headers, &body)
        .await;
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &grpc_headers(),
            &grpc_frame(&hello_response_bytes("ok")),
        )
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        Some("grpc_framing_error"),
        "unsupported finalized encoding must omit with grpc_framing_error: {}",
        records[0]
    );
    let request_body = records[0]
        .get("request_body")
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        request_body.is_null(),
        "an omitted framing failure must export no request body: {request_body}"
    );
    assert!(
        !format!("{records:?}").contains("secret@example.com"),
        "unsupported encoding must not leak the secret into the record"
    );
}

/// Ancestor names, repeated-field elements, and JSON embedded in a protobuf
/// string all follow the HTTP JSON contract rather than a leaf-only check.
#[tokio::test(flavor = "current_thread")]
async fn grpc_name_redaction_covers_ancestors_repeats_and_embedded_json() {
    let arguments = r#"{"api_key":"embedded-secret-value","city":"Paris"}"#;
    let payload = AuditPayload {
        prompt: Some("summarize the ticket"),
        api_keys: vec!["repeated-secret-one", "repeated-secret-two"],
        display_name: Some("Ada Lovelace"),
        tool_arguments: Some(arguments),
        ..AuditPayload::default()
    };
    let excerpt = audit_grpc_request_excerpt(payload).await;

    // Repeated field: the label leaf is a numeric index, so the decision has
    // to come from the `api_keys` field name and cover every element.
    assert!(
        !excerpt.contains("repeated-secret-one"),
        "a `repeated string api_keys` element leaked: {excerpt}"
    );
    assert!(
        !excerpt.contains("repeated-secret-two"),
        "a `repeated string api_keys` element leaked: {excerpt}"
    );
    // Sensitive ancestor with a benign leaf.
    assert!(
        !excerpt.contains("Ada Lovelace"),
        "`credentials.display_name` leaked under a sensitive parent: {excerpt}"
    );
    // JSON encoded inside a protobuf string.
    assert!(
        !excerpt.contains("embedded-secret-value"),
        "JSON embedded in a protobuf string bypassed the policy: {excerpt}"
    );
    assert!(
        excerpt.contains("Paris"),
        "embedded-JSON redaction must not blank the whole value: {excerpt}"
    );
    assert!(
        excerpt.contains("summarize the ticket"),
        "a benign string field must still be captured: {excerpt}"
    );
}

/// A configured `text_fields` selector names a field, not one arbitrary
/// element of that field. Repeated strings must therefore retain every value
/// under distinct indexed paths; stopping after the first value silently loses
/// audit evidence while still presenting the excerpt as complete.
#[tokio::test(flavor = "current_thread")]
async fn grpc_text_fields_preserve_every_repeated_string_with_indexed_paths() {
    let dir = audit_descriptor_dir();
    let request = grpc_frame(&audit_payload_bytes(
        &dir,
        AuditPayload {
            api_keys: vec!["first-selected-secret", "second-selected-secret"],
            ..AuditPayload::default()
        },
    ));
    let response = grpc_frame(&audit_ack_bytes(&dir, "ok"));
    let mut overrides = audit_grpc_overrides(&dir);
    overrides["grpc"]["methods"]["/audit.Sink/Ingest"]["text_fields"] = json!(["api_keys"]);

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides),
        loopback_http_client(),
    )
    .expect("valid repeated text_fields config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/audit.Sink/Ingest");
    let headers = grpc_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "expected one audit record: {records:?}");
    let excerpt = records[0]["request_body"].as_str().unwrap_or_default();
    assert!(
        excerpt.contains("api_keys.0") && excerpt.contains("api_keys.1"),
        "every selected repeated value needs a collision-free indexed path: {excerpt}"
    );
    assert!(
        !excerpt.contains("first-selected-secret") && !excerpt.contains("second-selected-secret"),
        "selected sensitive repeated values must remain redacted: {excerpt}"
    );
}

/// The descriptor-tree ceiling is a contract for one buffered RPC body, not a
/// multiplier that resets for every legal frame. Otherwise a body below the
/// decoded-byte limit can drive `max_messages` independent 50k-node walks and
/// build correspondingly large temporary excerpt maps before the final string
/// is truncated.
#[tokio::test(flavor = "current_thread")]
async fn grpc_walk_ceiling_is_aggregate_across_all_frames() {
    let dir = audit_descriptor_dir();
    let payload = audit_payload_bytes(
        &dir,
        AuditPayload {
            api_keys: vec!["bounded"; 64],
            ..AuditPayload::default()
        },
    );
    let frame = grpc_frame(&payload);
    let mut request = Vec::with_capacity(frame.len() * HARD_MAX_GRPC_MAX_MESSAGES);
    for _ in 0..HARD_MAX_GRPC_MAX_MESSAGES {
        request.extend_from_slice(&frame);
    }
    let response = grpc_frame(&audit_ack_bytes(&dir, "ok"));
    let mut overrides = audit_grpc_overrides(&dir);
    overrides["grpc"]["max_messages"] = json!(HARD_MAX_GRPC_MAX_MESSAGES);

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides),
        loopback_http_client(),
    )
    .expect("valid aggregate-walk config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/audit.Sink/Ingest");
    let headers = grpc_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "expected one audit record: {records:?}");
    assert_eq!(
        records[0]["request_body_omitted_reason"].as_str(),
        Some("grpc_scan_limit"),
        "the body-wide node ceiling must omit rather than build a partial excerpt: {}",
        records[0]
    );
    assert!(
        records[0]["request_body"].is_null(),
        "a scan-limited body must not export a partial excerpt: {}",
        records[0]
    );
}

// ══════════════════════════════════════════════════════════════════════
// gRPC walk-budget accounting
// ══════════════════════════════════════════════════════════════════════
//
// Two more hand-encoded `FileDescriptorSet`s, built with the same wire-shape
// helpers as above:
//
// ```proto
// syntax = "proto3";
// package wide;
// message WideRequest { string f0 = 1; /* … */ string f39 = 40; }
// message NarrowAck { string status = 1; }
//
// package deep;
// message Deep0 { Deep1 next = 1; } /* … */ message Deep39 { string leaf = 1; }
// ```

/// Comfortably above the walk budget's 32-level depth ceiling, so a leaked
/// level per miss exhausts it before the last configured path is read.
const WIDE_REQUEST_FIELD_COUNT: usize = 40;

/// Deeper than the same ceiling, so the walk cannot clear the tree.
const DEEP_NEST_LEVELS: usize = 40;

fn wide_descriptor_set() -> Vec<u8> {
    let request_fields: Vec<Vec<u8>> = (0..WIDE_REQUEST_FIELD_COUNT)
        .map(|index| {
            pb3_field(
                &format!("f{index}"),
                index as u32 + 1,
                PB3_LABEL_OPTIONAL,
                PB3_TYPE_STRING,
            )
        })
        .collect();
    let request = pb3_message("WideRequest", &request_fields);
    let status = pb3_field("status", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let ack = pb3_message("NarrowAck", &[status]);

    let mut file = pb3_str_field(1, "wide.proto");
    file.extend(pb3_str_field(2, "wide"));
    for message in [request, ack] {
        file.extend(pb3_len_field(4, &message));
    }
    file.extend(pb3_str_field(12, "proto3"));
    pb3_len_field(1, &file)
}

fn deep_descriptor_set() -> Vec<u8> {
    let mut messages = Vec::with_capacity(DEEP_NEST_LEVELS);
    for level in 0..DEEP_NEST_LEVELS - 1 {
        let next = pb3_message_field(
            "next",
            1,
            PB3_LABEL_OPTIONAL,
            &format!(".deep.Deep{}", level + 1),
        );
        messages.push(pb3_message(&format!("Deep{level}"), &[next]));
    }
    let leaf = pb3_field("leaf", 1, PB3_LABEL_OPTIONAL, PB3_TYPE_STRING);
    let innermost = format!("Deep{}", DEEP_NEST_LEVELS - 1);
    messages.push(pb3_message(&innermost, &[leaf]));

    let mut file = pb3_str_field(1, "deep.proto");
    file.extend(pb3_str_field(2, "deep"));
    for message in &messages {
        file.extend(pb3_len_field(4, message));
    }
    file.extend(pb3_str_field(12, "proto3"));
    pb3_len_field(1, &file)
}

fn write_descriptor(name: &str, bytes: Vec<u8>) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).expect("write pb set");
    let path = path.to_string_lossy().to_string();
    (dir, path)
}

fn wide_request_bytes(descriptor_path: &str, first_value: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(descriptor_path).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("wide.WideRequest").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("f0", Value::String(first_value.to_string()));
    msg.encode_to_vec()
}

fn narrow_ack_bytes(descriptor_path: &str, status: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(descriptor_path).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("wide.NarrowAck").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("status", Value::String(status.to_string()));
    msg.encode_to_vec()
}

fn deep_message_bytes(descriptor_path: &str, leaf: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(descriptor_path).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let innermost = pool
        .get_message_by_name(&format!("deep.Deep{}", DEEP_NEST_LEVELS - 1))
        .expect("innermost descriptor");
    let mut current = DynamicMessage::new(innermost);
    current.set_field_by_name("leaf", Value::String(leaf.to_string()));
    for level in (0..DEEP_NEST_LEVELS - 1).rev() {
        let descriptor = pool
            .get_message_by_name(&format!("deep.Deep{level}"))
            .expect("nested descriptor");
        let mut outer = DynamicMessage::new(descriptor);
        outer.set_field_by_name("next", Value::Message(current));
        current = outer;
    }
    current.encode_to_vec()
}

/// A `text_fields` path only has to resolve against ONE of the method's roots,
/// so configuring request-only paths is legitimate. Each of those is an
/// ordinary miss while the RESPONSE is shaped; if a miss leaked a level of the
/// frame's shared walk budget, the later `status` path would be silently
/// dropped and the excerpt would export a partial `fields` object with no
/// omission reason at all.
#[tokio::test(flavor = "current_thread")]
async fn grpc_request_only_text_fields_do_not_exhaust_the_response_walk_budget() {
    let (_dir, descriptor_path) = write_descriptor("wide.bin", wide_descriptor_set());
    let mut text_fields: Vec<String> = (0..WIDE_REQUEST_FIELD_COUNT)
        .map(|index| format!("f{index}"))
        .collect();
    text_fields.push("status".to_string());

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "redaction": { "builtins": ["email"], "hash_redacted_values": false },
                "grpc": {
                    "descriptor_path": descriptor_path.as_str(),
                    "methods": {
                        "/wide.Sink/Ingest": {
                            "request_type": "wide.WideRequest",
                            "response_type": "wide.NarrowAck",
                            "text_fields": text_fields
                        }
                    }
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid wide grpc config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/wide.Sink/Ingest");
    let headers = grpc_headers();
    let request = grpc_frame(&wide_request_bytes(&descriptor_path, "summarize"));
    let response = grpc_frame(&narrow_ack_bytes(&descriptor_path, "walk-budget-intact"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    assert_eq!(
        records[0]
            .get("response_body_omitted_reason")
            .and_then(Value::as_str),
        None,
        "the response excerpt must not be omitted here: {}",
        records[0]
    );
    let response_body = records[0]
        .get("response_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        response_body.contains("walk-budget-intact"),
        "request-only text_fields must not leak walk depth and silently drop a \
         configured response field: {response_body}"
    );
}

/// Exhausting the node/depth ceiling is not a decode failure. Both fail closed,
/// but the compiled-in omission reason is the operator's only evidence of WHY,
/// so a scan-ceiling stop must say `grpc_scan_limit`.
#[tokio::test(flavor = "current_thread")]
async fn grpc_walk_ceiling_omits_with_the_scan_limit_reason() {
    let (_dir, descriptor_path) = write_descriptor("deep.bin", deep_descriptor_set());

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "redaction": { "builtins": ["email"], "hash_redacted_values": false },
                "grpc": {
                    "descriptor_path": descriptor_path.as_str(),
                    "methods": {
                        "/deep.Sink/Ingest": {
                            "request_type": "deep.Deep0",
                            "response_type": "deep.Deep0"
                        }
                    }
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid deep grpc config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = grpc_ctx("/deep.Sink/Ingest");
    let headers = grpc_headers();
    let nested = grpc_frame(&deep_message_bytes(&descriptor_path, "leaf value"));
    // An empty `Deep0` keeps the response side an ordinary shallow capture, so
    // only the request exercises the walk ceiling.
    let shallow = grpc_frame(&[]);
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &nested)
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &shallow)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "expected one audit record, got {records:?}"
    );
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        Some("grpc_scan_limit"),
        "a walk-ceiling stop is not a decode error: {}",
        records[0]
    );
    let request_body = records[0]
        .get("request_body")
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        request_body.is_null(),
        "an omitted excerpt must export no partial body: {request_body}"
    );
}

// ══════════════════════════════════════════════════════════════════════
// Binary-safe staging, short-circuit framing, deterministic map ordinals
// ══════════════════════════════════════════════════════════════════════

/// `test.HelloRequest` with an explicit `age`. A negative `int32` encodes as a
/// ten-byte varint of `0xFF` bytes, so the resulting frame is guaranteed NOT to
/// be valid UTF-8 — the shape ordinary native protobuf traffic takes and the
/// UTF-8-only `request_body` metadata view cannot represent.
fn hello_request_bytes_with_age(name: &str, age: i32) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value as ProtoValue};

    let bytes = std::fs::read(grpc_descriptor_path()).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("test.HelloRequest").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("name", ProtoValue::String(name.to_string()));
    msg.set_field_by_name("age", ProtoValue::I32(age));
    msg.encode_to_vec()
}

fn live_grpc_audit_plugin(endpoint: &str) -> AiTranscriptAudit {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid audit grpc config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin
}

/// The binary snapshot opt-in is what makes non-UTF-8 protobuf stageable before
/// `before_proxy` returns. It is instance-scoped, so an HTTP-only instance must
/// not pay for it.
#[tokio::test(flavor = "current_thread")]
async fn grpc_enrollment_opts_into_binary_request_body_bytes() {
    let grpc_plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid audit grpc config");
    assert!(
        grpc_plugin.needs_request_body_bytes(),
        "an enrolled gRPC instance must retain the binary request body: native \
         protobuf is routinely not valid UTF-8"
    );

    let http_only = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .expect("valid http-only audit config");
    assert!(
        !http_only.needs_request_body_bytes(),
        "an HTTP-only instance must not pay for a second body representation"
    );
}

/// Without binary-safe staging an enrolled protobuf request never becomes a
/// candidate in `before_proxy`, so a later `before_proxy` plugin that returns a
/// synthetic response or a rejection consumes the transaction unaudited.
#[tokio::test(flavor = "current_thread")]
async fn grpc_non_utf8_request_stages_and_captures_on_a_before_proxy_short_circuit() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = live_grpc_audit_plugin(&endpoint);

    let payload = hello_request_bytes_with_age("binary-safe-subject", -1);
    let request = grpc_frame(&payload);
    assert!(
        std::str::from_utf8(&request).is_err(),
        "the fixture must be non-UTF-8 for this test to mean anything"
    );

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    // Exactly what the proxy publishes for a non-UTF-8 body: no `request_body`
    // text view, only the retained binary snapshot.
    ctx.request_body_bytes = Some(Bytes::copy_from_slice(&request));
    assert!(!ctx.metadata.contains_key("request_body"));

    let mut proxy_headers = grpc_headers();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert!(
        ctx.metadata.contains_key("ai_transcript_audit.record_id"),
        "an enrolled binary gRPC request must stage before a later before_proxy \
         plugin can short-circuit it: {:?}",
        ctx.metadata
    );

    // A later `before_proxy` plugin terminates with a synthetic response: no
    // final request-body hook runs for this transaction.
    ctx.metadata.insert(
        "ferrum:synthetic_short_circuit".to_string(),
        "true".to_string(),
    );
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &grpc_headers(),
            &grpc_frame(&hello_response_bytes("short-circuit reply")),
        )
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "a short-circuited enrolled request must still be audited: {records:?}"
    );
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        None,
        "a binary request must not omit its excerpt: {}",
        records[0]
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "the excerpt must name the enrolled method: {request_body}"
    );
    assert!(
        request_body.contains("binary-safe-subject"),
        "a non-UTF-8 protobuf request must still export its decoded excerpt: \
         {request_body}"
    );
}

/// On a `before_proxy` short-circuit there is no finalized hook header map, and
/// `ctx.headers` is a lightweight clone that can be missing the authoritative
/// `grpc-encoding`. Framing must come from the witness recorded while the
/// `before_proxy` map was live, or a compressed request omits as malformed.
#[tokio::test(flavor = "current_thread")]
async fn grpc_short_circuit_framing_uses_the_staged_witness_not_ctx_headers() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = live_grpc_audit_plugin(&endpoint);

    let request = gzip_grpc_frame(&hello_request_bytes("witness-framed-subject"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    // Stale context map: no `grpc-encoding` at all.
    ctx.headers.remove("grpc-encoding");
    ctx.request_body_bytes = Some(Bytes::copy_from_slice(&request));

    // Authoritative `before_proxy` map: the request IS gzip-framed.
    let mut proxy_headers = grpc_headers();
    proxy_headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;

    ctx.metadata.insert(
        "ferrum:synthetic_short_circuit".to_string(),
        "true".to_string(),
    );
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &grpc_headers(),
            &grpc_frame(&hello_response_bytes("clean")),
        )
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "expected one audit record: {records:?}");
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        None,
        "the staged framing witness must decode the gzip request: {}",
        records[0]
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        request_body.contains("witness-framed-subject"),
        "the inflated excerpt must carry the decoded field: {request_body}"
    );
}

/// The witness is a short-circuit fallback only. On ordinary dispatch the final
/// request-body hook's own header parameter stays authoritative, so a late
/// `grpc-encoding` rewrite after `before_proxy` is honored rather than being
/// overridden by the earlier witness.
#[tokio::test(flavor = "current_thread")]
async fn grpc_final_hook_headers_outrank_the_staged_framing_witness() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = live_grpc_audit_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    // `before_proxy` sees identity framing over the pre-transform body.
    let identity = grpc_frame(&hello_request_bytes("pre-transform"));
    ctx.request_body_bytes = Some(Bytes::copy_from_slice(&identity));
    let mut proxy_headers = grpc_headers();
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;

    // A request transform then compresses the backend-visible body and rewrites
    // `grpc-encoding` on the finalized map.
    let mut hook_headers = grpc_headers();
    hook_headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let final_body = gzip_grpc_frame(&hello_request_bytes("backend-visible-subject"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &hook_headers, &final_body)
        .await;
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &grpc_headers(),
            &grpc_frame(&hello_response_bytes("clean")),
        )
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "expected one audit record: {records:?}");
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        None,
        "the hook's own header map must decode the rewritten framing: {}",
        records[0]
    );
    let request_body = records[0]
        .get("request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        request_body.contains("backend-visible-subject"),
        "the backend-visible body must be the captured one: {request_body}"
    );
}

/// Protobuf map entries live in a `HashMap`, so ordinal labels assigned from
/// iteration order would name different entries run to run — and, under a
/// bounded excerpt, change which entries survive truncation. Ordinals must come
/// from a deterministic canonical key order while the keys themselves stay out
/// of the transcript.
#[tokio::test(flavor = "current_thread")]
async fn grpc_map_ordinals_are_deterministic_and_key_ordered() {
    // Deliberately inserted out of order.
    let payload = || AuditPayload {
        prompt: Some("map ordering"),
        metadata: vec![
            ("k_charlie", "map-value-charlie"),
            ("k_alpha", "map-value-alpha"),
            ("k_delta", "map-value-delta"),
            ("k_bravo", "map-value-bravo"),
        ],
        ..AuditPayload::default()
    };

    let first = audit_grpc_request_excerpt(payload()).await;
    let second = audit_grpc_request_excerpt(payload()).await;
    assert_eq!(
        first, second,
        "identical input must produce an identical excerpt"
    );

    for (ordinal, expected) in [
        (0, "map-value-alpha"),
        (1, "map-value-bravo"),
        (2, "map-value-charlie"),
        (3, "map-value-delta"),
    ] {
        let label = format!("\"metadata.{ordinal}\":\"{expected}\"");
        assert!(
            first.contains(&label),
            "map ordinals must follow canonical key order, missing {label}: {first}"
        );
    }
    for key in ["k_alpha", "k_bravo", "k_charlie", "k_delta"] {
        assert!(
            !first.contains(key),
            "literal map key {key} must never be exported: {first}"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════
// Native gRPC terminal status drives `always_capture_on_error`
// ══════════════════════════════════════════════════════════════════════

/// `grpc_audit_overrides` with the caller's `sampling` block merged over it.
fn grpc_audit_overrides_with_sampling(sampling: Value) -> Value {
    let mut overrides = grpc_audit_overrides();
    overrides["sampling"] = sampling;
    overrides
}

/// A live gRPC-enrolled instance whose only route to a record is the error
/// override: at `rate: 0` the sampling roll always loses.
fn grpc_error_override_plugin(endpoint: &str) -> AiTranscriptAudit {
    let sampling = json!({ "rate": 0.0, "always_capture_on_error": true });
    let overrides = grpc_audit_overrides_with_sampling(sampling);
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(endpoint, overrides),
        loopback_http_client(),
    )
    .expect("valid grpc audit config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin
}

/// Stand in for the proxy core, which normalizes the final client-visible gRPC
/// status — from the terminal TRAILERS frame or a Trailers-Only header block —
/// into `metadata["grpc_status"]` before the committed and stream-termination
/// hooks run.
fn set_final_grpc_status(ctx: &mut RequestContext, status: u32) {
    let status = status.to_string();
    ctx.metadata.insert("grpc_status".to_string(), status);
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_failure_under_http_200_overrides_a_lost_sampling_roll() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = grpc_error_override_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    let request = grpc_frame(&hello_request_bytes("ada"));
    let response = grpc_frame(&hello_response_bytes("upstream failed"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    // The RPC fails the way native gRPC normally does: the transport status
    // stays 200 and only the terminal `grpc-status` reports the failure.
    set_final_grpc_status(&mut ctx, 13);
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "a failed RPC must be retained by always_capture_on_error, got {records:?}"
    );
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["status_code"], 200);
    assert_eq!(records[0]["grpc_status"], 13);
    assert_eq!(records[0]["sampled"], false);
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_ok_status_stays_subject_to_ordinary_sampling() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = grpc_error_override_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    let request = grpc_frame(&hello_request_bytes("ada"));
    let response = grpc_frame(&hello_response_bytes("hello ada"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    set_final_grpc_status(&mut ctx, 0);
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    assert_eq!(audit_meta(&ctx, SINK_KEY).as_deref(), Some("skipped"));
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(
        requests.is_empty(),
        "grpc-status 0 is a success and must not fire the error override"
    );
}

/// Issue #5784: a pass-through gRPC-Web status the client received but the
/// gateway could not read (a compressed trailer frame) is neither a failure
/// nor missing. It must not be read as `UNKNOWN` and fire the error override.
#[tokio::test(flavor = "current_thread")]
async fn grpc_unreadable_status_does_not_fire_the_error_override() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = grpc_error_override_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    let request = grpc_frame(&hello_request_bytes("ada"));
    let response = grpc_frame(&hello_response_bytes("hello ada"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &request)
        .await;
    // What the proxy core records for such a body: no `grpc_status`, and the
    // reason it could not be read.
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    ctx.metadata.insert(
        "grpc_status_unreadable".to_string(),
        "compressed_trailer_frame".to_string(),
    );
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &response)
        .await;

    assert_eq!(audit_meta(&ctx, SINK_KEY).as_deref(), Some("skipped"));
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(
        requests.is_empty(),
        "an unreadable status is not a failed RPC and must not fire the error override"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_trailers_only_error_is_retained_from_the_initial_headers() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = grpc_error_override_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let request = grpc_frame(&hello_request_bytes("ada"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &grpc_headers(), &request)
        .await;
    // Trailers-Only: no DATA frame at all, and the terminal status rides in the
    // initial HEADERS block this hook is handed. `request_protocol` is what the
    // proxy core stamps for every native gRPC request.
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    let mut headers = grpc_headers();
    headers.insert("grpc-status".to_string(), "5".to_string());
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, b"")
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "a Trailers-Only error must be retained, got {records:?}"
    );
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["status_code"], 200);
    assert_eq!(records[0]["grpc_status"], 5);
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_failure_reaches_the_transaction_log_fallback() {
    // A streamed gRPC response never reaches a buffered response hook, so the
    // transaction-log fallback is the only emission point left. It reads the
    // same normalized terminal status the transaction summary reports.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = grpc_error_override_plugin(&endpoint);

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let request = grpc_frame(&hello_request_bytes("ada"));
    plugin
        .on_final_request_body_with_context(&mut ctx, &grpc_headers(), &request)
        .await;
    let mut metadata = ctx.metadata.clone();
    metadata.insert("grpc_status".to_string(), "14".to_string());
    let mut summary = create_test_transaction_summary();
    summary.metadata = metadata;
    // The transport status of a completed-but-failed RPC is still 200.
    summary.response_status_code = 200;
    plugin.log(&summary).await;

    let records = wait_for_records(&server).await;
    assert_eq!(
        records.len(),
        1,
        "the log fallback must retain a failed RPC, got {records:?}"
    );
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["grpc_status"], 14);
}

#[tokio::test]
async fn http_records_never_carry_a_grpc_status() {
    // The gRPC error override must not change HTTP behaviour: an ordinary HTTP
    // transaction has no gRPC application status to report.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let config = config_with_sink(&endpoint, json!({ "sampling": { "rate": 1.0 } }));
    let plugin = AiTranscriptAudit::new(&config, loopback_http_client()).unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = make_ctx();
    let headers = json_headers();
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
        .await;
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["capture_reason"], "sampled");
    let record = &records[0];
    assert!(
        record.get("grpc_status").is_none(),
        "an HTTP record must not carry a gRPC application status: {record:?}"
    );
}

fn assert_rendered_unknown_transcript_config(
    config: Value,
    path: &str,
    typo: &str,
    suggestion: &str,
) {
    let error = AiTranscriptAudit::new_shape_only(&config, loopback_http_client())
        .err()
        .expect("unknown keys must reject shape admission");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(
        rendered.contains(&format!("ai_transcript_audit: `{path}`:")),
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
fn rendered_unknown_transcript_sections_retain_fixed_context_without_supplied_data() {
    for (section, typo, suggestion) in [
        ("", "modde", "mode"),
        ("capture", "requestz", "request"),
        ("sampling", "ratez", "rate"),
        ("redaction", "builtinz", "builtins"),
        ("limits", "max_request_bytez", "max_request_bytes"),
        ("privacy", "path_modz", "path_mode"),
        ("sink", "endpoint_urz", "endpoint_url"),
        ("grpc", "methodz", "methods"),
    ] {
        for (key, payload) in [
            ("suppliedKey918273", json!("payloadValue918273")),
            ("918273", json!({"payloadKey918273": "payloadValue918273"})),
            (
                "'suppliedKey918273\"\\\n`suppliedTail918273`",
                json!([918273]),
            ),
        ] {
            let mut config = config_with_sink("https://audit.example.com/ingest", json!({}));
            let path = match section {
                "" => "config".to_string(),
                "grpc" => "grpc".to_string(),
                _ => format!("config.{section}"),
            };
            let object = if section.is_empty() {
                &mut config
            } else {
                if config.get(section).is_none() {
                    config[section] = json!({});
                }
                &mut config[section]
            };
            object[typo] = payload.clone();
            object[key] = payload;
            assert_rendered_unknown_transcript_config(config, &path, typo, suggestion);
        }
    }
}

#[test]
fn rendered_unknown_custom_pattern_retains_second_index_without_name_or_payload() {
    for name in [
        "suppliedPattern918273",
        "918273",
        "'suppliedPattern918273\"\\\n`suppliedTail918273`",
    ] {
        let payload = json!({"payloadKey918273": ["payloadValue918273", 918273]});
        let config = config_with_sink(
            "https://audit.example.com/ingest",
            json!({"redaction": {"custom_patterns": [
                {"name": "valid-preceding-pattern", "regex": "prior"},
                {"name": name, "regxe": payload, (name): payload}
            ]}}),
        );
        assert_rendered_unknown_transcript_config(
            config,
            "config.redaction.custom_patterns[1]",
            "regxe",
            "regex",
        );
    }
}

#[test]
fn rendered_unknown_grpc_method_config_retains_parent_without_supplied_method_or_keys() {
    // Method names are validated before the shared unknown-key helper. Keep
    // this key syntactically valid so every hostile leaf reaches that helper.
    for key in [
        "suppliedKey918273",
        "918273",
        "'suppliedKey918273\"\\\n`suppliedTail918273`",
    ] {
        let payload = json!({"payloadKey918273": ["payloadValue918273", 918273]});
        let config = config_with_sink(
            "https://audit.example.com/ingest",
            json!({"grpc": {
                "descriptor_path": "/suppliedDescriptor918273.pb",
                "methods": {"/supplied.Service918273/Call918273": {
                    "request_typz": payload,
                    (key): payload
                }}
            }}),
        );
        assert_rendered_unknown_transcript_config(
            config,
            "grpc.methods",
            "request_typz",
            "request_type",
        );
    }
}

#[test]
fn rendered_invalid_grpc_method_keys_preserve_the_earlier_typed_rejection() {
    for method in [
        "/918273/918273",
        "/supplied.Service/'suppliedMethod918273\"\\\n`suppliedTail918273`",
    ] {
        let config = config_with_sink(
            "https://audit.example.com/ingest",
            json!({"grpc": {
                "descriptor_path": "/suppliedDescriptor918273.pb",
                "methods": {(method): {"request_type": "supplied.Request918273"}}
            }}),
        );
        let error = AiTranscriptAudit::new_shape_only(&config, loopback_http_client())
            .err()
            .expect("invalid method keys must reject before method-config parsing");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains("ai_transcript_audit:"), "{rendered}");
        assert!(
            rendered.contains("`grpc.methods` key must be"),
            "{rendered}"
        );
        assert!(
            rendered.contains("`/package.Service/Method` path"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("unknown configuration key"),
            "{rendered}"
        );
        assert!(!rendered.contains("918273"), "{rendered}");
    }
}

#[test]
fn transcript_config_header_diagnostics_withhold_keys_and_secret_references() {
    use ferrum_edge::startup::render_startup_error;

    for headers in [
        json!({"'unregistered_header_secret": "bad\nvalue"}),
        json!({"'unregistered_header_secret": 918273}),
        json!({"'unregistered_header_secret\n": "value"}),
        json!({"authorization": "${'unregistered_reference_secret}"}),
        json!({"authorization": "${secret:'unregistered_reference_secret}"}),
        json!({"authorization": "${secret:'unregistered_reference_secret"}),
    ] {
        let config = json!({"sink": {
            "endpoint_url": "https://audit.example.com/ingest",
            "custom_headers": headers
        }});
        let error = validate_plugin_config("ai_transcript_audit", &config).unwrap_err();
        let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains("`sink.custom_headers`"), "{rendered}");
        assert!(
            !rendered.contains("unregistered_header_secret"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("unregistered_reference_secret"),
            "{rendered}"
        );
        assert!(!rendered.contains("918273"), "{rendered}");
    }
}

#[test]
fn transcript_config_limit_diagnostics_withhold_supplied_and_derived_sizes() {
    use ferrum_edge::startup::render_startup_error;

    for (limits, field, secrets) in [
        (
            json!({
                "max_request_bytes": 900001,
                "max_response_bytes": 900001,
                "max_stream_capture_bytes": 900001
            }),
            "`limits.max_request_bytes`",
            vec!["900001", "2700003"],
        ),
        (
            json!({"max_entry_bytes": 91827}),
            "`limits.max_entry_bytes`",
            vec!["91827"],
        ),
        (
            json!({"buffer_max_bytes": 91827}),
            "`limits.buffer_max_bytes`",
            vec!["91827"],
        ),
    ] {
        let error =
            validate_plugin_config("ai_transcript_audit", &json!({"limits": limits})).unwrap_err();
        let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains("must be"), "{rendered}");
        for secret in secrets {
            assert!(!rendered.contains(secret), "{rendered}");
        }
    }
}

// ---------------------------------------------------------------------------
// MCP tool calls (issue #5908)
// ---------------------------------------------------------------------------

fn mcp_call_value(id: Value, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

/// A client `POST /mcp` from the test consumer, with its JSON-RPC body
/// prebuffered the way the proxy stages it before `before_proxy`.
fn mcp_ctx(request: &Value) -> RequestContext {
    let mut ctx = make_ctx();
    ctx.path = "/mcp".to_string();
    ctx.identified_consumer = Some(Arc::new(super::plugin_utils::create_test_consumer()));
    ctx.metadata
        .insert("request_body".to_string(), request.to_string());
    ctx
}

/// Drive one MCP exchange through the audit hooks: staging over the client
/// body, the final hook over `final_body` (what the backend receives), and the
/// buffered final client-visible response.
async fn mcp_roundtrip(
    overrides: Value,
    ctx: &mut RequestContext,
    final_body: &[u8],
    response: &Value,
) -> Vec<Value> {
    let response = serde_json::to_vec(response).expect("serialize response");
    mcp_roundtrip_raw(overrides, ctx, final_body, &response, &json_headers()).await
}

/// [`mcp_roundtrip`] with the client-visible response given as raw bytes and
/// headers, for event-stream framings.
async fn mcp_roundtrip_raw(
    overrides: Value,
    ctx: &mut RequestContext,
    final_body: &[u8],
    response: &[u8],
    response_headers: &HashMap<String, String>,
) -> Vec<Value> {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a tools/call is an audit candidate"
    );
    plugin
        .on_final_request_body_with_context(ctx, &headers, final_body)
        .await;
    plugin
        .capture_final_response_body(ctx, 200, response_headers, response)
        .await;
    wait_for_records(&server).await
}

#[tokio::test]
async fn mcp_bridged_tool_call_record_names_consumer_tool_and_outcome() {
    let request = mcp_call_value(json!(7), "pets.getPet", json!({"petId": "7"}));
    let mut ctx = mcp_ctx(&request);
    // Decisions the gateway and the tool governor publish for the call.
    for (key, value) in [
        ("mcp.mode", "aggregate_router"),
        ("mcp.policy_decision", "allow"),
        ("mcp.bridge.operation", "GET /pets/{petId}"),
        ("mcp.bridge.upstream_status", "200"),
        ("mcp.arguments", r#"{"petId":"7"}"#),
        ("mcp.session.downstream", "session-hash"),
        ("ai_tool_governor.decision", "allow"),
    ] {
        ctx.metadata.insert(key.to_string(), value.to_string());
    }
    // An OpenAPI bridge call reaches the backend as a REST request: the
    // backend-visible body is neither an LLM request nor JSON-RPC.
    let rest_body = br#"{"unrelated":"rest body"}"#;
    let converted = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [{ "type": "text", "text": "{\"id\":\"7\"}" }],
            "structuredContent": { "id": "7" },
            "isError": false
        }
    });
    let records = mcp_roundtrip(json!({}), &mut ctx, rest_body, &converted).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["consumer_username"], "testuser");
    let mcp = &record["mcp"];
    assert_eq!(mcp["batch"], json!(false));
    let calls = mcp["calls"].as_array().expect("mcp.calls");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["tool"], "pets.getPet");
    let hash = calls[0]["arguments_hash"].as_str().expect("hash");
    assert_eq!(hash.len(), 64, "a keyed HMAC-SHA256 hex digest: {hash}");
    assert!(calls[0].get("arguments").is_none(), "arguments are opt-in");
    assert_eq!(calls[0]["result"], "result");
    assert_eq!(calls[0]["is_error"], json!(false));
    assert_eq!(mcp["gateway"]["mcp.policy_decision"], "allow");
    assert_eq!(mcp["gateway"]["mcp.bridge.upstream_status"], "200");
    assert_eq!(mcp["gateway"]["mcp.bridge.operation"], "GET /pets/{petId}");
    assert!(mcp["gateway"].get("mcp.arguments").is_none(), "{mcp}");
    assert!(mcp["gateway"].get("mcp.session.downstream").is_none());
    assert_eq!(record["guardrails"]["ai_tool_governor.decision"], "allow");
    // The REST body is what the backend received, so it drives the request
    // hash, but it never names a model or a tool.
    assert!(record.get("model").is_none(), "{record}");
    assert!(record.get("request_hash").is_some());
}

#[tokio::test]
async fn mcp_audit_recognizes_lowercase_post_and_scan_limited_bridged_calls() {
    let request = mcp_call_value(json!(71), "pets.getPet", json!({"petId": "7"}));
    let mut ctx = mcp_ctx(&request);
    ctx.method = "post".to_string();
    let records = mcp_roundtrip(
        json!({}),
        &mut ctx,
        br#"{"id":"7"}"#,
        &json!({"jsonrpc": "2.0", "id": 71, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(records.len(), 1, "lowercase POST remains auditable");
    assert_eq!(records[0]["mcp"]["calls"][0]["tool"], "pets.getPet");

    let padded = format!(
        r#"{{"jsonrpc":"2.0","id":72,"method":"tools/call","params":{{"name":"pets.getPet","arguments":{{"padding":"{}"}}}}}}"#,
        "x".repeat(1_100_000)
    );
    let mut ctx = mcp_ctx(&json!({}));
    ctx.metadata.insert("request_body".to_string(), padded);
    let records = mcp_roundtrip(
        json!({}),
        &mut ctx,
        br#"{"id":"7"}"#,
        &json!({"jsonrpc": "2.0", "id": 72, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(records.len(), 1, "scan-limited bridge remains auditable");
    assert!(records[0]["mcp"].is_object(), "{records:#?}");
    assert_eq!(records[0]["mcp"]["calls"][0]["tool"], "pets.getPet");
}

/// The shallowest one-member `tools/call` batch whose member serde_json parses
/// on its own while the batch exceeds the whole-document recursion limit:
/// `mcp_gateway` admits and executes it member by member.
fn mcp_batch_past_whole_document_recursion_limit() -> String {
    for depth in 1..=256 {
        let member = format!(
            r#"{{"jsonrpc":"2.0","id":74,"method":"tools/call","params":{{"name":"pets.getPet","arguments":{}"alice@example.com"{}}}}}"#,
            r#"{"k":"#.repeat(depth),
            "}".repeat(depth)
        );
        let batch = format!("[{member}]");
        if serde_json::from_str::<Value>(&member).is_ok()
            && serde_json::from_str::<Value>(&batch).is_err()
        {
            return batch;
        }
    }
    panic!("serde_json exposed no standalone-member/batch recursion boundary");
}

#[tokio::test]
async fn mcp_audit_records_tool_calls_the_whole_document_parse_refuses() {
    // GHSA-f2jp-59r9-fp64 sibling: a batch past the whole-document nesting
    // limit has no `Value`, but the gateway still executes its member, so the
    // bounded byte recognizer must keep it an MCP audit candidate, and the
    // member's arguments (which parse on their own) are still keyed.
    let batch = mcp_batch_past_whole_document_recursion_limit();
    let response = json!([{"jsonrpc": "2.0", "id": 74, "result": {"isError": false}}]);
    for capture_arguments in [false, true] {
        let mut ctx = mcp_ctx(&json!({}));
        ctx.metadata
            .insert("request_body".to_string(), batch.clone());
        let overrides = json!({ "capture": { "mcp_arguments": capture_arguments } });
        let records = mcp_roundtrip(overrides, &mut ctx, batch.as_bytes(), &response).await;
        assert_eq!(records.len(), 1, "the deep batch must be audited");
        let mcp = &records[0]["mcp"];
        assert!(mcp.is_object(), "{records:#?}");
        assert_eq!(mcp["batch"], json!(true), "{mcp}");
        let call = &mcp["calls"][0];
        assert_eq!(call["tool"], "pets.getPet", "{mcp}");
        assert_eq!(
            call["arguments_hash"].as_str().map(str::len),
            Some(64),
            "the member's arguments are keyed like a parsed call's: {call}"
        );
        if capture_arguments {
            let excerpt = call["arguments"].as_str().expect("arguments excerpt");
            assert!(excerpt.contains(r#""k""#), "{excerpt}");
            assert!(!excerpt.contains("alice@example.com"), "{excerpt}");
        } else {
            assert!(call.get("arguments").is_none(), "arguments are opt-in");
        }
    }
}

/// A call that only a server without regard to letter case executes is recorded
/// as an MCP exchange whose calls could not be read.
#[tokio::test]
async fn mcp_audit_records_calls_with_member_names_in_another_letter_case() {
    let call = json!({
        "jsonrpc": "2.0",
        "id": 76,
        "Method": "tools/call",
        "params": {"name": "crm.lookup", "arguments": {"e": "alice@example.com"}}
    });
    let mut ctx = mcp_ctx(&call);
    let records = mcp_roundtrip(
        json!({}),
        &mut ctx,
        call.to_string().as_bytes(),
        &json!({"jsonrpc": "2.0", "id": 76, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(records.len(), 1, "{records:#?}");
    let mcp = &records[0]["mcp"];
    assert_eq!(mcp["batch"], json!(false), "{records:#?}");
    assert_eq!(mcp["calls"], json!([]), "{mcp}");
    assert!(
        !records[0].to_string().contains("alice@example.com"),
        "{records:#?}"
    );
}

#[tokio::test]
async fn mcp_audit_keeps_lenient_parser_tool_calls_as_candidates() {
    // serde and the strict recognizer refuse `NaN`, but a lenient upstream
    // parser (Python's `json`) executes this call, so it is audited as an MCP
    // candidate whose calls could not be read.
    let nan_call = concat!(
        r#"{"jsonrpc":"2.0","id":75,"method":"tools/call","params":{"name":"crm.lookup","#,
        r#""arguments":{"e":"alice@example.com","n":NaN}}}"#
    );
    // A UTF-8 byte-order mark: strict JSON refuses it, lenient decoders strip
    // it — and so does the audit, which therefore reads the call itself.
    let bom_call = format!(
        "\u{feff}{}",
        mcp_call_value(json!(75), "crm.lookup", json!({"e": "alice@example.com"}))
    );
    for (body, calls_read) in [(nan_call, false), (bom_call.as_str(), true)] {
        let mut ctx = mcp_ctx(&json!({}));
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let records = mcp_roundtrip(
            json!({}),
            &mut ctx,
            body.as_bytes(),
            &json!({"jsonrpc": "2.0", "id": 75, "result": {"isError": false}}),
        )
        .await;
        assert_eq!(records.len(), 1, "the lenient-parser call must be audited");
        let mcp = &records[0]["mcp"];
        assert!(mcp.is_object(), "{records:#?}");
        assert_eq!(mcp["batch"], json!(false), "{mcp}");
        if calls_read {
            assert_eq!(mcp["calls"][0]["tool"], "crm.lookup", "{mcp}");
        } else {
            assert_eq!(mcp["calls"], json!([]), "{mcp}");
        }
        assert!(
            !records[0].to_string().contains("alice@example.com"),
            "{records:#?}"
        );
    }

    // Malformed JSON that names no call and carries no escape stays out of
    // MCP scope. The plugin records that decision as an explicit `"false"`
    // candidate marker (shared with co-located instances), so check the value.
    // The plugin is started like the positive cases above, so the decline is
    // the classification and not an idle plugin.
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("http://127.0.0.1:1/ingest", json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let malformed = r#"{"jsonrpc":"2.0","id":76,"method":"tools/list","params":{"n":NaN}}"#;
    let mut ctx = mcp_ctx(&json!({}));
    ctx.metadata
        .insert("request_body".to_string(), malformed.to_string());
    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "a malformed body that cannot name tools/call is not an MCP candidate"
    );
}

#[tokio::test]
async fn mcp_audit_stages_content_type_less_bom_prefixed_tool_calls() {
    // Without a Content-Type only bodies the lenient prefilter does not flag
    // are skipped; a BOM-prefixed call is flagged, so it is still audited, and
    // the BOM is stripped before parsing, so the call itself is read.
    let body = format!(
        "\u{feff}{}",
        mcp_call_value(json!(77), "crm.lookup", json!({"q": "x"}))
    );
    let mut ctx = mcp_ctx(&json!({}));
    ctx.headers.remove("content-type");
    ctx.metadata
        .insert("request_body".to_string(), body.clone());
    let records = mcp_roundtrip(
        json!({}),
        &mut ctx,
        body.as_bytes(),
        &json!({"jsonrpc": "2.0", "id": 77, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(records.len(), 1, "{records:#?}");
    assert_eq!(
        records[0]["mcp"]["calls"][0]["tool"], "crm.lookup",
        "{records:#?}"
    );
}

#[tokio::test]
async fn mcp_audit_defaults_content_type_less_tool_calls_to_all_paths() {
    let request = mcp_call_value(json!(73), "pets.getPet", json!({"petId": "7"}));
    let mut ctx = mcp_ctx(&request);
    ctx.path = "/another-mcp-route".to_string();
    ctx.headers.remove("content-type");
    let records = mcp_roundtrip(
        json!({}),
        &mut ctx,
        br#"{"id":"7"}"#,
        &json!({"jsonrpc": "2.0", "id": 73, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(
        records.len(),
        1,
        "default scope audits Content-Type-less calls"
    );
    assert_eq!(records[0]["mcp"]["calls"][0]["tool"], "pets.getPet");

    let plugin = AiTranscriptAudit::new(
        &config_with_sink("http://127.0.0.1:1/ingest", json!({})),
        loopback_http_client(),
    )
    .expect("valid default MCP scope");
    let ordinary_body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "ordinary LLM prompt"}]
    });
    let mut ordinary = mcp_ctx(&ordinary_body);
    ordinary.headers.remove("content-type");
    let mut headers = ordinary.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ordinary, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        !ordinary
            .metadata
            .contains_key("ai_transcript_audit.candidate"),
        "a Content-Type-less body that cannot spell tools/call is skipped by the byte pre-scan"
    );
}

#[tokio::test]
async fn mcp_audit_final_fallback_skips_large_content_type_less_uploads() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let mut ctx = mcp_ctx(&json!({}));
    ctx.headers.remove("content-type");
    let mut headers = ctx.headers.clone();
    headers.remove("content-type");
    let body = vec![0xff; 1024 * 1024 + 1];
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false"),
        "a large Content-Type-less binary upload is not staged as an AI request"
    );
}

#[test]
fn mcp_audit_content_type_less_buffering_is_scoped_to_configured_path() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "http://127.0.0.1:1/ingest",
            json!({"capture": {"mcp_endpoint_path": "/mcp"}}),
        ),
        loopback_http_client(),
    )
    .expect("valid MCP endpoint path");
    let mut ctx = mcp_ctx(&mcp_call_value(json!(1), "pets.getPet", json!({})));
    ctx.headers.remove("content-type");
    assert!(plugin.should_buffer_request_body(&ctx));
    ctx.path = "/unrelated".to_string();
    assert!(!plugin.should_buffer_request_body(&ctx));
}

#[tokio::test]
async fn mcp_batch_record_describes_every_call_and_matches_outcomes_by_id() {
    let request = json!([
        mcp_call_value(json!(1), "search.web", json!({"q": "weather"})),
        {"jsonrpc": "2.0", "id": "list", "method": "tools/list"},
        mcp_call_value(json!(3), "files.read", json!({"path": "/tmp/a"})),
        mcp_call_value(json!(4), "files.write", json!({}))
    ]);
    let mut ctx = mcp_ctx(&request);
    let body = request.to_string();
    let response = json!([
        {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": true}},
        {"jsonrpc": "2.0", "id": "list", "result": {"tools": []}},
        {"jsonrpc": "2.0", "id": 3, "error": {"code": -32009, "message": "singleton only"}}
    ]);
    let records = mcp_roundtrip(json!({}), &mut ctx, body.as_bytes(), &response).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let mcp = &records[0]["mcp"];
    assert_eq!(mcp["batch"], json!(true));
    let calls = mcp["calls"].as_array().expect("mcp.calls");
    let tools: Vec<&str> = calls
        .iter()
        .filter_map(|call| call["tool"].as_str())
        .collect();
    assert_eq!(tools, vec!["search.web", "files.read", "files.write"]);
    assert_eq!(calls[0]["result"], "result");
    assert_eq!(calls[0]["is_error"], json!(true));
    assert_eq!(calls[1]["result"], "error");
    assert_eq!(calls[1]["error_code"], json!(-32009));
    assert_eq!(calls[2]["result"], "no_response");
    let hashes: std::collections::BTreeSet<&str> = calls
        .iter()
        .filter_map(|call| call["arguments_hash"].as_str())
        .collect();
    assert_eq!(hashes.len(), 3, "each call's arguments hash separately");
}

#[tokio::test]
async fn mcp_batch_outcomes_canonicalize_raw_numeric_and_escaped_string_ids() {
    let body = format!(
        r##"[
            {{
                "jsonrpc":"2.0",
                "id":1e3,
                "method":"tools/call",
                "params":{{"name":"search.web","arguments":{{"padding":"{padding}"}}}}
            }},
            {{
                "jsonrpc":"2.0",
                "id":"a\u0062",
                "method":"tools/call",
                "params":{{"name":"files.read","arguments":{{}}}}
            }}
        ]"##,
        padding = "x".repeat(5_000),
    );
    let mut ctx = mcp_ctx(&json!({}));
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    let response = json!([
        {"jsonrpc": "2.0", "id": 1000.0, "error": {"code": -32009, "message": "denied"}},
        {"jsonrpc": "2.0", "id": "ab", "result": {"isError": false}}
    ]);
    let records = mcp_roundtrip(
        json!({"limits": {"max_redaction_scan_bytes": 4096}}),
        &mut ctx,
        body.as_bytes(),
        &response,
    )
    .await;
    assert_eq!(records.len(), 1, "{records:?}");
    let calls = records[0]["mcp"]["calls"].as_array().expect("mcp.calls");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["result"], "error", "exponent id matches its value");
    assert_eq!(calls[0]["error_code"], json!(-32009));
    assert_eq!(
        calls[1]["result"], "result",
        "escaped string id matches its value"
    );
}

#[tokio::test]
async fn mcp_arguments_excerpt_is_opt_in_and_redacted() {
    let arguments = json!({"to": "alice@example.com", "subject": "hello"});
    let request = mcp_call_value(json!(9), "mail.send", arguments);
    let mut ctx = mcp_ctx(&request);
    let body = request.to_string();
    let response = json!({"jsonrpc": "2.0", "id": 9, "result": {"content": []}});
    let overrides = json!({ "capture": { "mcp_arguments": true } });
    let records = mcp_roundtrip(overrides, &mut ctx, body.as_bytes(), &response).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let call = &records[0]["mcp"]["calls"][0];
    let excerpt = call["arguments"].as_str().expect("arguments excerpt");
    assert!(!excerpt.contains("alice@example.com"), "{excerpt}");
    assert!(excerpt.contains("REDACTED"), "{excerpt}");
    assert!(excerpt.contains("hello"), "{excerpt}");
    // A result without `isError` is a success.
    assert_eq!(call["is_error"], json!(false));
}

#[tokio::test]
async fn mcp_hash_only_record_keeps_hashes_and_outcome_without_names() {
    let request = mcp_call_value(json!(10), "crm.lookup", json!({"id": 1}));
    let mut ctx = mcp_ctx(&request);
    ctx.metadata
        .insert("mcp.policy_decision".to_string(), "allow".to_string());
    let body = request.to_string();
    let response = json!({"jsonrpc": "2.0", "id": 10, "error": {"code": -32015, "message": "x"}});
    let overrides = json!({ "mode": "hash_only" });
    let records = mcp_roundtrip(overrides, &mut ctx, body.as_bytes(), &response).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let mcp = &records[0]["mcp"];
    let call = &mcp["calls"][0];
    assert!(call.get("tool").is_none(), "{call}");
    assert_eq!(call["arguments_hash"].as_str().map(str::len), Some(64));
    assert_eq!(call["result"], "error");
    assert_eq!(call["error_code"], json!(-32015));
    assert!(mcp.get("gateway").is_none(), "{mcp}");
}

#[tokio::test]
async fn a_jsonrpc_error_outcome_is_an_error_for_retention() {
    let request = mcp_call_value(json!(11), "pets.deletePet", json!({"petId": "7"}));
    let mut ctx = mcp_ctx(&request);
    let body = request.to_string();
    // A JSON-RPC refusal rides HTTP 200, so the transport status alone would
    // let a losing sampling roll drop it.
    let response = json!({"jsonrpc": "2.0", "id": 11, "error": {"code": -32001, "message": "x"}});
    let overrides = json!({ "sampling": { "rate": 0.0, "always_capture_on_error": true } });
    let records = mcp_roundtrip(overrides, &mut ctx, body.as_bytes(), &response).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["capture_reason"], "error");
    assert_eq!(records[0]["mcp"]["calls"][0]["error_code"], json!(-32001));
}

/// An MCP server may answer a `tools/call` with an event stream, framed with
/// any WHATWG line terminator and optionally BOM-prefixed. The outcome parser
/// must split it the way a client does (issue #7134): otherwise a JSON-RPC
/// error is missed and `always_capture_on_error` drops the failed call.
#[tokio::test]
async fn mcp_event_stream_outcomes_accept_cr_and_bom_framing() {
    // (label, leading BOM, line terminator)
    let framings = [
        ("CR", "", "\r"),
        ("CRLF", "", "\r\n"),
        ("BOM+LF", "\u{feff}", "\n"),
    ];
    for (label, bom, eol) in framings {
        let request = mcp_call_value(json!(21), "pets.deletePet", json!({"petId": "7"}));
        let mut ctx = mcp_ctx(&request);
        let body = request.to_string();
        // A progress notification precedes the answer, so the stream holds
        // two events and the call is matched by id.
        let stream = format!(
            "{bom}event: message{eol}\
             data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":1}}}}{eol}{eol}\
             event: message{eol}\
             data: {{\"jsonrpc\":\"2.0\",\"id\":21,\"error\":{{\"code\":-32001,\"message\":\"x\"}}}}{eol}{eol}"
        );
        let overrides = json!({ "sampling": { "rate": 0.0, "always_capture_on_error": true } });
        let records = mcp_roundtrip_raw(
            overrides,
            &mut ctx,
            body.as_bytes(),
            stream.as_bytes(),
            &content_type_headers("text/event-stream"),
        )
        .await;
        assert_eq!(records.len(), 1, "{label}: {records:?}");
        assert_eq!(records[0]["capture_reason"], "error", "{label}");
        let call = &records[0]["mcp"]["calls"][0];
        assert_eq!(call["result"], "error", "{label}: {call}");
        assert_eq!(call["error_code"], json!(-32001), "{label}: {call}");
    }
}

#[tokio::test]
async fn mcp_tool_calls_follow_the_mcp_gateway_media_types_and_can_be_disabled() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    let request = mcp_call_value(json!(12), "pets.getPet", json!({}));

    // `mcp_gateway` admits a POST without `Content-Type`.
    let mut ctx = mcp_ctx(&request);
    ctx.headers.remove("content-type");
    assert!(plugin.should_buffer_request_body(&ctx));
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );

    let disabled = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "capture": { "mcp_tool_calls": false } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let mut ctx = mcp_ctx(&request);
    let mut headers = json_headers();
    disabled.before_proxy(&mut ctx, &mut headers).await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "with capture.mcp_tool_calls off a tools/call is not an LLM request"
    );
}

#[test]
fn mcp_arguments_capture_requires_mcp_calls_and_a_body_mode() {
    for (overrides, expected) in [
        (
            json!({ "capture": { "mcp_arguments": true, "mcp_tool_calls": false } }),
            "requires `capture.mcp_tool_calls`",
        ),
        (
            json!({ "mode": "metadata_only", "capture": { "mcp_arguments": true } }),
            "requires mode `redacted_body` or `full_body`",
        ),
        (
            json!({ "mode": "hash_only", "capture": { "mcp_arguments": true } }),
            "requires mode `redacted_body` or `full_body`",
        ),
    ] {
        let config = config_with_sink("https://audit.example.com/x", overrides);
        let Err(error) = AiTranscriptAudit::new(&config, loopback_http_client()) else {
            panic!("{config} must be rejected");
        };
        assert!(error.contains(expected), "{error}");
    }
    let overrides = json!({
        "mode": "full_body",
        "allow_full_body": true,
        "capture": { "mcp_arguments": true }
    });
    let config = config_with_sink("https://audit.example.com/x", overrides);
    assert!(AiTranscriptAudit::new(&config, loopback_http_client()).is_ok());
}

// ---------------------------------------------------------------------------
// Production-launch review regressions
// ---------------------------------------------------------------------------

/// The secret every structural-redaction regression below tries to smuggle
/// out. It matches no built-in PII pattern, so only the sensitive-member-name
/// policy (which needs a structural parse) can remove it.
const GENERIC_SECRET: &str = "correct horse battery staple";

#[tokio::test]
async fn redacted_body_never_pattern_redacts_an_unparseable_mcp_document() {
    // ai_transcript_audit-SOL-1: a JSON-like body the whole-document parse
    // refuses used to fall back to regex-only redaction, which cannot see a
    // generic `password` value, so it was exported verbatim under
    // `mode: redacted_body`.
    let response = json!({"jsonrpc": "2.0", "id": 1, "result": {"isError": false}});

    // A UTF-8 BOM is stripped before the structural parse, so the document is
    // redacted by member name and still exported.
    let bom_call = format!(
        "\u{feff}{}",
        mcp_call_value(json!(1), "lookup", json!({ "password": GENERIC_SECRET }))
    );
    let mut ctx = mcp_ctx(&json!({}));
    ctx.metadata
        .insert("request_body".to_string(), bom_call.clone());
    let records = mcp_roundtrip(json!({}), &mut ctx, bom_call.as_bytes(), &response).await;
    assert_eq!(records.len(), 1, "{records:#?}");
    let excerpt = records[0]["request_body"]
        .as_str()
        .expect("a BOM-prefixed document is structurally redacted and exported");
    assert!(excerpt.contains("lookup"), "{excerpt}");
    assert!(
        !records[0].to_string().contains(GENERIC_SECRET),
        "{records:#?}"
    );

    // `NaN` (a lenient-parser document) and a batch past the whole-document
    // nesting limit cannot be parsed at all: the excerpt is withheld.
    let nan_call = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"lookup","arguments":{{"password":"{GENERIC_SECRET}","n":NaN}}}}}}"#
    );
    let deep_batch = mcp_batch_past_whole_document_recursion_limit().replacen(
        r#""id":74,"#,
        &format!(r#""id":74,"password":"{GENERIC_SECRET}","#),
        1,
    );
    assert!(deep_batch.contains(GENERIC_SECRET));
    assert!(serde_json::from_str::<Value>(&deep_batch).is_err());
    let deep_response = json!([{"jsonrpc": "2.0", "id": 74, "result": {"isError": false}}]);
    for (body, response) in [(nan_call, &response), (deep_batch, &deep_response)] {
        let mut ctx = mcp_ctx(&json!({}));
        ctx.metadata
            .insert("request_body".to_string(), body.clone());
        let records = mcp_roundtrip(json!({}), &mut ctx, body.as_bytes(), response).await;
        assert_eq!(records.len(), 1, "the call must still be audited");
        let record = &records[0];
        assert!(record.get("request_body").is_none(), "{record}");
        assert_eq!(
            record["request_body_omitted_reason"], "unparseable_document",
            "{record}"
        );
        assert_eq!(record["request_body_truncated"], true, "{record}");
        assert!(record["request_hash"].is_string(), "{record}");
        assert!(!record.to_string().contains(GENERIC_SECRET), "{record}");
    }
}

#[tokio::test]
async fn full_body_keeps_exporting_unparseable_documents_raw() {
    // The explicit raw-capture opt-in is unaffected by the withholding rule.
    let nan_call = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"lookup","arguments":{{"password":"{GENERIC_SECRET}","n":NaN}}}}}}"#
    );
    let mut ctx = mcp_ctx(&json!({}));
    ctx.metadata
        .insert("request_body".to_string(), nan_call.clone());
    let records = mcp_roundtrip(
        json!({ "mode": "full_body", "allow_full_body": true }),
        &mut ctx,
        nan_call.as_bytes(),
        &json!({"jsonrpc": "2.0", "id": 1, "result": {"isError": false}}),
    )
    .await;
    assert_eq!(records.len(), 1, "{records:#?}");
    let excerpt = records[0]["request_body"].as_str().expect("raw excerpt");
    assert!(excerpt.contains(GENERIC_SECRET), "{excerpt}");
    assert!(records[0].get("request_body_omitted_reason").is_none());
}

#[tokio::test]
async fn unparseable_json_responses_and_sse_frames_are_withheld_not_pattern_redacted() {
    // The response side shares the redactor: a JSON-typed buffered response
    // the parser refuses is withheld as a whole.
    let response = format!(r#"{{"choices":[],"client_secret":"{GENERIC_SECRET}","n":NaN}}"#);
    let records = capture_roundtrip(json!({}), response.as_bytes()).await;
    assert_eq!(records.len(), 1, "{records:#?}");
    let record = &records[0];
    assert!(record.get("response_body").is_none(), "{record}");
    assert_eq!(
        record["response_body_omitted_reason"], "unparseable_document",
        "{record}"
    );
    assert!(!record.to_string().contains(GENERIC_SECRET), "{record}");

    // An event stream keeps frame-by-frame redaction, but a JSON-shaped frame
    // the parser refuses is replaced instead of exported as pattern-redacted
    // text.
    let parseable = r#"{"type":"message_start","message":{"id":"msg_1"}}"#;
    let unparseable =
        format!(r#"{{"type":"content_block_delta","token":"{GENERIC_SECRET}","n":NaN}}"#);
    let capture = format!("data: {parseable}\n\ndata: {unparseable}\n\n");
    let excerpt = streamed_sse_excerpt(&[capture.as_bytes()]).await;
    assert!(!excerpt.contains(GENERIC_SECRET), "{excerpt}");
    assert!(excerpt.contains("message_start"), "{excerpt}");
    assert!(excerpt.contains("[UNPARSEABLE]"), "{excerpt}");
}

/// `ai_transcript_audit-SOL-2`: an audit-only native-gRPC proxy (no
/// `grpc_method_router`, so no `grpc_full_method`) whose listen-path stripping
/// or `backend_path` assembly changes the method must decide enrollment on the
/// backend-effective path the proxy binds, not on the client path.
#[tokio::test(flavor = "current_thread")]
async fn grpc_enrollment_uses_the_bound_backend_path_without_a_method_router() {
    let plain = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    assert!(
        !plain.requires_backend_path_resolution(),
        "an HTTP-only instance does not join the backend-path boundary"
    );

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    assert!(
        plugin.requires_backend_path_resolution(),
        "a grpc-enrolled instance must make the proxy bind the backend-effective path"
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // `listen_path: /audit`, `strip_listen_path: true`,
    // `backend_path: /test.Greeter`: the client sends `/audit/SayHello`, the
    // backend receives `/test.Greeter/SayHello`.
    let mut ctx = grpc_ctx("/audit/SayHello");
    let mut headers = grpc_headers();
    let req = grpc_frame(&hello_request_bytes("contact agent@example.com"));
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the client path is not enrolled"
    );
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/SayHello",
    );
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the bound backend-effective method is enrolled, so it must be captured"
    );
    let resp = grpc_frame(&hello_response_bytes("ok"));
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, &resp)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let request_body = records[0]["request_body"].as_str().unwrap_or_default();
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "the excerpt must name the backend-effective method: {request_body}"
    );

    // The inverse: an enrolled client path whose backend-effective method is
    // a different, unenrolled one is refuted, not captured as the wrong method.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers = grpc_headers();
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the provisional client-path method is enrolled"
    );
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/Other",
    );
    plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &req)
        .await;
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("false"),
        "the bound backend-effective method refutes the provisional enrollment"
    );
}

#[tokio::test]
async fn tool_governor_unkeyed_argument_digests_are_never_harvested() {
    // ai_transcript_audit-SOL-3: `ai_tool_governor.arguments_hashes` is a plain
    // SHA-256 of each call's raw arguments — an offline guessing oracle for a
    // small argument space. Other governor decision fields stay harvested.
    for mode in ["redacted_body", "metadata_only"] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(&endpoint, json!({ "mode": mode })),
            loopback_http_client(),
        )
        .unwrap();
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();

        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
            .await;
        let unkeyed_digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        ctx.metadata.insert(
            "ai_tool_governor.arguments_hashes".to_string(),
            unkeyed_digest.to_string(),
        );
        ctx.metadata
            .insert("ai_tool_governor.decision".to_string(), "allow".to_string());
        ctx.metadata.insert(
            "ai_tool_governor.tool_names".to_string(),
            "lookup".to_string(),
        );
        let mut summary = create_test_transaction_summary();
        summary.response_status_code = 200;
        summary.metadata = ctx.metadata.clone();
        plugin.log(&summary).await;

        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "{mode}: {records:?}");
        let record = &records[0];
        assert!(
            !record.to_string().contains(unkeyed_digest),
            "{mode}: the unkeyed argument digest must not be exported: {record}"
        );
        assert!(
            record["guardrails"]
                .get("ai_tool_governor.arguments_hashes")
                .is_none(),
            "{mode}: {record}"
        );
        assert_eq!(
            record["guardrails"]["ai_tool_governor.decision"], "allow",
            "{mode}: {record}"
        );
        assert_eq!(
            record["guardrails"]["ai_tool_governor.tool_names"], "lookup",
            "{mode}: {record}"
        );
    }
}

/// A sink that fails closed on delivery errors, pointed at `endpoint`.
fn fail_closed_sink(endpoint: &str) -> Value {
    json!({
        "type": "http",
        "endpoint_url": endpoint,
        "allow_insecure_loopback": true,
        "batch_size": 1,
        "flush_interval_ms": 100,
        "on_sink_error": "reject"
    })
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

#[test]
fn fail_closed_audit_claims_the_final_representation_of_candidate_posts_only() {
    // ai_transcript_audit-M1: the claim is what makes the shared request
    // representation gate decode a content-coded AI request (or refuse it)
    // before this plugin classifies it.
    let fail_closed = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "sink": fail_closed_sink("https://audit.example.com/x") }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let fail_open = AiTranscriptAudit::new(
        &config_with_sink("https://audit.example.com/x", json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let ctx = make_ctx();
    assert!(fail_closed.enforces_final_request_body_policy(&ctx, &headers, b"coded"));
    assert!(
        !fail_open.enforces_final_request_body_policy(&ctx, &headers, b"coded"),
        "a fail-open audit cannot refuse, so it must not turn an undecodable body into a 400"
    );
    let mut get = make_ctx();
    get.method = "GET".to_string();
    assert!(!fail_closed.enforces_final_request_body_policy(&get, &headers, b"coded"));
    assert!(!fail_closed.enforces_final_request_body_policy(&ctx, &headers, b""));
    // Only the plaintext says whether a body under another label is an AI
    // request, so that one is claimed too.
    let mut text_headers = headers.clone();
    text_headers.insert("content-type".to_string(), "text/plain".to_string());
    assert!(fail_closed.enforces_final_request_body_policy(&ctx, &text_headers, b"coded"));
    assert!(!fail_open.enforces_final_request_body_policy(&ctx, &text_headers, b"coded"));
    let grpc = grpc_ctx("/test.Greeter/SayHello");
    assert!(!fail_closed.enforces_final_request_body_policy(&grpc, &headers, b"coded"));
}

#[tokio::test]
async fn fail_closed_audit_classifies_content_coded_requests_on_the_decoded_view() {
    // ai_transcript_audit-M1: a gzip AI request used to be classified on its
    // coded octets, never staged, and so never reached fail-closed admission.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = Arc::new(
        AiTranscriptAudit::new(
            &config_with_sink(&endpoint, json!({ "sink": fail_closed_sink(&endpoint) })),
            loopback_http_client(),
        )
        .expect("valid config"),
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let coded = gzip_bytes(ai_request_body());
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut ctx = make_ctx();

    // The production gate decodes the body because this instance claims it.
    let as_dyn: Arc<dyn Plugin> = plugin.clone();
    let plugins = vec![as_dyn];
    let outcome = ferrum_edge::_test_support::evaluate_final_request_representation(
        &plugins, &ctx, &headers, &coded,
    );
    let plaintext = match outcome {
        ferrum_edge::_test_support::FinalRequestRepresentationOutcome::Decoded(plaintext) => {
            plaintext
        }
        other => panic!("the fail-closed claim must decode the coded body: {other:?}"),
    };
    assert_eq!(plaintext.as_slice(), ai_request_body());

    ferrum_edge::_test_support::stage_final_request_body_plaintext(&mut ctx, plaintext);
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &coded)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the decoded AI request must be staged so fail-closed admission applies"
    );
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 200;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let excerpt = records[0]["request_body"].as_str().expect("excerpt");
    assert!(excerpt.contains("gpt-4o"), "{excerpt}");
    assert!(!excerpt.contains("123-45-6789"), "{excerpt}");
}

#[tokio::test]
async fn fail_closed_audit_stages_json_documents_no_parser_can_read() {
    // ai_transcript_audit-M1: with MCP recognition off, a UTF-16 AI request is
    // not readable by the strict parser, yet a lenient upstream executes it.
    // Under a fail-closed policy it is conservatively audited (excerpt
    // withheld) instead of being forwarded with no record and no admission.
    let utf16: Vec<u8> = std::str::from_utf8(ai_request_body())
        .expect("utf-8 fixture")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let capture = json!({ "mcp_tool_calls": false });

    let open_plugin = AiTranscriptAudit::new(
        &config_with_sink("http://127.0.0.1:1/ingest", json!({ "capture": capture })),
        loopback_http_client(),
    )
    .expect("valid config");
    open_plugin.start_background_tasks().expect("live start");
    open_plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    open_plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), &utf16)
        .await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "fail-open policies keep the heuristic classification"
    );

    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({ "capture": capture, "sink": fail_closed_sink(&endpoint) }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), &utf16)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "an unreadable JSON document is in fail-closed audit scope"
    );
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 200;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert!(record.get("request_body").is_none(), "{record}");
    assert_eq!(
        record["request_body_omitted_reason"], "unparseable_document",
        "{record}"
    );
    assert!(record["request_hash"].is_string(), "{record}");
}

/// Under a fail-closed policy the request `Content-Type` does not decide what is
/// audited: an AI request is captured whatever its label says, and ordinary
/// uploads are not staged. A fail-open instance keeps reading only what its
/// label declares.
#[tokio::test]
async fn fail_closed_audit_captures_ai_requests_under_every_label() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let fail_closed = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "sink": fail_closed_sink(&endpoint) })),
        loopback_http_client(),
    )
    .expect("valid config");
    fail_closed.start_background_tasks().expect("live start");
    fail_closed.commit_background_tasks();
    let fail_open = AiTranscriptAudit::new(
        &config_with_sink("http://127.0.0.1:1/ingest", json!({})),
        loopback_http_client(),
    )
    .expect("valid config");
    fail_open.start_background_tasks().expect("live start");
    fail_open.commit_background_tasks();
    let is_candidate = |ctx: &RequestContext| {
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .is_some_and(|value| value == "true")
    };
    let text = std::str::from_utf8(ai_request_body()).expect("utf-8 fixture");
    let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();

    for label in [
        Some("text/plain"),
        Some("application/octet-stream"),
        Some("application/x-www-form-urlencoded"),
        None,
    ] {
        let labelled_ctx = || {
            let mut ctx = make_ctx();
            ctx.headers.remove("content-type");
            if let Some(label) = label {
                ctx.headers
                    .insert("content-type".to_string(), label.to_string());
            }
            ctx
        };
        let mut headers = labelled_ctx().headers.clone();

        let mut ctx = labelled_ctx();
        assert!(fail_closed.should_buffer_request_body(&ctx), "{label:?}");
        ctx.metadata
            .insert("request_body".to_string(), text.to_string());
        assert!(matches!(
            fail_closed.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert!(is_candidate(&ctx), "before_proxy under {label:?}");

        for body in [ai_request_body(), utf16.as_slice()] {
            let mut ctx = labelled_ctx();
            assert!(matches!(
                fail_closed
                    .on_final_request_body_with_context(&mut ctx, &headers, body)
                    .await,
                PluginResult::Continue
            ));
            assert!(is_candidate(&ctx), "final hook under {label:?}");
        }

        for upload in [
            &b"please call me back"[..],
            &b"model=gpt-4o&prompt=hi"[..],
            &b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR"[..],
            &br#"{"order_id":42}"#[..],
        ] {
            let mut ctx = labelled_ctx();
            assert!(matches!(
                fail_closed
                    .on_final_request_body_with_context(&mut ctx, &headers, upload)
                    .await,
                PluginResult::Continue
            ));
            assert!(!is_candidate(&ctx), "{upload:?} under {label:?}");
        }

        if label.is_some() {
            let mut ctx = labelled_ctx();
            assert!(!fail_open.should_buffer_request_body(&ctx), "{label:?}");
            fail_open
                .on_final_request_body_with_context(&mut ctx, &headers, ai_request_body())
                .await;
            assert!(!is_candidate(&ctx), "fail-open under {label:?}");
        }
    }
}

/// A body declared in another charset may be another document to the provider,
/// so a fail-closed policy audits it as unreadable instead of trusting what it
/// parses as.
#[tokio::test]
async fn fail_closed_audit_treats_another_charset_as_unreadable() {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, json!({ "sink": fail_closed_sink(&endpoint) })),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // Not an AI request as UTF-8: the member names are spelled in UTF-7.
    let body = br#"{"+AG0-odel":"m","+AG0-essages":[]}"#;
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), body)
        .await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the same bytes read as UTF-8 are ordinary JSON"
    );

    let headers = content_type_headers("application/json; charset=utf-7");
    let mut ctx = make_ctx();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 200;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].get("request_body").is_none(), "{}", records[0]);
    assert_eq!(
        records[0]["request_body_omitted_reason"], "unparseable_document",
        "{}",
        records[0]
    );
}

/// A fail-closed (`on_sink_error: reject`), request-only audit whose collector
/// refuses every batch, returned once an ordinary AI request is already
/// rejected for the unhealthy sink.
async fn unhealthy_fail_closed_audit(capture: Value) -> (MockServer, AiTranscriptAudit) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            &endpoint,
            json!({
                "capture": capture,
                "sampling": {
                    "rate": 1.0,
                    "always_capture_on_error": false,
                    "always_capture_on_guardrail": false
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": endpoint,
                    "allow_insecure_loopback": true,
                    "batch_size": 1,
                    "flush_interval_ms": 100,
                    "max_retries": 0,
                    "on_sink_error": "reject"
                }
            }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut first = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut first, &json_headers(), ai_request_body())
        .await;
    let mut summary = create_test_transaction_summary();
    summary.metadata = first.metadata.clone();
    plugin.log(&summary).await;
    for _ in 0..100 {
        let mut ctx = make_ctx();
        if matches!(
            plugin
                .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
                .await,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ) {
            return (server, plugin);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the collector's 401 never marked the sink unhealthy");
}

#[tokio::test]
async fn fail_closed_audit_refuses_every_unreadable_candidate_body_while_the_sink_is_down() {
    // PR6815-SOL-1: with MCP recognition off, a comment-led or
    // non-ASCII-whitespace-led AI request is unreadable to the strict parser
    // but executed by a lenient upstream. No lead-byte heuristic may decide
    // whether it is audited: under a reject policy it must reach fail-closed
    // admission, including when it arrives content-coded.
    let capture = json!({
        "request": true,
        "response": false,
        "streaming_response": false,
        "mcp_tool_calls": false
    });
    let (_server, plugin) = unhealthy_fail_closed_audit(capture).await;
    let document = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
    let lenient = [
        format!("/* client context */ {document}"),
        format!("// client context\n{document}"),
        format!("\u{a0}{document}"),
        r#"{"model":"gpt-4o","messages":[],}"#.to_string(),
    ];
    for body in &lenient {
        assert!(serde_json::from_str::<Value>(body).is_err(), "{body}");
        let mut ctx = make_ctx();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 503,
                    ..
                }
            ),
            "an unreadable candidate body must not bypass fail-closed admission: {body}"
        );
    }

    // The same comment-led request, gzip-coded: the claimed gate decodes it
    // and the plugin decides the decoded plaintext the same way.
    let plugin = Arc::new(plugin);
    let coded = gzip_bytes(lenient[0].as_bytes());
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut ctx = make_ctx();
    let as_dyn: Arc<dyn Plugin> = plugin.clone();
    let plugins = vec![as_dyn];
    let plaintext = match ferrum_edge::_test_support::evaluate_final_request_representation(
        &plugins, &ctx, &headers, &coded,
    ) {
        ferrum_edge::_test_support::FinalRequestRepresentationOutcome::Decoded(plaintext) => {
            plaintext
        }
        other => panic!("the fail-closed claim must decode the coded body: {other:?}"),
    };
    ferrum_edge::_test_support::stage_final_request_body_plaintext(&mut ctx, plaintext);
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &coded)
        .await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 503,
                ..
            }
        ),
        "a decoded unreadable candidate body must not bypass fail-closed admission"
    );
}

#[tokio::test]
async fn multiline_sse_events_are_redacted_as_one_document() {
    // PR6815-SOL-2: an SSE event's payload is all of its `data:` lines joined
    // with `\n`. A JSON document spread over several lines must be redacted
    // (or withheld) as that one document, never line by line, or the
    // continuation line carrying the value escapes member-name redaction.
    let parseable = format!(
        "data: {{\"type\":\"content_block_delta\",\"password\":\ndata: \"{GENERIC_SECRET}\"}}\n\n"
    );
    let unparseable = format!(
        "data: {{\"type\":\"content_block_delta\",\"token\":\ndata: \"{GENERIC_SECRET}\",\"n\":NaN}}\n\n"
    );
    for capture in [parseable.clone(), parseable.replace('\n', "\r\n")] {
        let bytes = capture.as_bytes();
        let (head, tail) = bytes.split_at(bytes.len() / 2);
        let excerpt = streamed_sse_excerpt(&[head, tail]).await;
        assert!(!excerpt.contains(GENERIC_SECRET), "{excerpt}");
        assert!(excerpt.contains("content_block_delta"), "{excerpt}");
    }
    for capture in [unparseable.clone(), unparseable.replace('\n', "\r\n")] {
        let excerpt = streamed_sse_excerpt(&[capture.as_bytes()]).await;
        assert!(!excerpt.contains(GENERIC_SECRET), "{excerpt}");
        assert!(excerpt.contains("[UNPARSEABLE]"), "{excerpt}");
    }

    // The buffered SSE capture shares the same redactor.
    for capture in [&parseable, &unparseable] {
        let server = mock_sink().await;
        let endpoint = format!("{}/ingest", server.uri());
        let plugin = AiTranscriptAudit::new(
            &config_with_sink(
                &endpoint,
                json!({ "capture": { "streaming_response": true } }),
            ),
            loopback_http_client(),
        )
        .expect("valid config");
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let mut ctx = make_ctx();
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
            .await;
        plugin
            .capture_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("text/event-stream"),
                capture.as_bytes(),
            )
            .await;
        let records = wait_for_records(&server).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert!(
            !records[0].to_string().contains(GENERIC_SECRET),
            "{records:#?}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_late_enrollment_is_staged_at_the_backend_path_boundary() {
    // PR6815-SOL-3: a call enrolled only by its backend-effective method must
    // be staged when that method becomes authoritative, so a deferred
    // `before_proxy` short circuit (a `fault_injection` abort) that answers
    // before the final request-body hook still leaves its record.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let req = grpc_frame(&hello_request_bytes("boundary-subject"));
    let mut ctx = grpc_ctx("/audit/SayHello");
    let mut headers = grpc_headers();
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the client path is not enrolled"
    );
    let resolved = plugin
        .on_backend_path_resolved(&mut ctx, "/test.Greeter/SayHello")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the enrolled backend-effective method stages at the boundary"
    );
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/SayHello",
    );

    // The deferred abort: no final request-body hook, then the reject-path
    // refresh and the transaction-log fallback.
    let mut response_headers = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 503, &mut response_headers)
        .await;
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 503;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let request_body = records[0]["request_body"].as_str().unwrap_or_default();
    assert!(
        request_body.contains("/test.Greeter/SayHello"),
        "the record must name the backend-effective method: {request_body}"
    );
    assert!(request_body.contains("boundary-subject"), "{request_body}");

    // A backend-effective method that is not enrolled stages nothing.
    let mut other = grpc_ctx("/audit/SayHello");
    other.request_body_bytes = Some(Bytes::from(req));
    let resolved = plugin
        .on_backend_path_resolved(&mut other, "/test.Greeter/Other")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_ne!(
        other
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
}

/// Drive a deferred `before_proxy` short circuit after the backend path was
/// bound: no final request-body hook, then the reject-path refresh and the
/// transaction-log fallback.
async fn deferred_short_circuit_after_bind(
    plugin: &AiTranscriptAudit,
    ctx: &mut RequestContext,
    backend_path: &str,
) {
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(ctx, backend_path);
    let mut response_headers = HashMap::new();
    plugin.after_proxy(ctx, 503, &mut response_headers).await;
    let mut summary = create_test_transaction_summary();
    summary.response_status_code = 503;
    summary.metadata = ctx.metadata.clone();
    plugin.log(&summary).await;
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_boundary_staging_ignores_a_provisional_router_method() {
    // PR6815-SOL-5: `grpc_method_router` publishes the CLIENT method in
    // `on_request_received` and refreshes it only in its own backend-path
    // callback, which may run after this one (priorities are configurable).
    // The boundary decision must come from the authoritative `backend_path`.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, grpc_audit_overrides()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let req = grpc_frame(&hello_request_bytes("provisional-router-subject"));
    let mut ctx = grpc_ctx("/audit/SayHello");
    ctx.metadata
        .insert("grpc_full_method".to_string(), "audit/SayHello".to_string());
    ctx.request_body_bytes = Some(Bytes::from(req.clone()));
    let mut headers = grpc_headers();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let resolved = plugin
        .on_backend_path_resolved(&mut ctx, "/test.Greeter/SayHello")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_eq!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the provisional router value must not veto the enrolled backend path"
    );
    // The router's own (later) boundary callback refreshes the method.
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );
    deferred_short_circuit_after_bind(&plugin, &mut ctx, "/test.Greeter/SayHello").await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let request_body = records[0]["request_body"].as_str().unwrap_or_default();
    assert!(
        request_body.contains("provisional-router-subject"),
        "{request_body}"
    );

    // And a provisional value cannot enroll an unenrolled backend path.
    let mut other = grpc_ctx("/audit/SayHello");
    other.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );
    other.request_body_bytes = Some(Bytes::from(req));
    let resolved = plugin
        .on_backend_path_resolved(&mut other, "/test.Greeter/Other")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    assert_ne!(
        other
            .metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_boundary_staging_uses_the_live_before_proxy_framing_witness() {
    // PR6815-SOL-6: a `before_proxy` transform set `grpc-encoding: gzip` on
    // the live header map while `ctx.headers` still holds the inbound map
    // (no `grpc-encoding`). A call enrolled only at the backend-path boundary
    // and then short-circuited must decode with the live witness.
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = live_grpc_audit_plugin(&endpoint);

    let request = gzip_grpc_frame(&hello_request_bytes("live-witness-subject"));
    let mut ctx = grpc_ctx("/audit/SayHello");
    ctx.headers.remove("grpc-encoding");
    ctx.request_body_bytes = Some(Bytes::copy_from_slice(&request));
    let mut proxy_headers = grpc_headers();
    proxy_headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    plugin.before_proxy(&mut ctx, &mut proxy_headers).await;
    assert_ne!(
        ctx.metadata
            .get("ai_transcript_audit.candidate")
            .map(String::as_str),
        Some("true"),
        "the client path is not enrolled"
    );
    let resolved = plugin
        .on_backend_path_resolved(&mut ctx, "/test.Greeter/SayHello")
        .await;
    assert!(matches!(resolved, PluginResult::Continue));
    deferred_short_circuit_after_bind(&plugin, &mut ctx, "/test.Greeter/SayHello").await;

    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        records[0]
            .get("request_body_omitted_reason")
            .and_then(Value::as_str),
        None,
        "the live framing witness must decode the gzip request: {}",
        records[0]
    );
    let request_body = records[0]["request_body"].as_str().unwrap_or_default();
    assert!(
        request_body.contains("live-witness-subject"),
        "the inflated excerpt must carry the decoded field: {request_body}"
    );
}

// ---------------------------------------------------------------------------
// Content-coded responses
// ---------------------------------------------------------------------------

fn br_bytes(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut coded = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut coded, 4096, 5, 22);
        encoder.write_all(data).expect("brotli write");
    }
    coded
}

fn zstd_bytes(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).expect("zstd encode")
}

fn coded_headers(content_type: &str, coding: Option<&str>) -> HashMap<String, String> {
    let mut headers = content_type_headers(content_type);
    if let Some(coding) = coding {
        headers.insert("content-encoding".to_string(), coding.to_string());
    }
    headers
}

/// The record of one buffered AI exchange answered with `body` under `coding`.
async fn buffered_response_record(overrides: &Value, coding: Option<&str>, body: &[u8]) -> Value {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides.clone()),
        loopback_http_client(),
    )
    .expect("valid config");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let headers = coded_headers("application/json", coding);
    plugin
        .capture_final_response_body(&mut ctx, 200, &headers, body)
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{coding:?}: {records:?}");
    assert_eq!(
        audit_meta(&ctx, "ai_transcript_audit.response_hash").as_deref(),
        records[0]["response_hash"].as_str(),
        "{coding:?}: the transaction log carries the record's digest"
    );
    records[0].clone()
}

/// A provider adapter: it decodes the backend's stream itself and releases
/// `text` in its place when the stream ends.
struct DecodingAdapter {
    text: Bytes,
}

#[async_trait]
impl ResponseStreamInspector for DecodingAdapter {
    fn stage(&self) -> ResponseStreamInspectorStage {
        ResponseStreamInspectorStage::Normalize
    }

    async fn on_chunk(&mut self, _chunk: &Bytes) -> ResponseStreamAction {
        ResponseStreamAction::Forward(Bytes::new())
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        ResponseStreamAction::Forward(std::mem::take(&mut self.text))
    }
}

/// The record of one streamed AI exchange whose backend sent `body` under
/// `coding`, in small transport chunks. The audit tee is the only inspector.
async fn streamed_response_record(overrides: &Value, coding: Option<&str>, body: &[u8]) -> Value {
    chained_stream_record(overrides, coding, body, None).await
}

/// [`streamed_response_record`] with an optional adapter ahead of the tee.
async fn chained_stream_record(
    overrides: &Value,
    coding: Option<&str>,
    body: &[u8],
    adapter: Option<DecodingAdapter>,
) -> Value {
    let server = mock_sink().await;
    let endpoint = format!("{}/ingest", server.uri());
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(&endpoint, overrides.clone()),
        loopback_http_client(),
    )
    .expect("valid config");
    let plugin = Arc::new(plugin);
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    let headers = coded_headers("text/event-stream", coding);
    stamp_original_response_metadata_for_test(&mut ctx, 200, &headers);
    let mut inspector = audit_stream_inspector(&plugin, &mut ctx, 200, Some("text/event-stream"))
        .expect("inspector");
    let forwards_chunks = adapter.is_none();
    if let Some(adapter) = adapter {
        // Listed after the tee, as a plugin of a later priority would be.
        inspector = chain_response_stream_inspectors(vec![inspector, Box::new(adapter)])
            .expect("chained inspectors");
    }
    for chunk in body.chunks(61) {
        match inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await {
            ResponseStreamAction::Forward(forwarded) if forwards_chunks => {
                assert_eq!(forwarded.as_ref(), chunk);
            }
            ResponseStreamAction::Forward(_) => {}
            action => panic!("the tee must forward the stream unchanged: {action:?}"),
        }
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(body.len() as u64))
        .await;
    let records = wait_for_records(&server).await;
    assert_eq!(records.len(), 1, "{coding:?}: {records:?}");
    records[0].clone()
}

/// Everything a record says about the response body.
fn response_evidence(record: &Value) -> Vec<(&'static str, Option<Value>)> {
    [
        "response_body",
        "response_body_truncated",
        "response_body_omitted_reason",
        "response_hash",
        "response_hash_scope",
        "response_hash_bytes",
    ]
    .into_iter()
    .map(|field| (field, record.get(field).cloned()))
    .collect()
}

/// `count` OpenAI stream frames, each delivering `content`.
fn openai_stream(content: &str, count: usize) -> String {
    let frame = json!({
        "id": "c1",
        "object": "chat.completion.chunk",
        "choices": [{ "index": 0, "delta": { "content": content } }]
    });
    format!("data: {frame}\n\n").repeat(count)
}

/// A content coding is transport detail: the excerpt, its redaction, and the
/// digest describe the answer the client reads.
#[tokio::test]
async fn a_coded_response_is_captured_like_the_same_text_sent_uncoded() {
    let text: &[u8] =
        br#"{"choices":[{"message":{"role":"assistant","content":"your ssn is 123-45-6789"}}]}"#;
    let gzip = gzip_bytes(text);
    for overrides in [
        json!({}),
        json!({ "mode": "full_body", "allow_full_body": true }),
        json!({ "mode": "hash_only" }),
    ] {
        let plain = buffered_response_record(&overrides, None, text).await;
        assert_eq!(plain["response_hash_scope"], "full", "{plain}");
        assert_eq!(plain["response_hash_bytes"], json!(text.len()), "{plain}");
        assert!(plain.get("response_body_omitted_reason").is_none());
        for (coding, body) in [
            ("gzip", gzip.clone()),
            ("X-GZip", gzip.clone()),
            ("br", br_bytes(text)),
            ("zstd", zstd_bytes(text)),
            // Codings are listed in the order they were applied.
            ("gzip, br", br_bytes(&gzip)),
            // `identity` and empty list members name no coding.
            ("identity, gzip,", gzip.clone()),
            ("identity", text.to_vec()),
        ] {
            let coded = buffered_response_record(&overrides, Some(coding), &body).await;
            assert_eq!(
                response_evidence(&coded),
                response_evidence(&plain),
                "{coding} under {overrides}"
            );
        }
    }

    let redacted = buffered_response_record(&json!({}), Some("br"), &br_bytes(text)).await;
    let excerpt = redacted["response_body"].as_str().expect("excerpt");
    assert!(excerpt.contains("your ssn is [REDACTED:ssn:"), "{excerpt}");
    assert!(!excerpt.contains("123-45-6789"), "{excerpt}");
}

/// A body that cannot be decoded is not an unparseable answer: it has reasons of
/// its own, and its digest is labelled as covering the coded bytes.
#[tokio::test]
async fn a_response_that_cannot_be_decoded_names_its_reason_and_hashes_the_coded_bytes() {
    let text = format!(r#"{{"choices":[],"note":"{}"}}"#, "n".repeat(8_192)).into_bytes();
    let gzip = gzip_bytes(&text);
    let cut = gzip[..gzip.len() - 4].to_vec();
    let bounded = json!({ "limits": { "max_redaction_scan_bytes": 4096 } });
    for (label, overrides, coding, body, reason) in [
        (
            "a coding the gateway does not decode",
            json!({}),
            "compress",
            text.clone(),
            "undecodable_content_encoding",
        ),
        (
            "bytes that are not in the named coding",
            json!({}),
            "gzip",
            text.clone(),
            "undecodable_content_encoding",
        ),
        (
            "a coded body that ends early",
            json!({ "mode": "full_body", "allow_full_body": true }),
            "gzip",
            cut,
            "undecodable_content_encoding",
        ),
        (
            "more codings than are undone",
            json!({}),
            "gzip, gzip, gzip, gzip, gzip",
            gzip.clone(),
            "undecodable_content_encoding",
        ),
        (
            "text over the scan bound",
            bounded,
            "gzip",
            gzip.clone(),
            "decoded_size_limit",
        ),
    ] {
        let record = buffered_response_record(&overrides, Some(coding), &body).await;
        assert!(record.get("response_body").is_none(), "{label}: {record}");
        assert_eq!(record["response_body_omitted_reason"], reason, "{label}");
        assert_eq!(record["response_body_truncated"], true, "{label}");
        assert_eq!(record["response_hash_scope"], "coded", "{label}");
        assert_eq!(record["response_hash_bytes"], json!(body.len()), "{label}");
        // The keyed digest of exactly the bytes that were sent.
        let sent = buffered_response_record(&json!({}), None, &body).await;
        assert_eq!(record["response_hash"], sent["response_hash"], "{label}");
    }

    // A mode without excerpts withholds none; the scope alone tells.
    let hash_only = json!({ "mode": "hash_only" });
    let record = buffered_response_record(&hash_only, Some("compress"), &text).await;
    assert_eq!(record["response_hash_scope"], "coded", "{record}");
    assert_eq!(record["response_body_truncated"], false, "{record}");
    assert!(record.get("response_body_omitted_reason").is_none());
}

/// An empty body under a coding header has nothing to decode.
#[tokio::test]
async fn an_empty_response_under_a_coding_is_an_empty_response() {
    let plain = buffered_response_record(&json!({}), None, b"").await;
    let coded = buffered_response_record(&json!({}), Some("gzip"), b"").await;
    assert_eq!(response_evidence(&coded), response_evidence(&plain));
    assert_eq!(coded["response_hash_scope"], "full", "{coded}");
}

/// A failed MCP call rides HTTP 200, so only its decoded answer can override a
/// lost sampling roll. An answer nobody could read is retained as an error too.
#[tokio::test]
async fn a_coded_mcp_failure_overrides_a_lost_sampling_roll() {
    const JSON: &str = "application/json";
    let request = mcp_call_value(json!(31), "pets.deletePet", json!({"petId": "7"}));
    let request_body = request.to_string();
    let overrides = json!({
        "sampling": { "rate": 0.0, "always_capture_on_error": true },
        "limits": { "max_redaction_scan_bytes": 4096 }
    });
    let refusal = json!({
        "jsonrpc": "2.0", "id": 31, "error": { "code": -32001, "message": "x" }
    })
    .to_string();
    let tool_error = json!({
        "jsonrpc": "2.0", "id": 31, "result": { "isError": true }
    })
    .to_string();
    let oversized = json!({
        "jsonrpc": "2.0",
        "id": 31,
        "result": { "content": [{ "type": "text", "text": "n".repeat(8_192) }] }
    })
    .to_string();
    let refusal_event = format!("event: message\ndata: {refusal}\n\n");
    let broken = br_bytes(refusal.as_bytes())[..12].to_vec();
    let undecodable = json!({ "result": "undecodable" });
    for (label, content_type, coding, body, outcome) in [
        (
            "a refusal under gzip",
            JSON,
            "gzip",
            gzip_bytes(refusal.as_bytes()),
            json!({ "result": "error", "error_code": -32001 }),
        ),
        (
            "a refusal in an event stream under br",
            "text/event-stream",
            "br",
            br_bytes(refusal_event.as_bytes()),
            json!({ "result": "error", "error_code": -32001 }),
        ),
        (
            "a tool error under br",
            JSON,
            "br",
            br_bytes(tool_error.as_bytes()),
            json!({ "result": "result", "is_error": true }),
        ),
        (
            "a coding the gateway does not decode",
            JSON,
            "compress",
            refusal.clone().into_bytes(),
            undecodable.clone(),
        ),
        (
            "a coded body that ends early",
            JSON,
            "br",
            broken,
            undecodable.clone(),
        ),
        (
            "text over the scan bound",
            JSON,
            "gzip",
            gzip_bytes(oversized.as_bytes()),
            undecodable.clone(),
        ),
    ] {
        let mut ctx = mcp_ctx(&request);
        let records = mcp_roundtrip_raw(
            overrides.clone(),
            &mut ctx,
            request_body.as_bytes(),
            &body,
            &coded_headers(content_type, Some(coding)),
        )
        .await;
        assert_eq!(records.len(), 1, "{label}: {records:?}");
        assert_eq!(records[0]["capture_reason"], "error", "{label}");
        assert_eq!(records[0]["sampled"], false, "{label}");
        let call = &records[0]["mcp"]["calls"][0];
        for field in ["result", "is_error", "error_code"] {
            assert_eq!(call.get(field), outcome.get(field), "{label}: {call}");
        }
    }

    // A coded answer that succeeded stays subject to the sampling roll.
    let success = json!({ "jsonrpc": "2.0", "id": 31, "result": { "isError": false } });
    let mut ctx = mcp_ctx(&request);
    let records = mcp_roundtrip_raw(
        overrides,
        &mut ctx,
        request_body.as_bytes(),
        &gzip_bytes(success.to_string().as_bytes()),
        &coded_headers(JSON, Some("gzip")),
    )
    .await;
    assert!(records.is_empty(), "{records:?}");
    assert_eq!(audit_meta(&ctx, SINK_KEY).as_deref(), Some("skipped"));
}

/// Only an MCP call has an outcome to lose: an ordinary completion that lost the
/// sampling roll is not made an error by a coding the gateway cannot undo.
#[tokio::test]
async fn an_undecodable_completion_stays_subject_to_the_sampling_roll() {
    let plugin = AiTranscriptAudit::new(
        &config_with_sink(
            "https://audit.example.com/x",
            json!({ "sampling": { "rate": 0.0, "always_capture_on_error": true } }),
        ),
        loopback_http_client(),
    )
    .expect("valid config");
    let mut ctx = make_ctx();
    plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), ai_request_body())
        .await;
    plugin
        .capture_final_response_body(
            &mut ctx,
            200,
            &coded_headers("application/json", Some("compress")),
            br#"{"choices":[]}"#,
        )
        .await;
    assert_eq!(audit_meta(&ctx, SINK_KEY).as_deref(), Some("skipped"));
    assert_eq!(audit_meta(&ctx, "ai_transcript_audit.response_hash"), None);
}

/// The stream tee sees the backend's coded bytes; the record still describes the
/// event stream they carry, under the same capture and hash bounds.
#[tokio::test]
async fn a_coded_stream_is_captured_like_the_same_stream_sent_uncoded() {
    let capture = json!({ "streaming_response": true });
    let small = json!({
        "max_request_bytes": 1024,
        "max_response_bytes": 1024,
        "max_stream_capture_bytes": 1024
    });
    for (label, overrides, stream, scope) in [
        (
            "a complete stream",
            json!({ "capture": capture }),
            openai_stream("your ssn is 123-45-6789 ", 1),
            "full",
        ),
        (
            "text over the capture bound",
            json!({ "capture": capture, "limits": small }),
            openai_stream("word ", 60),
            "partial",
        ),
        (
            "text over the capture bound, whole-stream digest",
            json!({
                "capture": { "streaming_response": true, "stream_hash": "full" },
                "limits": small
            }),
            openai_stream("word ", 60),
            "full",
        ),
    ] {
        let text = stream.as_bytes();
        let plain = streamed_response_record(&overrides, None, text).await;
        assert_eq!(plain["response_hash_scope"], scope, "{label}: {plain}");
        for (coding, body) in [
            ("gzip", gzip_bytes(text)),
            ("br", br_bytes(text)),
            ("zstd", zstd_bytes(text)),
        ] {
            let coded = streamed_response_record(&overrides, Some(coding), &body).await;
            assert_eq!(
                response_evidence(&coded),
                response_evidence(&plain),
                "{label} under {coding}"
            );
        }
    }

    let stream = openai_stream("your ssn is 123-45-6789 ", 1);
    let overrides = json!({ "capture": capture });
    let coded = gzip_bytes(stream.as_bytes());
    let record = streamed_response_record(&overrides, Some("gzip"), &coded).await;
    let excerpt = record["response_body"].as_str().expect("excerpt");
    assert!(excerpt.contains("sse_reassembled"), "{excerpt}");
    assert!(excerpt.contains("your ssn is [REDACTED:ssn:"), "{excerpt}");
}

/// A provider adapter ahead of the tee has already decoded the stream, so the
/// coding the backend declared no longer applies to what the tee sees.
#[tokio::test]
async fn a_stream_an_adapter_already_decoded_is_not_decoded_again() {
    let overrides = json!({ "capture": { "streaming_response": true } });
    let stream = openai_stream("your ssn is 123-45-6789 ", 1);
    let text = stream.as_bytes();
    let plain = streamed_response_record(&overrides, None, text).await;
    let adapter = DecodingAdapter {
        text: Bytes::copy_from_slice(text),
    };
    let coded = gzip_bytes(text);
    let adapted = chained_stream_record(&overrides, Some("gzip"), &coded, Some(adapter)).await;
    assert_eq!(response_evidence(&adapted), response_evidence(&plain));
    assert_eq!(adapted["response_hash_scope"], "full", "{adapted}");
}

#[tokio::test]
async fn a_stream_that_cannot_be_decoded_names_its_reason_and_hashes_the_coded_bytes() {
    let capture = json!({ "streaming_response": true });
    let stream = openai_stream("word ", 60).into_bytes();
    // Hex digits that hardly compress, so the coded stream itself is long.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let noise: String = (0..256)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            format!("{state:016x}")
        })
        .collect();
    let long = gzip_bytes(openai_stream(&noise, 1).as_bytes());
    assert!(long.len() > 1024, "{}", long.len());
    let cut_limits = json!({
        "max_request_bytes": 1024,
        "max_response_bytes": 1024,
        "max_stream_capture_bytes": 1024
    });
    let compressed = gzip_bytes(&stream);
    for (label, overrides, coding, body, reason, scope, hashed) in [
        (
            "a coding the gateway does not decode",
            json!({ "capture": capture }),
            "compress",
            stream.clone(),
            "undecodable_content_encoding",
            "coded",
            stream.len(),
        ),
        (
            "text over the scan bound",
            json!({ "capture": capture, "limits": { "max_redaction_scan_bytes": 4096 } }),
            "gzip",
            compressed.clone(),
            "decoded_size_limit",
            "coded",
            compressed.len(),
        ),
        (
            "a coded stream cut at the capture bound",
            json!({
                "mode": "full_body",
                "allow_full_body": true,
                "capture": capture,
                "limits": cut_limits
            }),
            "gzip",
            long,
            "stream_truncation_boundary",
            "coded_partial",
            1024,
        ),
    ] {
        let record = streamed_response_record(&overrides, Some(coding), &body).await;
        assert!(record.get("response_body").is_none(), "{label}: {record}");
        assert_eq!(record["response_body_omitted_reason"], reason, "{label}");
        assert_eq!(record["response_body_truncated"], true, "{label}");
        assert_eq!(record["response_hash_scope"], scope, "{label}");
        assert_eq!(record["response_hash_bytes"], json!(hashed), "{label}");
    }
}
