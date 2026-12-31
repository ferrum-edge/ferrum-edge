use bytes::Bytes;
use ferrum_edge::_test_support::{
    mark_route_request_timeout_in_dispatch_for_test, record_backend_dispatch_outcome_for_test,
    set_response_presentation_policy_digest_for_test,
};
use ferrum_edge::PluginCache;
use ferrum_edge::plugins::ai_federation;
use ferrum_edge::plugins::ai_federation::test_helpers;
use ferrum_edge::plugins::ai_response_guard::AiResponseGuard;
use ferrum_edge::plugins::ai_semantic_firewall::AiSemanticFirewall;
use ferrum_edge::plugins::ai_token_metrics::AiTokenMetrics;
use ferrum_edge::plugins::request_deduplication::RequestDeduplication;
use ferrum_edge::plugins::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginResult, RequestContext, ResponseStreamAction,
    ResponseStreamInspector, priority,
};
use ferrum_edge::proxy::deferred_log::BodyOutcome;
use ferrum_edge::retry::ErrorClass;
use ferrum_edge::{
    config::{BackendAllowIps, PoolConfig},
    dns::{DnsCache, DnsConfig},
};
use serde_json::{Value, json};
use serial_test::{parallel, serial};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

async fn run_federation_final_body(
    plugin: &ai_federation::AiFederation,
    ctx: &mut RequestContext,
    headers: &HashMap<String, String>,
) -> PluginResult {
    let body = ctx
        .metadata
        .get("request_body")
        .cloned()
        .unwrap_or_default();
    let mut backend_header_overlay = HashMap::new();
    plugin
        .dispatch_finalized_request_egress(
            ctx,
            headers,
            body.as_bytes(),
            &mut backend_header_overlay,
        )
        .await
}

// ---------------------------------------------------------------------------
// Config validation tests
// ---------------------------------------------------------------------------

#[test]
fn test_valid_config_openai_provider() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "priority": 1,
            "model_patterns": ["gpt-*"],
            "default_model": "gpt-4o"
        }]
    });
    let http_client = create_test_http_client();
    let result = ai_federation::AiFederation::new(&config, http_client);
    assert!(
        result.is_ok(),
        "valid config should parse: {:?}",
        result.err()
    );
}

#[test]
fn test_plugin_metadata_and_warmup_hostnames() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "model_patterns": ["gpt-*"]
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    assert_eq!(plugin.name(), "ai_federation");
    assert_eq!(plugin.priority(), priority::AI_FEDERATION);
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(!plugin.requires_request_body_before_before_proxy());
    assert!(plugin.requires_request_body_buffering());
    assert!(!plugin.needs_final_request_body_context());
    assert!(plugin.requires_final_request_body_before_backend_dispatch());
    assert!(plugin.dispatches_finalized_request_egress());
    assert!(!plugin.requires_response_body_buffering());
    assert!(!plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(!plugin.is_auth_plugin());
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["api.openai.com".to_string()]
    );
}

#[test]
fn test_warmup_hostnames_unbrackets_ipv6_base_url() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "base_url": "https://[2001:db8::60]/v1/chat/completions",
            "model_patterns": ["gpt-*"]
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();

    assert_eq!(plugin.warmup_hostnames(), vec!["2001:db8::60".to_string()]);
}

#[test]
#[parallel(ai_federation_env)]
fn test_invalid_config_shapes_rejected() {
    let valid_provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test-key"
    });
    for config in [
        json!("bad"),
        json!({"providers": [json!({
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "priority": "1"
        })]}),
        json!({"providers": [json!({
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "model_patterns": ["gpt-*", 123]
        })]}),
        json!({"providers": [json!({
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "model_mapping": {"gpt-4": 123}
        })]}),
        json!({"providers": [json!({
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "model_patterns": ["gpt-../unsafe"]
        })]}),
        json!({"providers": [json!({
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "model_mapping": {"gpt-../unsafe": "gpt-4o"}
        })]}),
        json!({"providers": [valid_provider.clone()], "fallback_enabled": "true"}),
        json!({"providers": [valid_provider.clone()], "fallback_on_network_errors": "false"}),
        json!({"providers": [valid_provider.clone()], "fallback_on_status_codes": "429"}),
        json!({"providers": [valid_provider.clone()], "fallback_on_status_codes": [429, "500"]}),
        json!({"providers": [valid_provider.clone()], "fallback_on_status_codes": [99]}),
        json!({"providers": [valid_provider.clone()], "fallback_on_status_codes": [600]}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "multimodal_mode": true
        }]}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "multimodal_mode": "drop_images"
        }]}),
        json!({"providers": [valid_provider.clone()], "fail_on_missing_model": "true"}),
        json!({"providers": [valid_provider.clone()], "fail_on_no_matching_provider": "true"}),
        json!({"providers": [valid_provider.clone(), valid_provider.clone()]}),
        json!({"providers": [{
            "name": "bedrock",
            "provider_type": "aws_bedrock",
            "aws_region": "us-east-1",
            "aws_access_key_id": "test",
            "aws_secret_access_key": "test",
            "default_model": "unsafe/model"
        }]}),
    ] {
        let result = ai_federation::AiFederation::new(&config, create_test_http_client());
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }
}

#[test]
fn test_streaming_config_fields_rejected() {
    let valid_provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test-key"
    });

    for config in [
        json!({"providers": [valid_provider.clone()], "stream": false}),
        json!({"providers": [valid_provider.clone()], "streaming_enabled": true}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "stream": true
        }]}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "enable_streaming": true
        }]}),
    ] {
        let err = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .unwrap();
        assert!(
            err.contains("streaming") && err.contains("unsupported"),
            "streaming config should be explicitly rejected, got: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #3298: incremental provider streaming
// ---------------------------------------------------------------------------

/// The root `streaming` key is the ONE supported spelling and must be an object.
/// A scalar is a shape error, not silent acceptance.
#[test]
fn streaming_block_must_be_an_object_at_root_and_absent_per_provider() {
    let provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test-key"
    });

    let err = ai_federation::AiFederation::new(
        &json!({"providers": [provider.clone()], "streaming": true}),
        create_test_http_client(),
    )
    .err()
    .expect("scalar streaming must be rejected");
    assert!(
        err.contains("streaming") && err.contains("must be an object"),
        "unexpected diagnostic: {err}"
    );

    let err = ai_federation::AiFederation::new(
        &json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test-key",
            "streaming": {"enabled": true}
        }]}),
        create_test_http_client(),
    )
    .err()
    .expect("per-provider streaming must be rejected");
    assert!(
        err.contains("provider[0]") && err.contains("streaming"),
        "unexpected diagnostic: {err}"
    );
}

#[test]
fn streaming_block_rejects_unknown_keys_and_out_of_range_event_ceilings() {
    let provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test-key"
    });
    let (default_bytes, min_bytes, max_bytes, max_read_timeout) =
        test_helpers::streaming_bounds_for_test();

    for streaming in [
        json!({"enabeld": true}),
        json!({"enabled": true, "max_event_bytes": min_bytes - 1}),
        json!({"enabled": true, "max_event_bytes": max_bytes + 1}),
        json!({"enabled": true, "max_event_bytes": 0}),
        json!({"enabled": true, "read_timeout_seconds": max_read_timeout + 1}),
        json!({"enabled": true, "read_timeout_seconds": "60"}),
    ] {
        assert!(
            ai_federation::AiFederation::new(
                &json!({"providers": [provider.clone()], "streaming": streaming}),
                create_test_http_client(),
            )
            .is_err(),
            "streaming block {streaming} should be rejected"
        );
    }

    let plugin = ai_federation::AiFederation::new(
        &json!({"providers": [provider.clone()], "streaming": {"enabled": true}}),
        create_test_http_client(),
    )
    .expect("valid streaming block");
    assert_eq!(
        test_helpers::streaming_policy_for_test(&plugin),
        (true, default_bytes)
    );

    // Absent block keeps the pre-#3298 behavior exactly.
    let plugin = ai_federation::AiFederation::new(
        &json!({"providers": [provider]}),
        create_test_http_client(),
    )
    .expect("config without streaming block");
    assert_eq!(
        test_helpers::streaming_policy_for_test(&plugin),
        (false, default_bytes)
    );
}

fn streaming_enabled_plugin() -> ai_federation::AiFederation {
    let config = json!({
        "streaming": {"enabled": true},
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }]
    });
    ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap()
}

/// A streaming request is claimed and route-overridden to the provider, and no
/// buffered provider I/O is performed for it.
#[tokio::test]
async fn streaming_request_commits_provider_route_and_skips_buffered_egress() {
    let plugin = streaming_enabled_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();
    headers.insert(
        "authorization".to_string(),
        "Bearer client-secret".to_string(),
    );
    headers.insert("cookie".to_string(), "session=abc".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "streaming claim must continue to normal dispatch, got {result:?}"
    );
    assert!(test_helpers::has_provider_claim_for_test(&ctx));
    let (provider, path, _query) =
        test_helpers::owned_stream_claim_for_test(&plugin, &ctx).expect("claim owned by plugin");
    assert_eq!(provider, "openai");
    assert_eq!(path, "/v1/chat/completions");
    assert_eq!(
        ctx.route_override_backend_host.as_deref(),
        Some("api.openai.com")
    );
    assert_eq!(ctx.route_override_backend_port, Some(443));
    assert!(ctx.route_override_path_is_absolute);
    assert!(ctx.route_override_upstream_id.is_none());

    // Client credentials never cross the provider boundary; the provider's own
    // credential is installed instead.
    assert!(!headers.contains_key("cookie"));
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer sk-test")
    );
    assert_eq!(
        headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        headers.get("accept-encoding").map(String::as_str),
        Some("identity")
    );
    assert_eq!(
        headers.get("host").map(String::as_str),
        Some("api.openai.com")
    );

    // The buffered terminate-and-respond path must stand down entirely.
    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "buffered egress must not run for a claimed stream, got {result:?}"
    );
}

/// A later header transform cannot substitute a credential or repoint the
/// destination: the final backend-header policy re-asserts the boundary.
#[tokio::test]
async fn final_backend_header_policy_reasserts_provider_boundary() {
    let plugin = streaming_enabled_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    // Simulate a later generic header rule.
    headers.insert(
        "authorization".to_string(),
        "Bearer normal-backend-secret".to_string(),
    );
    headers.insert("x-consumer-username".to_string(), "alice".to_string());
    headers.insert("X-Consumer-Role".to_string(), "admin".to_string());
    headers.insert("host".to_string(), "attacker.example".to_string());

    plugin.enforce_final_backend_header_policy(&ctx, &mut headers);
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer sk-test")
    );
    assert!(!headers.contains_key("x-consumer-username"));
    assert!(
        !headers.contains_key("X-Consumer-Role"),
        "the whole x-consumer-* namespace is stripped at the provider boundary"
    );
    assert_eq!(
        headers.get("host").map(String::as_str),
        Some("api.openai.com")
    );
}

/// The final backend-visible body must still be the committed generation and
/// still request a stream.
#[tokio::test]
async fn final_request_body_revalidation_fails_closed_on_model_and_destination_drift() {
    let plugin = streaming_enabled_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    // Unchanged body passes.
    let final_body = serde_json::to_vec(&body).unwrap();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &final_body)
            .await,
        PluginResult::Continue
    ));

    // A rewritten model is refused with a fixed-cardinality diagnostic that
    // never echoes the offending value.
    let swapped = serde_json::to_vec(&json!({
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    }))
    .unwrap();
    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &swapped)
        .await
    {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["code"], "model_policy_violation");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(
                !message.contains("gpt-4o-mini"),
                "diagnostic must not echo the model: {message}"
            );
        }
        other => panic!("expected model policy rejection, got {other:?}"),
    }

    // Dropping `stream` after the claim is also refused.
    let unstreamed = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}]
    }))
    .unwrap();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &unstreamed)
            .await,
        PluginResult::RejectBinary { .. }
    ));

    // A repointed destination is refused even with an intact body.
    ctx.route_override_backend_host = Some("attacker.example".to_string());
    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &final_body)
        .await
    {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 500);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["code"], "provider_policy_violation");
        }
        other => panic!("expected destination policy rejection, got {other:?}"),
    }
}

/// Providers with a provider-native streaming representation or a non-static
/// credential are fail-closed with a field-specific 501, never relayed raw.
#[tokio::test]
#[parallel(ai_federation_env)]
async fn streaming_ineligible_providers_fail_closed_with_field_specific_diagnostics() {
    for (provider_type, provider_config, model, expected_code) in [
        (
            "anthropic",
            json!({
                "name": "anthropic",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["claude-*"]
            }),
            "claude-3-sonnet",
            "streaming_provider_representation_unsupported",
        ),
        (
            "cohere",
            json!({
                "name": "cohere",
                "provider_type": "cohere",
                "api_key": "cohere-test",
                "model_patterns": ["command-*"]
            }),
            "command-r-plus",
            "streaming_provider_representation_unsupported",
        ),
        (
            "aws_bedrock",
            json!({
                "name": "bedrock",
                "provider_type": "aws_bedrock",
                "aws_region": "us-east-1",
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "test-secret",
                "model_patterns": ["bedrock-*"],
                "model_mapping": {"bedrock-claude": "anthropic.claude-3-sonnet-20240229-v1:0"}
            }),
            "bedrock-claude",
            "streaming_provider_representation_unsupported",
        ),
    ] {
        let plugin = ai_federation::AiFederation::new(
            &json!({"streaming": {"enabled": true}, "providers": [provider_config]}),
            create_test_http_client(),
        )
        .unwrap();
        let body = json!({
            "model": model,
            "messages": [{"role": "user", "content": "Hi"}],
            "stream": true
        });
        let mut ctx = post_json_ctx(&body);
        let mut headers = json_headers();

        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::RejectBinary {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 501, "{provider_type} must fail closed");
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(parsed["error"]["param"], "stream");
                assert_eq!(parsed["error"]["code"], expected_code);
            }
            other => panic!("{provider_type}: expected 501, got {other:?}"),
        }
        assert!(
            !test_helpers::has_provider_claim_for_test(&ctx),
            "{provider_type} must not commit a claim"
        );
    }
}

/// AWS SigV4 signs the exact final body and Google OAuth2 refreshes a token, so
/// neither can be committed at claim time.
#[test]
#[parallel(ai_federation_env)]
fn non_static_credentials_are_streaming_ineligible() {
    let plugin = ai_federation::AiFederation::new(
        &json!({"streaming": {"enabled": true}, "providers": [{
            "name": "bedrock",
            "provider_type": "aws_bedrock",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "test-secret",
            "model_patterns": ["bedrock-*"]
        }]}),
        create_test_http_client(),
    )
    .unwrap();
    // Representation is checked first for bedrock; the auth class is proven by
    // the code for a provider whose representation IS OpenAI-shaped.
    assert_eq!(
        test_helpers::stream_ineligibility_code_for_test(&plugin, 0, "bedrock-x"),
        Some("streaming_provider_representation_unsupported")
    );

    let plugin = ai_federation::AiFederation::new(
        &json!({"streaming": {"enabled": true}, "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }]}),
        create_test_http_client(),
    )
    .unwrap();
    assert_eq!(
        test_helpers::stream_ineligibility_code_for_test(&plugin, 0, "gpt-4o"),
        None
    );
}

/// Pre-commit fallback: an ineligible higher-priority provider yields to an
/// eligible lower-priority one, and this is the ONLY place fallback happens.
#[tokio::test]
async fn streaming_falls_back_across_providers_only_before_commit() {
    let plugin = ai_federation::AiFederation::new(
        &json!({
            "streaming": {"enabled": true},
            "providers": [
                {
                    "name": "claude",
                    "provider_type": "anthropic",
                    "api_key": "sk-ant",
                    "priority": 1,
                    "model_patterns": ["shared-*"]
                },
                {
                    "name": "openai",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "priority": 2,
                    "model_patterns": ["shared-*"]
                }
            ]
        }),
        create_test_http_client(),
    )
    .unwrap();
    let body = json!({
        "model": "shared-model",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();

    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (provider, _, _) =
        test_helpers::owned_stream_claim_for_test(&plugin, &ctx).expect("committed provider");
    assert_eq!(
        provider, "openai",
        "must fall back to the eligible provider"
    );
    assert_eq!(
        ctx.metadata
            .get("ai_federation.streaming_provider_attempts")
            .map(String::as_str),
        Some("2")
    );
}

/// A second claim never re-routes an already committed provider request.
#[tokio::test]
async fn a_second_instance_does_not_reclaim_a_committed_stream() {
    let first = streaming_enabled_plugin();
    let second = streaming_enabled_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();

    assert!(matches!(
        first.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(test_helpers::owned_stream_claim_for_test(&first, &ctx).is_some());
    assert!(
        test_helpers::owned_stream_claim_for_test(&second, &ctx).is_none(),
        "the losing instance must not own the claim"
    );
    // A non-owner must not install a boundary header set either.
    let mut probe = json_headers();
    second.enforce_final_backend_header_policy(&ctx, &mut probe);
    assert!(!probe.contains_key("authorization"));
}

/// Non-streaming federation behavior is untouched by the streaming block.
#[tokio::test]
async fn non_streaming_requests_are_untouched_by_the_streaming_path() {
    let plugin = streaming_enabled_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let mut headers = json_headers();

    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        !test_helpers::has_provider_claim_for_test(&ctx),
        "a non-streaming request must never be claimed"
    );
    assert!(ctx.route_override_backend_host.is_none());
    assert!(!headers.contains_key("authorization"));
}

// --- SSE contract guard ----------------------------------------------------

async fn drive_guard(
    guard: &mut Box<dyn ResponseStreamInspector>,
    chunks: &[&str],
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    for chunk in chunks {
        match guard
            .on_chunk(&Bytes::copy_from_slice(chunk.as_bytes()))
            .await
        {
            ResponseStreamAction::Forward(bytes) => out.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                if let Some(bytes) = bytes {
                    out.extend_from_slice(&bytes);
                }
                return (out, true);
            }
        }
    }
    match guard.on_end().await {
        ResponseStreamAction::Forward(bytes) => {
            out.extend_from_slice(&bytes);
            (out, false)
        }
        ResponseStreamAction::Terminate(bytes) => {
            if let Some(bytes) = bytes {
                out.extend_from_slice(&bytes);
            }
            (out, true)
        }
    }
}

/// A well-formed stream is forwarded verbatim, in order, with its terminal usage
/// chunk intact — the first token is released before the stream ends, and the
/// provider's ORIGINAL terminal event is released verbatim at EOF, which is the
/// only point that proves it was the provider's last event.
#[tokio::test]
async fn sse_guard_forwards_events_incrementally_and_preserves_terminal_usage() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();
    let mut probe = test_helpers::SseGuardProbe::new(default_bytes);

    // Time to first token: the first complete event is released on its own
    // chunk, before any later byte exists.
    let (mut out, terminated) = probe
        .on_chunk(b"data: {\"choices\":[{\"delta\":{\"content\":\"He\"}}]}\n\n")
        .await;
    assert!(!terminated, "a well-formed event must not cut the stream");
    assert!(
        !out.is_empty(),
        "the first complete event must be released immediately"
    );

    for chunk in [
        "data: {\"choices\":[{\"delta\":{\"content\":\"llo\"}}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"total_tokens\":7}}\n\n",
    ] {
        let (bytes, terminated) = probe.on_chunk(chunk.as_bytes()).await;
        assert!(!terminated, "a well-formed event must not cut the stream");
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            chunk,
            "ordinary events are released verbatim as they complete"
        );
        out.extend_from_slice(&bytes);
    }

    // The terminal event is HELD rather than forwarded: a client following the
    // OpenAI contract may stop reading at `[DONE]`, so it may not see one until
    // upstream EOF proves nothing else is coming.
    let (held, terminated) = probe.on_chunk(b"data: [DONE]\n\n").await;
    assert!(!terminated, "a valid terminal must not cut the stream");
    assert!(
        held.is_empty(),
        "the terminal marker must not be released before EOF: {}",
        String::from_utf8_lossy(&held)
    );
    assert_eq!(
        probe.retained_bytes(),
        0,
        "no partial event is outstanding beside the held terminal"
    );
    assert_eq!(
        probe.retained_terminal_bytes(),
        "data: [DONE]\n\n".len(),
        "exactly the terminal event is retained"
    );

    // Clean EOF releases the provider's original terminal event verbatim.
    let (tail, terminated) = probe.on_end().await;
    assert!(!terminated, "a well-formed stream must not be truncated");
    let released = String::from_utf8(tail.clone()).unwrap();
    assert_eq!(released, "data: [DONE]\n\n");
    out.extend_from_slice(&tail);

    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("\"total_tokens\":7"),
        "usage must survive: {text}"
    );
    assert!(
        text.ends_with("data: [DONE]\n\n"),
        "terminal marker: {text}"
    );
    assert_eq!(text.matches("[DONE]").count(), 1);
}

/// A terminal event split across transport reads is reassembled, still held, and
/// released exactly once — verbatim — at EOF.
#[tokio::test]
async fn sse_guard_holds_a_split_terminal_event_until_eof() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();
    let mut probe = test_helpers::SseGuardProbe::new(default_bytes);

    let (out, terminated) = probe.on_chunk(b"data: [DO").await;
    assert!(!terminated);
    assert!(out.is_empty(), "a partial event must not be released");

    let (out, terminated) = probe.on_chunk(b"NE]\n\n").await;
    assert!(!terminated);
    assert!(
        out.is_empty(),
        "a reassembled terminal event is still held until EOF: {}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(probe.retained_bytes(), 0);
    assert_eq!(
        probe.retained_terminal_bytes(),
        "data: [DONE]\n\n".len(),
        "the reassembled terminal event is the whole retained state"
    );

    let (tail, terminated) = probe.on_end().await;
    assert!(!terminated, "a split terminal completes cleanly");
    assert_eq!(String::from_utf8(tail).unwrap(), "data: [DONE]\n\n");
}

/// A partial event that arrives across reads is held, not released early.
#[tokio::test]
async fn sse_guard_holds_partial_events_until_complete() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);

    match guard
        .on_chunk(&Bytes::from_static(b"data: {\"choices\":[{\"del"))
        .await
    {
        ResponseStreamAction::Forward(bytes) => {
            assert!(bytes.is_empty(), "a partial event must not be released")
        }
        other => panic!("expected hold, got {other:?}"),
    }
    let (out, terminated) = drive_guard(
        &mut guard,
        &["ta\":{\"content\":\"hi\"}}]}\n\n", "data: [DONE]\n\n"],
    )
    .await;
    assert!(!terminated);
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("data: {\"choices\":[{\"delta\""), "{text}");
}

/// Exactly one terminal marker may reach the client, and because the marker is
/// withheld until EOF, a DUPLICATE marker and any data after the marker fail
/// closed with ZERO `[DONE]` reaching the client — the documented behavior in
/// `docs/plugins.md` and the changelog. A normal OpenAI client is allowed to
/// stop reading at `[DONE]`, so releasing one and appending an error afterwards
/// would let it accept a completion the gateway went on to refuse.
#[tokio::test]
async fn sse_guard_enforces_exactly_one_terminal_marker() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();

    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) = drive_guard(
        &mut guard,
        &[
            "data: {\"a\":1}\n\n",
            "data: [DONE]\n\n",
            "data: [DONE]\n\n",
        ],
    )
    .await;
    assert!(
        terminated,
        "a duplicated terminal marker must fail closed, not be silently dropped"
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.matches("[DONE]").count(),
        0,
        "no completion marker may reach the client on a duplicate: {text}"
    );
    assert!(text.contains("event: error"), "{text}");
    assert!(
        text.starts_with("data: {\"a\":1}\n\n"),
        "events released before the terminal are still delivered: {text}"
    );

    // Same violation inside ONE transport chunk: refused by event admission
    // rather than by the next-chunk guard.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let one_chunk = ["data: [DONE]\n\ndata: [DONE]\n\n"];
    let (out, terminated) = drive_guard(&mut guard, &one_chunk).await;
    assert!(
        terminated,
        "a duplicated terminal marker in one chunk must fail closed"
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("[DONE]").count(), 0, "{text}");
    assert!(text.contains("event: error"), "{text}");

    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) = drive_guard(
        &mut guard,
        &["data: [DONE]\n\n", "data: {\"smuggled\":true}\n\n"],
    )
    .await;
    assert!(
        terminated,
        "data after the terminal marker must fail closed"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("smuggled"),
        "post-terminal data leaked: {text}"
    );
    assert_eq!(
        text.matches("[DONE]").count(),
        0,
        "no completion marker may reach the client on post-terminal data: {text}"
    );
    assert!(text.contains("upstream_error"), "{text}");
}

/// NOTHING may follow the retained terminal event — not a comment, not a
/// trailing partial line, not an oversized block, not undecidable bytes. Each is
/// refused BEFORE `[DONE]` is released, so the client sees the gateway-authored
/// error and no completion marker at all.
#[tokio::test]
async fn sse_guard_fails_closed_on_any_provider_bytes_after_the_terminal() {
    let (default_bytes, min_bytes, _, _) = test_helpers::streaming_bounds_for_test();

    // A keep-alive comment carries no data, but it is still provider output past
    // a completion the provider itself framed.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let chunks = ["data: [DONE]\n\n", ": keep-alive\n\n"];
    let (out, terminated) = drive_guard(&mut guard, &chunks).await;
    assert!(
        terminated,
        "a non-data event after the terminal marker must fail closed"
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("[DONE]").count(), 0, "{text}");
    assert!(
        text.contains("after the terminal completion marker"),
        "{text}"
    );

    // Bytes that never complete an event are refused as soon as they arrive, so
    // the terminal is never held beside a partial event while awaiting EOF.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let chunks = ["data: [DONE]\n\ndata: {\"partial\""];
    let (out, terminated) = drive_guard(&mut guard, &chunks).await;
    assert!(
        terminated,
        "a partial event after the terminal marker must fail closed"
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("[DONE]").count(), 0, "{text}");
    assert!(!text.contains("partial"), "provider bytes leaked: {text}");

    // An oversized block after the marker is refused by the ceiling, still with
    // no completion marker and no echoed provider bytes.
    let mut guard = test_helpers::sse_guard_for_test(min_bytes);
    let filler = "A".repeat(min_bytes + 1024);
    let oversized = format!("data: [DONE]\n\ndata: {filler}\n\n");
    let chunks = [oversized.as_str()];
    let (out, terminated) = drive_guard(&mut guard, &chunks).await;
    assert!(
        terminated,
        "an oversized event after the terminal marker must fail closed"
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("[DONE]").count(), 0, "{text}");
    assert!(text.contains("oversized"), "{text}");
    assert!(!text.contains("AAAA"), "provider bytes leaked: {text}");

    // Undecidable bytes after the marker: still refused with the terminal held.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let ResponseStreamAction::Forward(held) = guard
        .on_chunk(&Bytes::from_static(b"data: [DONE]\n\n"))
        .await
    else {
        panic!("a valid terminal event must be held, not terminate the stream");
    };
    assert!(
        held.is_empty(),
        "the terminal marker must not be released before EOF"
    );
    let mut hostile = b"data: ".to_vec();
    hostile.extend_from_slice(&[0xff, 0xfe, 0xfd]);
    hostile.extend_from_slice(b"\n\n");
    let action = guard.on_chunk(&Bytes::copy_from_slice(&hostile)).await;
    let ResponseStreamAction::Terminate(Some(bytes)) = action else {
        panic!("post-terminal undecidable bytes must terminate the stream, got {action:?}");
    };
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!text.contains("[DONE]"), "{text}");
    assert!(
        text.contains("after the terminal completion marker"),
        "{text}"
    );
    assert!(!text.contains('\u{fffd}'), "provider bytes leaked: {text}");
}

/// SSE concatenates every `data` line of one event, so `data: [DONE]` followed
/// by another data line is NOT the terminal event and must not pass as
/// completion (root finding 6).
#[tokio::test]
async fn sse_guard_rejects_a_terminal_marker_with_extra_data_lines() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();

    // The combined payload is "[DONE]\n{...}", which is ordinary data. It is
    // forwarded as data, so the stream is still missing a real terminal marker
    // and must be reported as truncated at EOF rather than completed.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) =
        drive_guard(&mut guard, &["data: [DONE]\ndata: {\"smuggled\":1}\n\n"]).await;
    assert!(
        terminated,
        "a multi-data event containing [DONE] must not complete the stream"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("before the terminal completion marker"),
        "expected a truncation terminal, got: {text}"
    );

    // A real terminal event after it is still accepted exactly once.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) = drive_guard(
        &mut guard,
        &["data: [DONE]\ndata: {\"a\":1}\n\n", "data: [DONE]\n\n"],
    )
    .await;
    assert!(!terminated, "the real terminal event completes the stream");
    let text = String::from_utf8(out).unwrap();
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");

    // Extra whitespace is not the marker either: the spec strips exactly one
    // leading space from a data value.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (_, terminated) = drive_guard(&mut guard, &["data:  [DONE]\n\n"]).await;
    assert!(terminated, "'data:  [DONE]' is not the terminal marker");
}

/// CR, LF, CRLF, and the legal mixed blank-line forms all delimit events.
#[tokio::test]
async fn sse_guard_handles_cr_lf_and_crlf_event_boundaries() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();

    for terminator in ["\n\n", "\r\n\r\n", "\r\r", "\r\n\n", "\n\r\n"] {
        let mut guard = test_helpers::sse_guard_for_test(default_bytes);
        let stream = format!("data: {{\"a\":1}}{terminator}data: [DONE]{terminator}");
        let (out, terminated) = drive_guard(&mut guard, &[&stream]).await;
        assert!(
            !terminated,
            "terminator {terminator:?} must delimit a complete stream"
        );
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, stream, "events must be relayed verbatim and in order");
    }

    // A boundary split across transport reads is still recognized.
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) = drive_guard(
        &mut guard,
        &["data: {\"a\":1}\r", "\n\r\ndata: [DONE]\r\n\r\n"],
    )
    .await;
    assert!(!terminated, "a split CRLFCRLF boundary must be recognized");
    let text = String::from_utf8(out).unwrap();
    assert!(text.ends_with("data: [DONE]\r\n\r\n"), "{text}");
}

/// A non-UTF-8 event is structurally undecidable, so it fails closed instead of
/// being forwarded.
#[tokio::test]
async fn sse_guard_fails_closed_on_non_utf8_event() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let mut chunk = b"data: ".to_vec();
    chunk.extend_from_slice(&[0xff, 0xfe, 0xfd]);
    chunk.extend_from_slice(b"\n\n");
    let action = guard.on_chunk(&Bytes::copy_from_slice(&chunk)).await;
    let ResponseStreamAction::Terminate(Some(bytes)) = action else {
        panic!("a non-UTF-8 event must terminate the stream, got {action:?}");
    };
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("malformed"), "{text}");
    assert!(!text.contains('\u{fffd}'), "provider bytes leaked: {text}");
}

/// A truncated stream (clean EOF with no terminal marker) fails closed with one
/// gateway-authored error event and never a success-shaped terminal marker.
#[tokio::test]
async fn sse_guard_fails_closed_on_truncated_stream() {
    let (default_bytes, _, _, _) = test_helpers::streaming_bounds_for_test();
    let mut guard = test_helpers::sse_guard_for_test(default_bytes);
    let (out, terminated) = drive_guard(&mut guard, &["data: {\"a\":1}\n\n"]).await;
    assert!(terminated);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("event: error"), "{text}");
    assert!(
        !text.contains("[DONE]"),
        "a truncated stream is not complete: {text}"
    );
}

/// An event larger than the configured ceiling fails closed instead of growing
/// the carry buffer without bound, and never echoes provider bytes.
#[tokio::test]
async fn sse_guard_fails_closed_on_oversized_event() {
    let (_, min_bytes, _, _) = test_helpers::streaming_bounds_for_test();
    let mut guard = test_helpers::sse_guard_for_test(min_bytes);
    let oversized = format!("data: {}", "A".repeat(min_bytes + 1024));
    let (out, terminated) = drive_guard(&mut guard, &[&oversized]).await;
    assert!(terminated, "oversized event must fail closed");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("oversized"), "{text}");
    assert!(!text.contains("AAAA"), "provider bytes leaked: {text}");
}

/// An oversized event that arrives COMPLETE (terminator included) is refused
/// too: draining a complete event before checking the ceiling would forward it
/// (root finding 5).
#[tokio::test]
async fn sse_guard_refuses_a_complete_oversized_event() {
    let (_, min_bytes, _, _) = test_helpers::streaming_bounds_for_test();
    let mut guard = test_helpers::sse_guard_for_test(min_bytes);
    let oversized = format!("data: {}\n\n", "A".repeat(min_bytes + 1024));
    let (out, terminated) = drive_guard(&mut guard, &[&oversized]).await;
    assert!(
        terminated,
        "a complete oversized event must be refused, not forwarded"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("oversized"), "{text}");
    assert!(!text.contains("AAAA"), "provider bytes leaked: {text}");
}

/// Retained state never exceeds the ceiling even for a single hostile transport
/// chunk far larger than it, and many events in one chunk are all released in
/// order without a quadratic front-drain (root finding 5).
#[tokio::test]
async fn sse_guard_retained_state_is_bounded_and_release_is_linear() {
    let (_, min_bytes, _, _) = test_helpers::streaming_bounds_for_test();

    // One hostile chunk, 64x the ceiling, with no event terminator at all.
    let mut probe = test_helpers::SseGuardProbe::new(min_bytes);
    let hostile = vec![b'A'; min_bytes * 64];
    let (out, terminated) = probe.on_chunk(&hostile).await;
    assert!(
        terminated,
        "an unterminated oversized event must fail closed"
    );
    assert_eq!(
        probe.retained_bytes(),
        0,
        "refused bytes must not stay retained"
    );
    assert!(
        probe.retained_capacity() <= min_bytes,
        "refusal must not leave an over-ceiling allocation: {}",
        probe.retained_capacity()
    );
    assert!(!String::from_utf8_lossy(&out).contains("AAAA"));

    // 2,000 complete events in ONE chunk: all released, in order, and nothing
    // is retained afterwards.
    let mut probe = test_helpers::SseGuardProbe::new(min_bytes);
    let mut many = String::new();
    for index in 0..2_000 {
        many.push_str(&format!("data: {{\"i\":{index}}}\n\n"));
    }
    let events = many.clone();
    many.push_str("data: [DONE]\n\n");
    let (out, terminated) = probe.on_chunk(many.as_bytes()).await;
    assert!(!terminated, "a well-formed batch must not be cut");
    assert_eq!(
        String::from_utf8(out).unwrap(),
        events,
        "every event but the held terminal is released in order"
    );
    assert_eq!(probe.retained_bytes(), 0);
    assert_eq!(
        probe.retained_terminal_bytes(),
        "data: [DONE]\n\n".len(),
        "retained state after a 2,000-event chunk is exactly the terminal event"
    );
    let (tail, terminated) = probe.on_end().await;
    assert!(!terminated, "the batch ended with a valid terminal marker");
    assert_eq!(String::from_utf8(tail).unwrap(), "data: [DONE]\n\n");
}

// --- Streaming lifecycle: concurrency, circuit, model, timeouts, headers ----

fn streaming_plugin_with(config: Value) -> ai_federation::AiFederation {
    ai_federation::AiFederation::new(&config, create_test_http_client())
        .expect("streaming config should be valid")
}

fn streaming_body(model: &str) -> Value {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    })
}

fn openai_provider(extra: Value) -> Value {
    let mut provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"]
    });
    if let (Some(base), Some(extra)) = (provider.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    provider
}

async fn claim_stream(
    plugin: &ai_federation::AiFederation,
    body: &Value,
) -> (RequestContext, HashMap<String, String>, PluginResult) {
    let mut ctx = post_json_ctx(body);
    let mut headers = json_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (ctx, headers, result)
}

fn reject_status(result: &PluginResult) -> Option<(u16, String)> {
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => Some((*status_code, String::from_utf8_lossy(body).to_string())),
        _ => None,
    }
}

fn event_stream_response_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    headers
}

fn placeholder_proxy() -> ferrum_edge::config::types::Proxy {
    serde_json::from_value(json!({
        "id": "proxy-1",
        "namespace": "default",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("minimal proxy should deserialize")
}

/// `max_concurrent_requests` covers the streaming route too (root finding 1):
/// a claimed stream takes exactly one non-queuing permit, holds it past the
/// response headers, and returns it exactly once at terminal completion.
#[tokio::test]
async fn streaming_claim_consumes_and_returns_one_concurrency_permit() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "providers": [openai_provider(json!({}))]
    }));
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);

    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        0,
        "a claimed stream must hold a permit"
    );

    // Non-queuing: the second stream is refused immediately with the same
    // diagnostic the buffered path uses.
    let (second_ctx, _second_headers, second) =
        claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    let (status, body) = reject_status(&second).expect("expected a rejection");
    assert_eq!(status, 503);
    assert!(body.contains("provider_concurrency_exhausted"), "{body}");
    assert!(
        !test_helpers::has_provider_claim_for_test(&second_ctx),
        "a refused stream must not leave a claim behind"
    );

    // Response headers alone are not terminal proof, so the permit stays held.
    let mut response_headers = event_stream_response_headers();
    let after = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 0);
    assert_eq!(test_helpers::stream_outcome_for_test(&plugin, &ctx), None);

    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("a claimed 2xx event stream installs the guard");
    let (_out, terminated) =
        drive_guard(&mut inspector, &["data: {\"a\":1}\n\n", "data: [DONE]\n\n"]).await;
    assert!(!terminated);
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        1,
        "terminal completion must return the permit"
    );
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("succeeded")
    );

    // Dropping the inspector and the request afterwards must not double-release.
    drop(inspector);
    drop(ctx);
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);
}

/// Cancellation before any response byte — a dropped request context — returns
/// the permit without scoring the provider circuit.
#[tokio::test]
async fn streaming_permit_is_returned_on_pre_header_cancellation() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 2,
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30}
        }))]
    }));

    let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);

    drop(ctx);
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        2,
        "a cancelled stream must return its permit"
    );
    // A closed circuit must not have been opened by a cancellation.
    let (again, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    drop(again);
}

/// A fail-closed final-body rejection hands the reservation back at once rather
/// than holding it for the rest of the request.
#[tokio::test]
async fn streaming_permit_is_returned_on_final_body_rejection() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "providers": [openai_provider(json!({}))]
    }));
    let body = streaming_body("gpt-4o");
    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 0);

    // Destination drift after the claim.
    ctx.route_override_backend_host = Some("attacker.example".to_string());
    let refused = plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &headers,
            serde_json::to_vec(&body).unwrap().as_slice(),
        )
        .await;
    let (status, text) = reject_status(&refused).expect("destination drift must fail closed");
    assert_eq!(status, 500);
    assert!(text.contains("provider_policy_violation"), "{text}");
    assert!(!text.contains("attacker.example"), "value echoed: {text}");
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        1,
        "a pre-dispatch rejection must release the permit immediately"
    );
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("released"),
        "a gateway-side refusal is not a provider verdict"
    );
}

/// Provider circuit admission is real on the streaming route (root finding 2):
/// a half-open circuit grants exactly ONE concurrent probe.
#[tokio::test]
async fn streaming_half_open_admits_exactly_one_probe() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 8,
        "fallback_enabled": false,
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30, "success_threshold": 1}
        }))]
    }));
    assert!(test_helpers::open_and_cool_down_circuit_for_test(
        &plugin, 0
    ));

    let (mut first, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true),
        "the committed stream must hold the single half-open probe"
    );

    let (_second, _headers, second) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    let (status, text) = reject_status(&second).expect("a concurrent probe must be refused");
    assert_eq!(status, 503);
    assert!(text.contains("provider_circuit_open"), "{text}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true),
        "the refused request must not have taken or released the probe"
    );

    // The probe resolves only on terminal proof, and a success closes the
    // circuit so the next request is admitted normally.
    let mut response_headers = event_stream_response_headers();
    let after = plugin
        .after_proxy(&mut first, 200, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true),
        "a 2xx header alone must not resolve the probe"
    );

    let mut inspector = plugin
        .response_stream_inspector(&first, 200, Some("text/event-stream"))
        .expect("guard");
    let (_out, terminated) = drive_guard(&mut inspector, &["data: [DONE]\n\n"]).await;
    assert!(!terminated);
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(false),
        "terminal proof must resolve the probe exactly once"
    );
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &first),
        Some("succeeded")
    );
}

/// The streaming claim publishes the same circuit metadata as the buffered
/// loop (issue #7125): a skipped open provider counts in
/// `ai_federation_circuit_open_skips`, and the committed provider, not the
/// skipped one, is the last circuit seen.
#[tokio::test]
async fn streaming_claim_records_skip_and_committed_circuit_metadata() {
    let breaker = json!({"failure_threshold": 1, "cooldown_seconds": 30, "success_threshold": 1});
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "fallback_enabled": true,
        "providers": [
            openai_provider(json!({"name": "first", "circuit_breaker": breaker})),
            openai_provider(json!({"name": "second", "circuit_breaker": breaker}))
        ]
    }));
    assert!(test_helpers::open_circuit_for_test(&plugin, 0));

    let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let meta = |key: &str| ctx.metadata.get(key).map(String::as_str);
    assert_eq!(meta("ai_federation_circuit_open_skips"), Some("1"));
    assert_eq!(meta("ai_federation_circuit_last_provider"), Some("second"));
    assert_eq!(meta("ai_federation_circuit_last_state"), Some("closed"));
    assert_eq!(meta("ai_federation_circuit_half_open_probes"), None);
    drop(ctx);

    // A committed half-open probe is visible too.
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "fallback_enabled": false,
        "providers": [openai_provider(json!({"circuit_breaker": breaker}))]
    }));
    assert!(test_helpers::open_and_cool_down_circuit_for_test(
        &plugin, 0
    ));
    let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let meta = |key: &str| ctx.metadata.get(key).map(String::as_str);
    assert_eq!(meta("ai_federation_circuit_last_provider"), Some("openai"));
    assert_eq!(
        meta("ai_federation_circuit_last_state"),
        Some("half_open_probe")
    );
    assert_eq!(meta("ai_federation_circuit_half_open_probes"), Some("1"));
    assert_eq!(meta("ai_federation_circuit_open_skips"), None);
}

/// Cancelling a half-open probe frees the single slot without scoring it.
#[tokio::test]
async fn streaming_cancellation_frees_the_half_open_probe_slot() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "fallback_enabled": false,
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30, "success_threshold": 1}
        }))]
    }));
    assert!(test_helpers::open_and_cool_down_circuit_for_test(
        &plugin, 0
    ));

    let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true)
    );

    drop(ctx);
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(false),
        "cancellation must free the probe slot"
    );

    // The slot is genuinely reusable.
    let (next, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    drop(next);
}

/// Circuit outcomes match the buffered path exactly: a configured fallback
/// status and a redirect are failures, an ordinary non-fallback 4xx is not, and
/// an unusable 2xx representation is (root finding 2).
///
/// Non-2xx verdicts are staged at headers and applied at body termination so the
/// concurrency permit covers the whole error body.
#[tokio::test]
async fn streaming_circuit_outcome_matches_the_buffered_status_policy() {
    async fn outcome_for(status: u16, content_type: &str) -> (Option<&'static str>, Option<u16>) {
        let plugin = streaming_plugin_with(json!({
            "streaming": {"enabled": true},
            "fallback_on_status_codes": [429],
            "providers": [openai_provider(json!({
                "circuit_breaker": {"failure_threshold": 3, "cooldown_seconds": 30}
            }))]
        }));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = HashMap::new();
        response_headers.insert("content-type".to_string(), content_type.to_string());
        let after = plugin
            .after_proxy(&mut ctx, status, &mut response_headers)
            .await;
        let rejected = reject_status(&after).map(|(status, _)| status);
        if rejected.is_none() && !(200..300).contains(&status) {
            // Non-2xx is staged until the body ends.
            assert_eq!(
                test_helpers::stream_outcome_for_test(&plugin, &ctx),
                None,
                "non-2xx headers must not resolve the reservation early"
            );
            plugin
                .on_response_stream_terminated(&mut ctx, status, &BodyOutcome::success(0))
                .await;
        }
        (
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            rejected,
        )
    }

    assert_eq!(
        outcome_for(404, "application/json").await,
        (Some("succeeded"), None),
        "an ordinary non-fallback 4xx is a provider that answered"
    );
    assert_eq!(
        outcome_for(429, "application/json").await,
        (Some("failed"), None),
        "a configured fallback status is a provider fault"
    );
    assert_eq!(
        outcome_for(302, "text/html").await,
        (Some("failed"), None),
        "a redirect is a provider fault, exactly as on the buffered path"
    );
    assert_eq!(
        outcome_for(200, "application/json").await,
        (Some("failed"), Some(502)),
        "a 2xx that is not an event stream is a refused provider representation"
    );
}

/// Ordinary non-2xx holds the concurrency permit past response headers and
/// returns it exactly once when the streamed error body ends.
#[tokio::test]
async fn streaming_non_2xx_holds_permit_until_body_termination() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "fallback_on_status_codes": [429],
        "providers": [openai_provider(json!({}))]
    }));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 0);

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let after = plugin
        .after_proxy(&mut ctx, 404, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        0,
        "non-2xx headers must keep the whole-response concurrency permit"
    );
    assert_eq!(test_helpers::stream_outcome_for_test(&plugin, &ctx), None);
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("succeeded"),
        "ordinary non-fallback 4xx is staged as provider success"
    );
    assert!(
        plugin
            .response_stream_inspector(&ctx, 404, Some("application/json"))
            .is_none(),
        "non-2xx must not install the SSE contract guard"
    );

    // A second claim is still refused while the error body is in flight.
    let (_second, _headers, second) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    let (status, body) = reject_status(&second).expect("capacity must stay exhausted");
    assert_eq!(status, 503);
    assert!(body.contains("provider_concurrency_exhausted"), "{body}");

    plugin
        .on_response_stream_terminated(&mut ctx, 404, &BodyOutcome::success(32))
        .await;
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        1,
        "error-body termination must return the permit exactly once"
    );
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("succeeded")
    );
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        None,
        "staging is consumed by the single resolve"
    );

    // Terminal hook is exact-once: a second termination must not double-score.
    plugin
        .on_response_stream_terminated(&mut ctx, 404, &BodyOutcome::success(32))
        .await;
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("succeeded")
    );
}

/// Fallback / redirect non-2xx statuses stage a failure and apply it at body end.
#[tokio::test]
async fn streaming_fallback_non_2xx_stages_failure_until_body_end() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "fallback_on_status_codes": [429],
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30}
        }))]
    }));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let after = plugin
        .after_proxy(&mut ctx, 429, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 0);
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("failed")
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(true),
        "headers alone must not open the circuit yet"
    );

    plugin
        .on_response_stream_terminated(&mut ctx, 429, &BodyOutcome::success(8))
        .await;
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("failed")
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(false),
        "fallback status must open the circuit exactly once at body end"
    );
}

/// Client disconnect after non-2xx headers releases capacity and preserves the
/// already-known provider verdict instead of converting it to Released.
#[tokio::test]
async fn streaming_non_2xx_client_disconnect_preserves_staged_provider_verdict() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 2,
        "fallback_enabled": false,
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30, "success_threshold": 1}
        }))]
    }));
    assert!(test_helpers::open_and_cool_down_circuit_for_test(
        &plugin, 0
    ));

    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true)
    );

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let after = plugin
        .after_proxy(&mut ctx, 404, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 1);
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("succeeded")
    );
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true),
        "probe stays reserved while the non-2xx body is still live"
    );

    // Client gone after headers: Drop must apply the staged success, not Released.
    drop(ctx);
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        2,
        "disconnect must return the concurrency permit"
    );
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(false)
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(true),
        "staged ordinary 4xx must close the half-open probe as success, not release it"
    );

    // The closed circuit admits a normal claim again.
    let (next, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    drop(next);
}

/// A truncated body is a provider FAILURE even though the headers were a 2xx.
#[tokio::test]
async fn streaming_truncation_scores_a_circuit_failure_after_a_2xx_header() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30}
        }))]
    }));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = event_stream_response_headers();
    let after = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");

    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
        .expect("guard");
    let (out, terminated) = drive_guard(&mut inspector, &["data: {\"a\":1}\n\n"]).await;
    assert!(
        terminated,
        "a stream without a terminal marker is truncated"
    );
    assert!(!String::from_utf8_lossy(&out).contains("[DONE]"));
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("failed")
    );
}

/// One event over the ceiling is the size of an answer, not a provider fault.
/// The same event after the terminal marker breaks the stream contract.
#[tokio::test]
async fn streaming_oversized_event_is_neutral_before_the_terminal_marker() {
    let (_, min_bytes, _, _) = test_helpers::streaming_bounds_for_test();
    let oversized = format!("data: {}\n\n", "A".repeat(min_bytes + 1024));
    let after_terminal = format!("data: [DONE]\n\n{oversized}");
    for (body, outcome) in [(oversized, "released"), (after_terminal, "failed")] {
        let plugin = streaming_plugin_with(json!({
            "streaming": {"enabled": true, "max_event_bytes": min_bytes},
            "providers": [openai_provider(json!({
                "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30}
            }))]
        }));
        assert!(test_helpers::open_and_cool_down_circuit_for_test(
            &plugin, 0
        ));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let after = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        assert!(matches!(after, PluginResult::Continue), "{after:?}");

        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("guard");
        let (out, terminated) = drive_guard(&mut inspector, &[&body]).await;
        assert!(terminated, "an oversized event ends the stream");
        assert!(!String::from_utf8_lossy(&out).contains("[DONE]"));
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some(outcome)
        );
        assert_eq!(
            test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
            Some(false)
        );
    }
}

/// `model_mapping` / `default_model` reach the provider (root finding 3): the
/// claim owner rewrites the final provider-visible `model` and the final
/// revalidation then accepts, where the un-rewritten body is refused.
#[tokio::test]
async fn streaming_rewrites_the_provider_visible_model_from_model_mapping() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "model_mapping": {"gpt-4o": "gpt-4o-2024-11-20"}
        }))]
    }));
    let body = streaming_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();
    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("a configured mapping must rewrite the provider-visible model");
    let value: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(value["model"], "gpt-4o-2024-11-20");
    assert_eq!(value["stream"], true, "the stream flag must survive");

    let accepted = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &rewritten)
        .await;
    assert!(
        matches!(accepted, PluginResult::Continue),
        "the rewritten body must satisfy the final revalidation, got {accepted:?}"
    );

    // Without the rewrite this claim would be a deterministic fail-closed
    // rejection — the regression this repairs.
    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &original)
        .await;
    let (status, text) = reject_status(&refused).expect("an unmapped model must fail closed");
    assert_eq!(status, 400);
    assert!(text.contains("model_policy_violation"), "{text}");
    assert!(
        !text.contains("gpt-4o"),
        "the model must never be echoed: {text}"
    );
}

/// `default_model` is the same resolution path and is applied identically.
#[tokio::test]
async fn streaming_rewrites_the_provider_visible_model_from_default_model() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({"default_model": "gpt-4o-mini"}))]
    }));
    let body = streaming_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();
    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("default_model must rewrite the provider-visible model");
    let value: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(value["model"], "gpt-4o-mini");
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &rewritten)
            .await,
        PluginResult::Continue
    ));
}

/// With no mapping the body is left byte-identical: the rewrite costs nothing
/// on the ordinary path.
#[tokio::test]
async fn streaming_model_rewrite_is_skipped_when_the_generation_is_unchanged() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({}))]
    }));
    let body = streaming_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();
    let (mut ctx, headers, _) = claim_stream(&plugin, &body).await;
    assert!(
        plugin
            .transform_request_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "an unchanged generation must not be reserialized"
    );
}

/// A duplicate JSON member is NOT normalized away by the rewrite — collapsing it
/// would hand the provider an unambiguous body the gateway never proved — and
/// the final hook still fails it closed.
#[tokio::test]
async fn streaming_duplicate_json_members_are_not_rewritten_and_still_fail_closed() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "model_mapping": {"gpt-4o": "gpt-4o-2024-11-20"}
        }))]
    }));
    let raw = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}],"stream":true,"model":"gpt-4o"}"#;
    let mut ctx = post_json_ctx_with_raw_body(raw.to_string());
    let mut headers = json_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            raw.as_bytes(),
            Some("application/json"),
            &headers,
        )
        .await;
    assert!(
        rewritten.is_none(),
        "an ambiguous body must be left exactly as received"
    );

    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, raw.as_bytes())
        .await;
    let (status, text) = reject_status(&refused).expect("ambiguity must fail closed");
    assert_eq!(status, 400);
    assert!(text.contains("ambiguous duplicate JSON members"), "{text}");
}

/// A losing `ai_federation` instance never rewrites another owner's provider
/// body, even when both carry the same provider name.
#[tokio::test]
async fn a_losing_instance_does_not_rewrite_another_owners_stream_body() {
    let winner = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "model_mapping": {"gpt-4o": "winner-model"}
        }))]
    }));
    let loser = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "model_mapping": {"gpt-4o": "loser-model"}
        }))]
    }));

    let body = streaming_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();
    let (mut ctx, headers, result) = claim_stream(&winner, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    assert!(
        loser
            .transform_request_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "a non-owning instance must not rewrite the provider body"
    );
    let rewritten = winner
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("the owner rewrites");
    let value: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(value["model"], "winner-model");

    // The loser also stands down on every other claim-owned phase.
    assert!(matches!(
        loser
            .on_final_request_body_with_context(&mut ctx, &headers, &rewritten)
            .await,
        PluginResult::Continue
    ));
    assert!(
        loser
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .is_none()
    );
    assert!(test_helpers::stream_outcome_for_test(&loser, &ctx).is_none());
}

/// The SELECTED provider's dispatch budgets govern the streaming route, not the
/// placeholder proxy's (root finding 4), and they reach the effective proxy.
#[tokio::test]
async fn streaming_claim_applies_the_selected_provider_dispatch_budgets() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "connect_timeout_seconds": 3,
            "read_timeout_seconds": 600
        }))]
    }));
    assert_eq!(
        test_helpers::streaming_dispatch_budgets_for_test(&plugin, 0),
        Some((3_000, 600_000))
    );

    let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(ctx.route_override_backend_connect_timeout_ms, Some(3_000));
    assert_eq!(ctx.route_override_backend_read_timeout_ms, Some(600_000));

    // The placeholder proxy's defaults (5s connect / 30s whole-exchange) must be
    // replaced on the effective proxy the dispatch path actually uses.
    let base = placeholder_proxy();
    assert_eq!(base.backend_connect_timeout_ms, 5_000);
    assert_eq!(base.backend_read_timeout_ms, 30_000);
    let effective = ctx.apply_route_overrides(Arc::new(base));
    assert_eq!(effective.backend_connect_timeout_ms, 3_000);
    assert_eq!(effective.backend_read_timeout_ms, 600_000);
    assert_eq!(effective.backend_host, "api.openai.com");
    assert_eq!(effective.backend_port, 443);
}

/// `streaming.read_timeout_seconds` overrides the whole-exchange budget for
/// streams only, and `0` removes the gateway-imposed bound.
#[tokio::test]
async fn streaming_read_timeout_override_replaces_the_provider_budget() {
    let unbounded = streaming_plugin_with(json!({
        "streaming": {"enabled": true, "read_timeout_seconds": 0},
        "providers": [openai_provider(json!({"read_timeout_seconds": 60}))]
    }));
    assert_eq!(
        test_helpers::streaming_read_timeout_seconds_for_test(&unbounded),
        Some(0)
    );
    let (ctx, _headers, result) = claim_stream(&unbounded, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        ctx.route_override_backend_read_timeout_ms,
        Some(0),
        "0 removes the gateway-imposed whole-exchange bound"
    );
    let effective = ctx.apply_route_overrides(Arc::new(placeholder_proxy()));
    assert_eq!(effective.backend_read_timeout_ms, 0);

    let bounded = streaming_plugin_with(json!({
        "streaming": {"enabled": true, "read_timeout_seconds": 1800},
        "providers": [openai_provider(json!({"read_timeout_seconds": 60}))]
    }));
    let (ctx, _headers, _) = claim_stream(&bounded, &streaming_body("gpt-4o")).await;
    assert_eq!(ctx.route_override_backend_read_timeout_ms, Some(1_800_000));
}

/// The committed dispatch budgets are part of the destination witness, so a
/// later plugin cannot re-time the credential-bearing request.
#[tokio::test]
async fn streaming_dispatch_budget_drift_fails_the_destination_witness() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({}))]
    }));
    let body = streaming_body("gpt-4o");
    let bytes = serde_json::to_vec(&body).unwrap();
    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    ctx.route_override_backend_connect_timeout_ms = Some(1);
    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &bytes)
        .await;
    let (status, text) = reject_status(&refused).expect("budget drift must fail closed");
    assert_eq!(status, 500);
    assert!(text.contains("destination changed"), "{text}");
}

/// The combined IETF `RateLimit` field is relayed exactly like the split
/// `RateLimit-*` fields it summarizes, so a client never sees half of the
/// provider's quota report.
#[test]
fn provider_stream_response_relays_combined_and_split_ratelimit_fields() {
    let mut headers = HashMap::new();
    headers.insert("RateLimit".to_string(), "\"tokens\";r=0;t=6".to_string());
    headers.insert("ratelimit-remaining".to_string(), "0".to_string());
    headers.insert(
        "RateLimit-Policy".to_string(),
        "\"tokens\";q=900".to_string(),
    );
    headers.insert("ratelimiter".to_string(), "provider".to_string());

    test_helpers::reduce_provider_stream_response_headers_for_test(&mut headers);

    assert_eq!(
        headers.get("ratelimit").map(String::as_str),
        Some("\"tokens\";r=0;t=6")
    );
    assert_eq!(
        headers.get("ratelimit-remaining").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        headers.get("ratelimit-policy").map(String::as_str),
        Some("\"tokens\";q=900")
    );
    assert!(
        !headers.contains_key("ratelimiter"),
        "only the exact combined field is allowlisted: {headers:?}"
    );
}

/// Provider response headers on a claimed stream are reduced to the bounded
/// safe set (root finding 7). Hostile third-party metadata never reaches the
/// client.
#[test]
fn provider_stream_response_headers_are_reduced_to_the_bounded_safe_set() {
    let mut headers = HashMap::new();
    for (name, value) in [
        ("Set-Cookie", "sid=abc; Path=/; HttpOnly"),
        ("location", "https://attacker.example/"),
        ("www-authenticate", "Basic realm=\"provider\""),
        ("proxy-authenticate", "Basic realm=\"provider\""),
        ("etag", "\"v1\""),
        ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ("content-digest", "sha-256=:deadbeef:"),
        ("digest", "SHA-256=deadbeef"),
        ("alt-svc", "h3=\":443\""),
        ("link", "<https://attacker.example/>; rel=preconnect"),
        ("transfer-encoding", "chunked"),
        ("connection", "keep-alive"),
        ("vary", "Origin"),
        ("server", "provider/1.0"),
        ("x-provider-internal", "leaky"),
        ("retry-after", "3"),
        ("x-ratelimit-remaining-requests", "9"),
        ("openai-request-id", "req_abc"),
        ("Content-Type", "text/event-stream"),
        ("content-length", "12"),
    ] {
        headers.insert(name.to_string(), value.to_string());
    }
    // Over-long and control-character values are refused even on allowlisted
    // names.
    headers.insert("x-ratelimit-huge".to_string(), "z".repeat(4096));
    headers.insert(
        "x-ratelimit-injected".to_string(),
        "1\r\nX-Injected: yes".to_string(),
    );

    test_helpers::reduce_provider_stream_response_headers_for_test(&mut headers);

    for dropped in [
        "set-cookie",
        "location",
        "www-authenticate",
        "proxy-authenticate",
        "etag",
        "last-modified",
        "content-digest",
        "digest",
        "alt-svc",
        "link",
        "transfer-encoding",
        "connection",
        "vary",
        "server",
        "x-provider-internal",
        "x-ratelimit-huge",
        "x-ratelimit-injected",
    ] {
        assert!(
            !headers.contains_key(dropped),
            "'{dropped}' survived the origin reduction: {headers:?}"
        );
    }
    assert_eq!(headers.get("retry-after").map(String::as_str), Some("3"));
    assert_eq!(
        headers
            .get("x-ratelimit-remaining-requests")
            .map(String::as_str),
        Some("9")
    );
    assert_eq!(
        headers.get("openai-request-id").map(String::as_str),
        Some("req_abc")
    );
    // Representation fields survive so `after_proxy` can still decide on them.
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some("12")
    );
    assert!(
        headers
            .keys()
            .all(|name| !name.chars().any(|c| c.is_ascii_uppercase())),
        "names must be normalized: {headers:?}"
    );
}

/// Two case variants of one allowlisted name cannot both survive as an
/// ambiguous duplicate.
#[test]
fn provider_stream_response_headers_collapse_case_variant_duplicates() {
    let mut headers = HashMap::new();
    headers.insert("Retry-After".to_string(), "9".to_string());
    headers.insert("retry-after".to_string(), "3".to_string());
    test_helpers::reduce_provider_stream_response_headers_for_test(&mut headers);
    assert_eq!(headers.len(), 1, "{headers:?}");
    assert_eq!(headers.get("retry-after").map(String::as_str), Some("3"));
}

/// `after_proxy` authors the client-visible representation of a relayed 2xx.
#[tokio::test]
async fn streaming_after_proxy_authors_the_event_stream_representation() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({}))]
    }));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "text/event-stream; charset=utf-8".to_string(),
    );
    response_headers.insert("content-length".to_string(), "999".to_string());
    let after = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        response_headers.get("cache-control").map(String::as_str),
        Some("no-cache")
    );
    assert!(!response_headers.contains_key("content-length"));
}

/// The reduction runs BEFORE the `after_proxy` chain, so gateway response
/// plugins on both sides of `ai_federation`'s priority still decorate normally.
#[tokio::test]
async fn origin_header_reduction_precedes_gateway_response_decorations() {
    let federation: Arc<dyn Plugin> = Arc::new(streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({}))]
    })));
    let early: Arc<dyn Plugin> = Arc::new(ResponseDecorator {
        priority: 100,
        name: "x-early-gateway",
    });
    let late: Arc<dyn Plugin> = Arc::new(ResponseDecorator {
        priority: 4090,
        name: "x-late-gateway",
    });
    let plugins = vec![
        Arc::clone(&early),
        Arc::clone(&federation),
        Arc::clone(&late),
    ];

    let mut ctx = post_json_ctx(&streaming_body("gpt-4o"));
    let mut request_headers = json_headers();
    let claim = federation
        .before_proxy(&mut ctx, &mut request_headers)
        .await;
    assert!(matches!(claim, PluginResult::Continue), "{claim:?}");

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    response_headers.insert("set-cookie".to_string(), "sid=abc".to_string());
    response_headers.insert("x-provider-internal".to_string(), "leaky".to_string());

    let rejected = ferrum_edge::_test_support::run_after_proxy_hooks_for_test(
        &plugins,
        &mut ctx,
        200,
        &mut response_headers,
    )
    .await;
    assert!(!rejected, "a well-formed event stream must not be rejected");

    assert!(
        !response_headers.contains_key("set-cookie"),
        "provider cookie survived: {response_headers:?}"
    );
    assert!(!response_headers.contains_key("x-provider-internal"));
    assert_eq!(
        response_headers.get("x-early-gateway").map(String::as_str),
        Some("1"),
        "a gateway decorator at a LOWER priority must survive: {response_headers:?}"
    );
    assert_eq!(
        response_headers.get("x-late-gateway").map(String::as_str),
        Some("1"),
        "a gateway decorator at a HIGHER priority must survive: {response_headers:?}"
    );
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
}

// --- Reload / update / delete acceptance (root finding 8) ------------------

fn federation_cache_config(
    enabled: bool,
    plugin_config: Value,
) -> ferrum_edge::config::types::GatewayConfig {
    serde_json::from_value(json!({
        "version": "1",
        "proxies": [{
            "id": "proxy-1",
            "namespace": "default",
            "listen_path": "/",
            "backend_host": "backend.local",
            "backend_port": 8080,
            "plugins": [{"plugin_config_id": "fed-1"}]
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "fed-1",
            "namespace": "default",
            "plugin_name": "ai_federation",
            "scope": "proxy",
            "proxy_id": "proxy-1",
            "enabled": enabled,
            "config": plugin_config
        }]
    }))
    .expect("federation cache config should deserialize")
}

fn streaming_generation(provider_type: &str, api_key: &str) -> Value {
    json!({
        "streaming": {"enabled": true},
        "providers": [{
            "name": "primary",
            "provider_type": provider_type,
            "api_key": api_key,
            "model_patterns": ["gpt-*"]
        }]
    })
}

fn federation_plugin_from(cache: &PluginCache) -> Arc<dyn Plugin> {
    cache
        .get_plugins("default", "proxy-1")
        .iter()
        .find(|plugin| plugin.name() == "ai_federation")
        .cloned()
        .expect("the cache generation should carry an ai_federation instance")
}

/// A published plugin-cache generation changes the streaming provider and
/// credential for NEW requests, while an in-flight stream stays pinned to the
/// generation that claimed it and never reads the replacement's credential.
#[tokio::test]
async fn streaming_provider_and_credential_follow_the_published_generation() {
    let first = federation_cache_config(true, streaming_generation("openai", "sk-first"));
    let cache = PluginCache::new(&first).expect("initial cache should build");
    let old_plugin = federation_plugin_from(&cache);

    // An in-flight stream claimed under the FIRST generation.
    let mut in_flight = post_json_ctx(&streaming_body("gpt-4o"));
    let mut in_flight_headers = json_headers();
    let claim = old_plugin
        .before_proxy(&mut in_flight, &mut in_flight_headers)
        .await;
    assert!(matches!(claim, PluginResult::Continue), "{claim:?}");
    assert_eq!(
        in_flight.route_override_backend_host.as_deref(),
        Some("api.openai.com")
    );
    assert_eq!(
        in_flight_headers.get("authorization").map(String::as_str),
        Some("Bearer sk-first")
    );

    // Publish a new generation with a different provider AND credential.
    let second = federation_cache_config(true, streaming_generation("mistral", "sk-second"));
    cache
        .rebuild(&second)
        .expect("an updated federation generation should rebuild");
    let new_plugin = federation_plugin_from(&cache);

    // NEW requests follow the new generation.
    let mut fresh = post_json_ctx(&streaming_body("gpt-4o"));
    let mut fresh_headers = json_headers();
    let claim = new_plugin
        .before_proxy(&mut fresh, &mut fresh_headers)
        .await;
    assert!(matches!(claim, PluginResult::Continue), "{claim:?}");
    assert_eq!(
        fresh.route_override_backend_host.as_deref(),
        Some("api.mistral.ai"),
        "a new request must use the updated provider"
    );
    assert_eq!(
        fresh_headers.get("authorization").map(String::as_str),
        Some("Bearer sk-second")
    );

    // The in-flight stream keeps its pinned destination, and the REPLACEMENT
    // instance does not own it: re-asserting the backend boundary with the new
    // generation must not install the new credential or repoint the request.
    new_plugin.enforce_final_backend_header_policy(&in_flight, &mut in_flight_headers);
    assert_eq!(
        in_flight_headers.get("authorization").map(String::as_str),
        Some("Bearer sk-first"),
        "a replacement generation must never re-credential a pinned stream"
    );
    assert!(
        new_plugin
            .response_stream_inspector(&in_flight, 200, Some("text/event-stream"))
            .is_none(),
        "a replacement generation must not adopt another generation's stream"
    );

    // The claiming generation still owns it and re-asserts its OWN credential.
    in_flight_headers.insert("authorization".to_string(), "Bearer tampered".to_string());
    old_plugin.enforce_final_backend_header_policy(&in_flight, &mut in_flight_headers);
    assert_eq!(
        in_flight_headers.get("authorization").map(String::as_str),
        Some("Bearer sk-first")
    );
    assert_eq!(
        in_flight.route_override_backend_host.as_deref(),
        Some("api.openai.com"),
        "a pinned stream never switches provider mid-flight"
    );
}

/// Disabling or deleting the instance stops NEW streaming claims, and the
/// in-flight stream pinned to the retired generation still terminates cleanly
/// through the instance that claimed it.
#[tokio::test]
async fn disabling_or_deleting_the_instance_stops_new_streaming_claims() {
    let config = federation_cache_config(true, streaming_generation("openai", "sk-first"));
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_plugin = federation_plugin_from(&cache);

    let mut in_flight = post_json_ctx(&streaming_body("gpt-4o"));
    let mut in_flight_headers = json_headers();
    assert!(matches!(
        old_plugin
            .before_proxy(&mut in_flight, &mut in_flight_headers)
            .await,
        PluginResult::Continue
    ));
    assert!(test_helpers::has_provider_claim_for_test(&in_flight));

    // Disable the instance.
    let disabled = federation_cache_config(false, streaming_generation("openai", "sk-first"));
    cache
        .rebuild(&disabled)
        .expect("disabling the instance should rebuild");
    assert!(
        cache
            .get_plugins("default", "proxy-1")
            .iter()
            .all(|plugin| plugin.name() != "ai_federation"),
        "a disabled instance must not be effective"
    );

    // Delete it outright.
    let mut deleted = config.clone();
    deleted.plugin_configs.clear();
    deleted.proxies[0].plugins.clear();
    cache
        .rebuild(&deleted)
        .expect("deleting the instance should rebuild");
    assert!(
        cache
            .get_plugins("default", "proxy-1")
            .iter()
            .all(|plugin| plugin.name() != "ai_federation"),
        "a deleted instance must not be effective"
    );

    // The retired generation still terminates its own stream cleanly: it keeps
    // its pinned destination, accepts its own final body, and completes on the
    // terminal marker instead of being orphaned.
    let body = serde_json::to_vec(&streaming_body("gpt-4o")).unwrap();
    let accepted = old_plugin
        .on_final_request_body_with_context(&mut in_flight, &in_flight_headers, &body)
        .await;
    assert!(matches!(accepted, PluginResult::Continue), "{accepted:?}");

    let mut response_headers = event_stream_response_headers();
    let after = old_plugin
        .after_proxy(&mut in_flight, 200, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");
    let mut inspector = old_plugin
        .response_stream_inspector(&in_flight, 200, Some("text/event-stream"))
        .expect("the claiming generation still guards its own stream");
    let (out, terminated) =
        drive_guard(&mut inspector, &["data: {\"a\":1}\n\n", "data: [DONE]\n\n"]).await;
    assert!(
        !terminated,
        "a retired generation's in-flight stream must still complete cleanly"
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .ends_with("data: [DONE]\n\n")
    );
}

/// Minimal stand-in for the gateway response plugins that decorate around
/// `ai_federation`'s priority (CORS at 100, `security_headers` at 4080).
struct ResponseDecorator {
    priority: u16,
    name: &'static str,
}

#[async_trait::async_trait]
impl Plugin for ResponseDecorator {
    fn name(&self) -> &str {
        self.name
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [ferrum_edge::plugins::ProxyProtocol] {
        HTTP_ONLY_PROTOCOLS
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        response_headers.insert(self.name.to_string(), "1".to_string());
        PluginResult::Continue
    }
}

#[test]
fn strict_config_rejects_unknown_root_provider_and_circuit_fields() {
    let provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test"
    });
    for config in [
        json!({"providers": [provider.clone()], "fallback_on_netwrok_errors": true}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_paterns": ["gpt-*"]
        }]}),
        json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "circuit_breaker": {"failure_treshold": 3}
        }]}),
    ] {
        let error = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .expect("misspelled configuration must fail closed");
        assert!(error.contains("unknown configuration key"), "got: {error}");
    }
}

#[test]
fn provider_and_serialization_bounds_match_the_security_contract() {
    let (default_provider, max_provider, max_translated, max_oauth) =
        test_helpers::resource_bounds_for_test();
    assert_eq!(default_provider, 8 * 1024 * 1024);
    assert_eq!(max_provider, 64 * 1024 * 1024);
    assert_eq!(max_translated, 64 * 1024 * 1024);
    assert_eq!(max_oauth, 64 * 1024);

    let provider = json!({
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test"
    });
    let plugin = ai_federation::AiFederation::new(
        &json!({"providers": [provider.clone()]}),
        create_test_http_client(),
    )
    .unwrap();
    assert_eq!(
        test_helpers::provider_response_limit_for_test(&plugin, 0),
        Some(default_provider)
    );

    for (limit, expected) in [
        (0, "must be between 1 and 67108864"),
        (67_108_865, "must be between 1 and 67108864"),
    ] {
        let mut bounded = provider.clone();
        bounded["max_response_body_bytes"] = json!(limit);
        let error = ai_federation::AiFederation::new(
            &json!({"providers": [bounded]}),
            create_test_http_client(),
        )
        .err()
        .expect("out-of-range provider response bound must fail closed");
        assert!(error.contains(expected), "got: {error}");
    }
}

#[test]
fn provider_url_credentials_and_endpoint_component_injection_are_rejected() {
    for (base_url, expected) in [
        (
            "https://user:secret@example.com/v1/chat",
            "must not contain URL userinfo",
        ),
        (
            "https://example.com/v1/chat?api_key=secret",
            "must not contain a query string",
        ),
        (
            "https://example.com/v1/chat#secret",
            "must not contain a fragment",
        ),
        (
            "HTTPS://example.com/v1/chat",
            "must use a lowercase explicit",
        ),
    ] {
        let config = json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": base_url
        }]});
        let error = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .expect("credential-bearing URL must be rejected");
        assert!(error.contains(expected), "got: {error}");
    }

    let azure = json!({"providers": [{
        "name": "azure",
        "provider_type": "azure_openai",
        "api_key": "secret",
        "azure_resource": "safe.example.com@evil",
        "azure_deployment": "deploy",
        "base_url": "https://example.com/v1/chat"
    }]});
    let azure_error = ai_federation::AiFederation::new(&azure, create_test_http_client())
        .err()
        .expect("unsafe Azure authority component must be rejected");
    assert!(azure_error.contains("azure_resource"), "got: {azure_error}");
    assert!(
        azure_error.contains("ASCII DNS label"),
        "got: {azure_error}"
    );

    let vertex = json!({"providers": [{
        "name": "vertex",
        "provider_type": "google_vertex",
        "google_project_id": "project/../../evil",
        "google_region": "us-central1",
        "google_service_account_json": r#"{
            "client_email":"svc@example.com",
            "private_key":"not-used-during-validation",
            "token_uri":"https://oauth2.googleapis.com/token"
        }"#,
        "base_url": "https://example.com/v1/chat"
    }]});
    let vertex_error = ai_federation::AiFederation::new(&vertex, create_test_http_client())
        .err()
        .expect("unsafe Vertex path component must be rejected");
    assert!(
        vertex_error.contains("google_project_id"),
        "got: {vertex_error}"
    );
    assert!(
        vertex_error.contains("unsafe in a provider endpoint component"),
        "got: {vertex_error}"
    );
}

#[test]
fn google_oauth_token_authority_is_pinned() {
    let config = json!({"providers": [{
        "name": "vertex",
        "provider_type": "google_vertex",
        "google_project_id": "project",
        "google_region": "us-central1",
        "google_service_account_json": r#"{
            "client_email":"svc@example.com",
            "private_key":"not-used-during-validation",
            "token_uri":"https://evil.example/token"
        }"#
    }]});
    let error = ai_federation::AiFederation::new(&config, create_test_http_client())
        .err()
        .expect("untrusted OAuth authority must be rejected");
    assert!(
        error.contains("oauth2.googleapis.com/token"),
        "got: {error}"
    );
}

#[tokio::test]
async fn vertex_oauth_exchange_stops_at_64_kib_and_is_provider_availability_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(64 * 1024 + 1)))
        .mount(&server)
        .await;

    let service_account = json!({
        "client_email": "vertex-test@example.iam.gserviceaccount.com",
        "private_key": include_str!("../../fixtures/test_rsa_private.pem"),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();
    let (message, circuit_failure) = test_helpers::vertex_oauth_exchange_for_test(
        service_account,
        format!("{}/token", server.uri()),
        create_test_http_client(),
    )
    .await
    .expect_err("oversized OAuth response must fail before JSON parsing");

    assert!(
        message.contains("OAuth2 response exceeded 65536 byte limit"),
        "got: {message}"
    );
    assert!(
        circuit_failure,
        "an unavailable provider-owned OAuth dependency should affect provider availability"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    let service_account = json!({
        "client_email": "vertex-test@example.iam.gserviceaccount.com",
        "private_key": include_str!("../../fixtures/test_rsa_private.pem"),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();
    let (message, circuit_failure) = test_helpers::vertex_oauth_local_signing_failure_for_test(
        service_account,
        create_test_http_client(),
    )
    .await
    .expect_err("forced local JWT key failure must fail before OAuth I/O");
    assert!(
        message.contains("invalid RSA private key"),
        "got: {message}"
    );
    assert!(
        !circuit_failure,
        "local configuration/signing failures must not trip provider availability circuits"
    );
    assert!(
        test_helpers::sigv4_local_failure_is_circuit_neutral_for_test(),
        "SigV4 request-build failures must remain provider-circuit neutral"
    );
}

#[test]
fn test_valid_config_multiple_providers() {
    let config = json!({
        "providers": [
            {
                "name": "anthropic",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "priority": 1,
                "model_patterns": ["claude-*"]
            },
            {
                "name": "openai",
                "provider_type": "openai",
                "api_key": "sk-test",
                "priority": 2,
                "model_patterns": ["gpt-*"]
            }
        ],
        "fallback_enabled": true
    });
    let http_client = create_test_http_client();
    assert!(ai_federation::AiFederation::new(&config, http_client).is_ok());
}

#[test]
fn test_empty_providers_array_rejected() {
    let config = json!({ "providers": [] });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("must not be empty"), "got: {err}");
}

#[test]
fn test_missing_providers_rejected() {
    let config = json!({});
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("providers"), "got: {err}");
}

#[test]
fn test_missing_provider_name_rejected() {
    let config = json!({
        "providers": [{
            "provider_type": "openai",
            "api_key": "sk-test"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("missing `name`"), "got: {err}");
}

#[test]
fn test_missing_provider_type_rejected() {
    let config = json!({
        "providers": [{
            "name": "test",
            "api_key": "sk-test"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("missing `provider_type`"), "got: {err}");
}

#[test]
fn test_unknown_provider_type_rejected() {
    let config = json!({
        "providers": [{
            "name": "test",
            "provider_type": "unknown_provider",
            "api_key": "test"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("unknown `provider_type`"), "got: {err}");
}

#[test]
fn test_missing_api_key_rejected() {
    let config = json!({
        "providers": [{
            "name": "test",
            "provider_type": "openai"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("missing `api_key`"), "got: {err}");
}

#[test]
fn test_azure_missing_resource_rejected() {
    let config = json!({
        "providers": [{
            "name": "azure",
            "provider_type": "azure_openai",
            "api_key": "test-key",
            "azure_deployment": "my-deployment"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("azure_resource"), "got: {err}");
}

#[test]
fn test_azure_missing_deployment_rejected() {
    let config = json!({
        "providers": [{
            "name": "azure",
            "provider_type": "azure_openai",
            "api_key": "test-key",
            "azure_resource": "my-resource"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("azure_deployment"), "got: {err}");
}

#[test]
fn test_google_vertex_missing_project_rejected() {
    let config = json!({
        "providers": [{
            "name": "vertex",
            "provider_type": "google_vertex",
            "google_region": "us-central1",
            "google_service_account_json": r#"{"client_email":"test@test.iam.gserviceaccount.com","private_key":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\naFDrBz9vFqU4yp5MqOv3atf3MJxEBm3S/5EHJI8k8JR/4Bpg6MBo3+1JWQJUFSBL\nwEFfBa/0iT7FKzO5SIiJBjCPDFlKU7jVrM5N3DkCnJHsfHM4lrMi57rEvTftljMlS\nLq8I7QJULPM3FU7az9XJIL+KpF/cAQ0SO/eBnWMz1E+a1DEvMnHDMHnGPn8VnAPy\njRAQR1S0K+7XEnOOdScGy0mMf27JNGWNHwXcbmpA1EavL5hnhMBRqGW6XNPS4LEBr\nQKI9gFUj+e3F5vQivMITN7ZzQY2BSRBq3S9agQIDAQABAoIBAC5RgZ+bIJOOkAPn\nlrYPWP72a5NI3UEKEKpFynv0FNjg7UlmBP3xAp9acnF/SE1a+4m2D7IU/UJDwIh5f\nk7L8TIMww/+n2FI7MCz8Pd6dGKW8Cdj5O/O+OqPFGrBFMlv8FvL0aDMEawYxDCxKQ\ntfF0N6LJdGPKwVdH4l0KEYFAyVTmwSGONMJRwj/QGMB0mKJNk0YMejREqnTDXBuCR\n7AqVB3Ql0k0B6Mia0qmtKgq0IP4T2/Dw4dGEq7bJsXRmWFClyYzPGuT3MnitryCxk\njmIwDgCJLzL8KDQRFwCrVvpJD/u9lUnYp6DpDMjWkPawBWMRvpR/KkRGpiAlzKBNIn\noYlhAn0CgYEA6Fl3Y7e1Z3k7FdWjREYcf1fSGvJKxX5XF7F0ue/fjsDhwgjousMwi\npXcxMMqyAN7N0nKPtxqnCmlhwJag6YPfcEZBp1a+ZGV3hQP6PnPknpENgvGBeVap0\nWlN5mLBk8MbkCkVJ8VB5jY9XGT7FPh+j9k0R4rYE9OBUPR4y8kY9i0CgYEA5jRnn\naRHXwFwbl1i1aR3IY5TWLDE+VqAHzR9E6I8W6xqvy/yiG4Y6FNIjVKmE7W+DJYZbI\nbvfq9NNW5H/SI2e65vPVOBqIzz3T0l1aV6BM2uUHBim5PwN1jVrjC9PD+VCP3kGE/\nH5PKCl3iL3PF7yY5BndYd0C8+OHj7kIjLjl6q30CgYAhKJb8R/A3diG6rJ0L4cOa\nt0bGnvHMFaCajV5BE0JK/2VN4rMd7PfC4JgTpKBT5Pt9tnYMf/4la3xipNOVLyNYt\nVkWxgmGJKP1Cz2hbAMTE8N+7u2OXn0U/GHKOLbOilwJPFy6mfOBgZ+n4dTYV3xqeJ\ncQ3N7hhqx/RNS+6Xl5XQKBgQC1iWPiTNlkWcSx1yDAFKS1cYpIUhMiJwBSWadR6Ty\nR9gIw5JCbVS+ILiMQ7vJP3v0P1E0dNz6m1y5m5eV8kJGRvdKiLj5p+6xbz7NMfhyM\nH3RkFdj1ij2ySz5mH+gJBECHE8Wnkq/P/m1GYFsmrKm0wCdWtqAEIglI3l5aA8iXo\nKQKBgQC3hm9FDkPb7OkHMBLvWJ5E36k0BG+P0K7PHTY1XRxSdcH4VE+K+1SqqJBuC\nUR3tBavIHUsmKMhO2t2FPRaFNawWQ33XpmE8+0kZMHj5E1l+CdsLXaCI5r4dR/aDfO\nd7YBnCf3B6W3Iq1gBjFfKQ7iLjsYkb2ImLjNPSFMqVXd1C83XQ==\n-----END RSA PRIVATE KEY-----\n","token_uri":"https://oauth2.googleapis.com/token"}"#
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("google_project_id"), "got: {err}");
}

#[test]
#[parallel(ai_federation_env)]
fn test_bedrock_missing_region_rejected() {
    let config = json!({
        "providers": [{
            "name": "bedrock",
            "provider_type": "aws_bedrock",
            "aws_access_key_id": "AKIA",
            "aws_secret_access_key": "secret"
        }]
    });
    let http_client = create_test_http_client();
    let err = ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("aws_region"), "got: {err}");
}

#[test]
fn test_default_fallback_config() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test"
        }]
    });
    let http_client = create_test_http_client();
    // Should parse with default fallback settings
    assert!(ai_federation::AiFederation::new(&config, http_client).is_ok());
}

#[test]
fn test_custom_timeouts() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "connect_timeout_seconds": 10,
            "read_timeout_seconds": 120
        }]
    });
    let http_client = create_test_http_client();
    assert!(ai_federation::AiFederation::new(&config, http_client).is_ok());
}

// ---------------------------------------------------------------------------
// Glob matching tests
// ---------------------------------------------------------------------------

#[test]
fn test_glob_exact_match() {
    assert!(test_helpers::glob_match("gpt-4o", "gpt-4o"));
    assert!(!test_helpers::glob_match("gpt-4o", "gpt-4o-mini"));
}

#[test]
fn test_glob_trailing_wildcard() {
    assert!(test_helpers::glob_match("gpt-*", "gpt-4o"));
    assert!(test_helpers::glob_match("gpt-*", "gpt-4o-mini"));
    assert!(!test_helpers::glob_match("gpt-*", "claude-3"));
}

#[test]
fn test_glob_leading_wildcard() {
    assert!(test_helpers::glob_match("*-turbo", "gpt-3.5-turbo"));
    assert!(!test_helpers::glob_match("*-turbo", "gpt-3.5-turbo-0125"));
}

#[test]
fn test_glob_middle_wildcard() {
    assert!(test_helpers::glob_match("gpt-*-turbo", "gpt-3.5-turbo"));
    assert!(test_helpers::glob_match("gpt-*-turbo", "gpt-4-turbo"));
    assert!(!test_helpers::glob_match("gpt-*-turbo", "gpt-4o"));
}

#[test]
fn test_glob_multiple_wildcards() {
    assert!(test_helpers::glob_match(
        "*claude*",
        "anthropic.claude-3-sonnet"
    ));
    assert!(test_helpers::glob_match("*claude*", "claude-4-sonnet"));
}

#[test]
fn test_glob_all_wildcard() {
    assert!(test_helpers::glob_match("*", "anything"));
    assert!(test_helpers::glob_match("*", ""));
}

#[test]
fn test_glob_empty_pattern() {
    assert!(test_helpers::glob_match("", ""));
    assert!(!test_helpers::glob_match("", "something"));
}

// ---------------------------------------------------------------------------
// Glob security tightening — `*` must not consume URL-structural separators.
//
// Regression coverage for the URL-injection class where a permissive
// operator pattern (`gemini-*`) would otherwise match a malicious user
// input (`gemini-../foo:streamGenerateContent?key=stolen`) and route it
// to the matching provider.
// ---------------------------------------------------------------------------

#[test]
fn test_glob_wildcard_does_not_cross_path_separator() {
    // Without tightening, `*` would consume `../foo` and the glob would
    // match. With the security fix, `/` inside the wildcard window
    // breaks the match.
    assert!(!test_helpers::glob_match("gemini-*", "gemini-../foo"));
    assert!(!test_helpers::glob_match(
        "gemini-*",
        "gemini-../foo:streamGenerateContent"
    ));
}

#[test]
fn test_glob_wildcard_does_not_cross_query_or_fragment() {
    assert!(!test_helpers::glob_match("gpt-*", "gpt-4o?key=leaked"));
    assert!(!test_helpers::glob_match("gpt-*", "gpt-4o#admin"));
    assert!(!test_helpers::glob_match("claude-*", "claude-3&x=y"));
}

#[test]
fn test_glob_wildcard_does_not_cross_whitespace_or_backslash() {
    assert!(!test_helpers::glob_match("model-*", "model-foo bar"));
    assert!(!test_helpers::glob_match("model-*", "model-foo\\bar"));
    assert!(!test_helpers::glob_match("model-*", "model-foo\nbar"));
}

#[test]
fn test_glob_legitimate_versions_with_dots_and_colons_still_match() {
    // Bedrock-style IDs contain `:` and `.` — both must remain matchable
    // through `*` since they are legal in URL path segments and are
    // load-bearing for AWS model identifiers.
    assert!(test_helpers::glob_match(
        "anthropic.*",
        "anthropic.claude-3-5-sonnet-20240620-v1:0"
    ));
    assert!(test_helpers::glob_match(
        "*claude*",
        "anthropic.claude-3-sonnet"
    ));
    assert!(test_helpers::glob_match("gemini-*", "gemini-1.5-pro"));
}

// ---------------------------------------------------------------------------
// URL-path-component validator (CVE-class: URL injection via `model` field)
// ---------------------------------------------------------------------------

#[test]
fn test_url_model_component_accepts_legit_gemini_names() {
    assert!(test_helpers::is_valid_url_model_component("gemini-1.5-pro"));
    assert!(test_helpers::is_valid_url_model_component("gemini-pro"));
    assert!(test_helpers::is_valid_url_model_component(
        "gemini-2.0-flash"
    ));
}

#[test]
fn test_url_model_component_accepts_legit_bedrock_ids() {
    assert!(test_helpers::is_valid_url_model_component(
        "anthropic.claude-3-5-sonnet-20240620-v1:0"
    ));
    assert!(test_helpers::is_valid_url_model_component(
        "meta.llama3-70b-instruct-v1:0"
    ));
    assert!(test_helpers::is_valid_url_model_component(
        "anthropic.claude-3-sonnet-20240229-v1:0"
    ));
}

#[test]
fn test_url_model_component_rejects_path_traversal() {
    assert!(!test_helpers::is_valid_url_model_component("gemini-../foo"));
    assert!(!test_helpers::is_valid_url_model_component(
        "gemini-../foo:streamGenerateContent"
    ));
    assert!(!test_helpers::is_valid_url_model_component(
        "gemini-../foo:streamGenerateContent?key=stolen"
    ));
    // Even a bare `..` is rejected — both individual `.`s would otherwise
    // pass the per-character allowlist.
    assert!(!test_helpers::is_valid_url_model_component(".."));
    assert!(!test_helpers::is_valid_url_model_component("a..b"));
}

#[test]
fn test_url_model_component_rejects_url_separators() {
    assert!(!test_helpers::is_valid_url_model_component("foo/bar"));
    assert!(!test_helpers::is_valid_url_model_component("foo?x=y"));
    assert!(!test_helpers::is_valid_url_model_component("foo#frag"));
    assert!(!test_helpers::is_valid_url_model_component("foo&x=y"));
    assert!(!test_helpers::is_valid_url_model_component("foo\\bar"));
    assert!(!test_helpers::is_valid_url_model_component("foo bar"));
    assert!(!test_helpers::is_valid_url_model_component("foo\nbar"));
    assert!(!test_helpers::is_valid_url_model_component("foo\tbar"));
}

#[test]
fn test_url_model_component_rejects_empty_string() {
    assert!(!test_helpers::is_valid_url_model_component(""));
}

#[test]
fn test_url_model_component_rejects_unicode_lookalikes() {
    // Non-ASCII characters fall outside the allow-list. Reject so that
    // homoglyph attacks (e.g. Cyrillic `р`) cannot bypass the validator.
    assert!(!test_helpers::is_valid_url_model_component("gpt-4о"));
    assert!(!test_helpers::is_valid_url_model_component("modеl"));
}

#[test]
fn test_provider_embeds_model_in_url_correctness() {
    // Only Gemini, Vertex, and Bedrock embed the resolved model directly
    // in the URL path. Other providers put it in the request body.
    assert!(test_helpers::provider_embeds_model_in_url("google_gemini").unwrap());
    assert!(test_helpers::provider_embeds_model_in_url("google_vertex").unwrap());
    assert!(test_helpers::provider_embeds_model_in_url("aws_bedrock").unwrap());
    assert!(!test_helpers::provider_embeds_model_in_url("openai").unwrap());
    assert!(!test_helpers::provider_embeds_model_in_url("anthropic").unwrap());
    assert!(!test_helpers::provider_embeds_model_in_url("cohere").unwrap());
    assert!(!test_helpers::provider_embeds_model_in_url("azure_openai").unwrap());
}

// ---------------------------------------------------------------------------
// Request translation tests
// ---------------------------------------------------------------------------

fn sample_openai_request() -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Hello!"},
            {"role": "assistant", "content": "Hi there!"},
            {"role": "user", "content": "How are you?"}
        ],
        "max_tokens": 1000,
        "temperature": 0.7,
        "top_p": 0.9,
        "stop": ["END"]
    })
}

#[test]
fn test_translate_openai_compatible() {
    let body = sample_openai_request();
    let (url, headers, body_bytes) =
        test_helpers::translate_request_test("openai", &body, "gpt-4o", &json!({})).unwrap();

    assert_eq!(url, "https://api.openai.com/v1/chat/completions");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/json")
    );

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["model"], "gpt-4o");
    assert!(parsed["messages"].as_array().unwrap().len() == 4);
}

#[test]
fn openai_compatible_tool_arguments_are_canonicalized_before_dispatch() {
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "Weather?"},
            {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_weather",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\",\"city\":\"London\"}"
                    }
                }]
            }
        ]
    });

    let (_, _, body_bytes) =
        test_helpers::translate_request_test("openai", &body, "gpt-4o", &json!({})).unwrap();
    let translated: Value = serde_json::from_slice(&body_bytes).unwrap();
    let arguments = translated["messages"][1]["tool_calls"][0]["function"]["arguments"]
        .as_str()
        .unwrap();

    assert_eq!(arguments, r#"{"city":"London"}"#);
    assert_eq!(
        serde_json::from_str::<Value>(arguments).unwrap(),
        json!({"city": "London"})
    );
}

#[test]
fn test_translate_azure_openai() {
    let body = sample_openai_request();
    let provider_config = json!({
        "azure_resource": "my-resource",
        "azure_deployment": "my-deployment",
        "azure_api_version": "2024-06-01"
    });
    let (url, _, body_bytes) =
        test_helpers::translate_request_test("azure_openai", &body, "gpt-4o", &provider_config)
            .unwrap();

    assert!(url.contains("my-resource.openai.azure.com"));
    assert!(url.contains("my-deployment"));
    assert!(url.contains("api-version=2024-06-01"));

    // Azure should strip the model field from body
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(parsed.get("model").is_none());
}

#[test]
fn test_translate_anthropic() {
    let body = sample_openai_request();
    let (url, headers, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-sonnet-4-20250514",
        &json!({}),
    )
    .unwrap();

    assert_eq!(url, "https://api.anthropic.com/v1/messages");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "anthropic-version" && v == "2023-06-01")
    );

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["model"], "claude-sonnet-4-20250514");
    assert_eq!(parsed["max_tokens"], 1000);

    // System message should be extracted to top-level "system" field
    assert!(
        parsed["system"]
            .as_str()
            .unwrap()
            .contains("helpful assistant")
    );

    // Messages should only contain user/assistant (no system)
    let msgs = parsed["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3); // user, assistant, user (system removed)
    for msg in msgs {
        assert_ne!(msg["role"], "system");
    }

    // stop → stop_sequences
    assert_eq!(parsed["stop_sequences"], json!(["END"]));
}

#[test]
fn test_translate_gemini() {
    let body = sample_openai_request();
    let (url, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &json!({}),
    )
    .unwrap();

    assert!(url.contains("generativelanguage.googleapis.com"));
    assert!(url.contains("gemini-2.0-flash"));

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();

    // System should be in systemInstruction
    assert!(parsed.get("systemInstruction").is_some());

    // Contents should map user/assistant messages
    let contents = parsed["contents"].as_array().unwrap();
    assert_eq!(contents.len(), 3); // user, assistant(=model), user
    assert_eq!(contents[1]["role"], "model"); // assistant → model

    // generationConfig
    assert_eq!(parsed["generationConfig"]["maxOutputTokens"], 1000);
    assert_eq!(parsed["generationConfig"]["temperature"], 0.7);
    assert_eq!(parsed["generationConfig"]["topP"], 0.9);
}

#[test]
fn test_translate_google_vertex() {
    let body = sample_openai_request();
    let provider_config = json!({
        "google_project_id": "my-project",
        "google_region": "us-central1"
    });
    let (url, _, _) = test_helpers::translate_request_test(
        "google_vertex",
        &body,
        "gemini-2.0-flash",
        &provider_config,
    )
    .unwrap();

    assert!(url.contains("us-central1-aiplatform.googleapis.com"));
    assert!(url.contains("my-project"));
    assert!(url.contains("gemini-2.0-flash"));
}

#[test]
fn test_translate_bedrock() {
    let body = sample_openai_request();
    let provider_config = json!({ "aws_region": "us-east-1" });
    let (url, _, body_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &provider_config,
    )
    .unwrap();

    assert!(url.contains("bedrock-runtime.us-east-1.amazonaws.com"));
    assert!(url.contains("anthropic.claude-3-sonnet-20240229-v1:0"));

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();

    // System should be an array of {text} blocks
    let system = parsed["system"].as_array().unwrap();
    assert_eq!(system[0]["text"], "You are a helpful assistant.");

    // Messages should have content as array of {text} blocks
    let msgs = parsed["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3);
    assert!(msgs[0]["content"][0]["text"].as_str().is_some());

    // inferenceConfig
    assert_eq!(parsed["inferenceConfig"]["maxTokens"], 1000);
}

fn tool_round_trip_request(stop: Value) -> Value {
    json!({
        "model": "tool-model",
        "messages": [
            {"role": "user", "content": "Weather?"},
            {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_weather",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            {"role": "tool", "tool_call_id": "call_weather", "content": "{\"temp\":21}"}
        ],
        "tools": [{
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Get weather",
                "parameters": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"]
                }
            }
        }],
        "tool_choice": {
            "type": "function",
            "function": {"name": "get_weather"}
        },
        "stop": stop
    })
}

/// The shared tool fixture names a specific function. Every native adapter can
/// represent that except Cohere v2, whose `tool_choice` is only `REQUIRED` /
/// `NONE` (issue #5257), so the Cohere cases exercise the same fixture with the
/// named selection dropped.
fn request_for_provider(provider: &str, request: &Value) -> Value {
    let mut request = request.clone();
    if provider != "cohere" {
        return request;
    }
    if let Some(object) = request.as_object_mut() {
        object.remove("tool_choice");
    }
    request
}

/// Issue #7125: the tool list is parsed once at admission and every native
/// adapter renders its declarations from that parse. Each adapter must still
/// carry the exact name, description, and schema, omit an absent description,
/// and substitute the empty object schema for omitted `parameters`.
#[test]
fn native_adapters_render_tool_declarations_from_the_admitted_parse() {
    let schema = json!({
        "type": "object",
        "properties": {"city": {"type": "string"}},
        "required": ["city"]
    });
    let empty_schema = json!({"type": "object", "properties": {}});
    let request = json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {
                "type": "function",
                "function": {"name": "get_weather", "description": "Get weather", "parameters": schema}
            },
            {"type": "function", "function": {"name": "ping"}}
        ]
    });
    test_helpers::validate_openai_request_test(&request).unwrap();

    let declarations = |provider: &str| -> Vec<Value> {
        let (_, _, bytes) =
            test_helpers::translate_request_test(provider, &request, "model-x", &json!({}))
                .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        match provider {
            "anthropic" => body["tools"].as_array().unwrap().clone(),
            "google_gemini" => body["tools"][0]["functionDeclarations"]
                .as_array()
                .unwrap()
                .clone(),
            "aws_bedrock" => body["toolConfig"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["toolSpec"].clone())
                .collect(),
            other => panic!("unexpected provider {other}"),
        }
    };

    let anthropic = declarations("anthropic");
    assert_eq!(
        anthropic,
        vec![
            json!({"name": "get_weather", "description": "Get weather", "input_schema": schema}),
            json!({"name": "ping", "input_schema": empty_schema}),
        ]
    );
    let gemini = declarations("google_gemini");
    assert_eq!(
        gemini,
        vec![
            json!({"name": "get_weather", "description": "Get weather", "parameters": schema}),
            json!({"name": "ping", "parameters": empty_schema}),
        ]
    );
    let bedrock = declarations("aws_bedrock");
    assert_eq!(
        bedrock,
        vec![
            json!({"name": "get_weather", "description": "Get weather", "inputSchema": {"json": schema}}),
            json!({"name": "ping", "inputSchema": {"json": empty_schema}}),
        ]
    );

    // A direct translation still refuses a malformed tool list.
    let mut malformed = request.clone();
    malformed["tools"][1]["function"]["parameters"] = json!("not an object");
    for provider in ["anthropic", "google_gemini", "aws_bedrock"] {
        let error =
            test_helpers::translate_request_test(provider, &malformed, "model-x", &json!({}))
                .expect_err("malformed parameters must be refused");
        assert!(error.contains("tools[1].function.parameters"), "{error}");
    }
}

/// Issue #7125: Anthropic and Cohere read their endpoint from the same URL
/// template as every other provider, so an operator `base_url` and the
/// built-in default both reach the translated request.
#[test]
fn anthropic_and_cohere_urls_come_from_the_provider_url_template() {
    let request = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
    for (provider, default) in [
        ("anthropic", "https://api.anthropic.com/v1/messages"),
        ("cohere", "https://api.cohere.com/v2/chat"),
    ] {
        let (url, _, _) =
            test_helpers::translate_request_test(provider, &request, "model-x", &json!({}))
                .unwrap();
        assert_eq!(url, default, "{provider}");
        let custom = "https://llm-gateway.example.test/v1/chat";
        let (url, _, _) = test_helpers::translate_request_test(
            provider,
            &request,
            "model-x",
            &json!({"base_url": custom}),
        )
        .unwrap();
        assert_eq!(url, custom, "{provider}");
        assert_eq!(
            test_helpers::build_provider_url_for_test(provider, &json!({"base_url": custom}), "m")
                .unwrap(),
            custom
        );
    }
}

#[test]
fn native_adapters_preserve_tool_call_state_and_scalar_stop() {
    let request = tool_round_trip_request(json!("DONE"));

    let (_, _, anthropic_bytes) =
        test_helpers::translate_request_test("anthropic", &request, "claude-3", &json!({}))
            .unwrap();
    let anthropic: Value = serde_json::from_slice(&anthropic_bytes).unwrap();
    assert_eq!(anthropic["messages"][1]["content"][0]["type"], "tool_use");
    assert_eq!(anthropic["messages"][1]["content"][0]["id"], "call_weather");
    assert_eq!(
        anthropic["messages"][2]["content"][0]["type"],
        "tool_result"
    );
    assert_eq!(anthropic["stop_sequences"], json!(["DONE"]));
    assert_eq!(anthropic["tools"][0]["name"], "get_weather");

    let (_, _, gemini_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &request,
        "gemini-2.0-flash",
        &json!({}),
    )
    .unwrap();
    let gemini: Value = serde_json::from_slice(&gemini_bytes).unwrap();
    assert_eq!(
        gemini["contents"][1]["parts"][0]["functionCall"]["name"],
        "get_weather"
    );
    assert_eq!(
        gemini["contents"][2]["parts"][0]["functionResponse"]["name"],
        "get_weather"
    );
    assert_eq!(gemini["generationConfig"]["stopSequences"], json!(["DONE"]));

    let (_, _, vertex_bytes) = test_helpers::translate_request_test(
        "google_vertex",
        &request,
        "gemini-2.0-flash",
        &json!({"google_project_id": "test-project", "google_region": "us-central1"}),
    )
    .unwrap();
    let vertex: Value = serde_json::from_slice(&vertex_bytes).unwrap();
    assert_eq!(
        vertex["contents"][1]["parts"][0]["functionCall"]["name"],
        "get_weather"
    );
    assert_eq!(
        vertex["contents"][2]["parts"][0]["functionResponse"]["name"],
        "get_weather"
    );

    let (_, _, bedrock_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &request,
        "anthropic.claude-3",
        &json!({"aws_region": "us-east-1"}),
    )
    .unwrap();
    let bedrock: Value = serde_json::from_slice(&bedrock_bytes).unwrap();
    assert_eq!(
        bedrock["messages"][1]["content"][0]["toolUse"]["toolUseId"],
        "call_weather"
    );
    assert_eq!(
        bedrock["messages"][2]["content"][0]["toolResult"]["toolUseId"],
        "call_weather"
    );
    assert_eq!(bedrock["inferenceConfig"]["stopSequences"], json!(["DONE"]));

    // Cohere v2 cannot represent a named tool choice, so the shared fixture's
    // selection is refused before dispatch instead of being forwarded as an
    // enum value the provider would reject (issue #5257).
    let named_choice =
        test_helpers::translate_request_test("cohere", &request, "command-r", &json!({}));
    let named_error = named_choice.unwrap_err();
    assert!(named_error.contains("named tool_choice"), "{named_error}");

    let cohere_request = request_for_provider("cohere", &request);
    let (_, _, cohere_bytes) =
        test_helpers::translate_request_test("cohere", &cohere_request, "command-r", &json!({}))
            .unwrap();
    let cohere: Value = serde_json::from_slice(&cohere_bytes).unwrap();
    assert_eq!(cohere["messages"][1]["tool_calls"][0]["id"], "call_weather");
    assert_eq!(cohere["stop_sequences"], json!(["DONE"]));
    assert!(cohere.get("stop").is_none());
}

#[test]
fn bedrock_tool_choice_none_omits_native_tool_config() {
    let mut request = tool_round_trip_request(json!(["DONE"]));
    request["tool_choice"] = json!("none");

    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &request,
        "anthropic.claude-3",
        &json!({"aws_region": "us-east-1"}),
    )
    .unwrap();
    let translated: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert!(translated.get("toolConfig").is_none());
}

#[test]
fn native_adapters_group_parallel_tool_results_without_losing_ids() {
    let request = json!({
        "model": "tool-model",
        "messages": [
            {"role": "user", "content": "Look up both"},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_a",
                        "type": "function",
                        "function": {"name": "lookup_a", "arguments": "{\"q\":\"a\"}"}
                    },
                    {
                        "id": "call_b",
                        "type": "function",
                        "function": {"name": "lookup_b", "arguments": "{\"q\":\"b\"}"}
                    }
                ]
            },
            {"role": "tool", "tool_call_id": "call_a", "content": "{\"value\":1}"},
            {"role": "tool", "tool_call_id": "call_b", "content": "{\"value\":2}"}
        ],
        "tools": [
            {"type": "function", "function": {"name": "lookup_a", "parameters": {"type": "object"}}},
            {"type": "function", "function": {"name": "lookup_b", "parameters": {"type": "object"}}}
        ],
        "tool_choice": "auto"
    });

    let (_, _, anthropic) =
        test_helpers::translate_request_test("anthropic", &request, "claude-3", &json!({}))
            .unwrap();
    let anthropic: Value = serde_json::from_slice(&anthropic).unwrap();
    assert_eq!(anthropic["messages"].as_array().unwrap().len(), 3);
    assert_eq!(
        anthropic["messages"][2]["content"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        anthropic["messages"][2]["content"][0]["tool_use_id"],
        "call_a"
    );
    assert_eq!(
        anthropic["messages"][2]["content"][1]["tool_use_id"],
        "call_b"
    );

    let (_, _, gemini) =
        test_helpers::translate_request_test("google_gemini", &request, "gemini-2", &json!({}))
            .unwrap();
    let gemini: Value = serde_json::from_slice(&gemini).unwrap();
    assert_eq!(gemini["contents"].as_array().unwrap().len(), 3);
    assert_eq!(gemini["contents"][2]["parts"].as_array().unwrap().len(), 2);
    assert_eq!(
        gemini["contents"][2]["parts"][0]["functionResponse"]["name"],
        "lookup_a"
    );
    assert_eq!(
        gemini["contents"][2]["parts"][1]["functionResponse"]["name"],
        "lookup_b"
    );

    let (_, _, bedrock) = test_helpers::translate_request_test(
        "aws_bedrock",
        &request,
        "anthropic.claude-3",
        &json!({"aws_region": "us-east-1"}),
    )
    .unwrap();
    let bedrock: Value = serde_json::from_slice(&bedrock).unwrap();
    assert_eq!(bedrock["messages"].as_array().unwrap().len(), 3);
    assert_eq!(
        bedrock["messages"][2]["content"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        bedrock["messages"][2]["content"][0]["toolResult"]["toolUseId"],
        "call_a"
    );
    assert_eq!(
        bedrock["messages"][2]["content"][1]["toolResult"]["toolUseId"],
        "call_b"
    );
}

#[test]
fn malformed_stop_and_tool_shapes_fail_explicitly() {
    let providers = [
        ("anthropic", json!({})),
        ("google_gemini", json!({})),
        ("google_vertex", json!({})),
        ("aws_bedrock", json!({"aws_region": "us-east-1"})),
        ("cohere", json!({})),
    ];
    for (provider, config) in providers {
        for stop in [
            json!(42),
            json!(["a", "b", "c", "d", "e"]),
            json!(["ok", 3]),
            json!(""),
        ] {
            let request = request_for_provider(provider, &tool_round_trip_request(stop));
            let error = test_helpers::translate_request_test(provider, &request, "model", &config)
                .unwrap_err();
            assert!(
                error.contains("'stop'") || error.contains("stop sequence"),
                "{provider} rejected through an unexpected path: {error}"
            );
        }
    }

    let mut malformed = tool_round_trip_request(Value::Null);
    malformed["messages"][1]["tool_calls"][0]["function"]["arguments"] = json!("not-json");
    let error =
        test_helpers::translate_request_test("google_gemini", &malformed, "gemini", &json!({}))
            .unwrap_err();
    assert!(
        error.contains("tool_calls[0]") && error.contains("arguments are not valid JSON"),
        "malformed tool arguments rejected through an unexpected path: {error}"
    );
}

#[test]
fn openai_scalar_stop_stays_scalar_while_array_only_providers_wrap_it() {
    let request = tool_round_trip_request(json!("DONE"));

    for (provider, config) in [
        ("openai", json!({})),
        (
            "azure_openai",
            json!({
                "azure_resource": "resource",
                "azure_deployment": "deployment"
            }),
        ),
    ] {
        let (_, _, body) =
            test_helpers::translate_request_test(provider, &request, "model", &config).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["stop"], json!("DONE"), "{provider}");
    }

    for (provider, config, pointer) in [
        ("anthropic", json!({}), "/stop_sequences"),
        (
            "google_gemini",
            json!({}),
            "/generationConfig/stopSequences",
        ),
        (
            "google_vertex",
            json!({}),
            "/generationConfig/stopSequences",
        ),
        (
            "aws_bedrock",
            json!({"aws_region": "us-east-1"}),
            "/inferenceConfig/stopSequences",
        ),
        ("cohere", json!({}), "/stop_sequences"),
    ] {
        let request = request_for_provider(provider, &request);
        let (_, _, body) =
            test_helpers::translate_request_test(provider, &request, "model", &config).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body.pointer(pointer), Some(&json!(["DONE"])), "{provider}");
    }
}

#[test]
fn native_stop_fields_preserve_arrays_and_omit_null_or_absent_values() {
    let providers = [
        ("anthropic", json!({}), "/stop_sequences"),
        (
            "google_gemini",
            json!({}),
            "/generationConfig/stopSequences",
        ),
        (
            "google_vertex",
            json!({}),
            "/generationConfig/stopSequences",
        ),
        (
            "aws_bedrock",
            json!({"aws_region": "us-east-1"}),
            "/inferenceConfig/stopSequences",
        ),
        ("cohere", json!({}), "/stop_sequences"),
    ];

    for (provider, config, pointer) in providers {
        let request =
            request_for_provider(provider, &tool_round_trip_request(json!(["ONE", "TWO"])));
        let (_, _, body) =
            test_helpers::translate_request_test(provider, &request, "model", &config).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body.pointer(pointer), Some(&json!(["ONE", "TWO"])));

        for mut request in [
            request_for_provider(provider, &tool_round_trip_request(Value::Null)),
            request_for_provider(provider, &tool_round_trip_request(json!("unused"))),
        ] {
            if request["stop"].as_str() == Some("unused") {
                request.as_object_mut().unwrap().remove("stop");
            }
            let (_, _, body) =
                test_helpers::translate_request_test(provider, &request, "model", &config).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert!(body.pointer(pointer).is_none(), "{provider}: {body}");
        }
    }
}

#[test]
fn test_flatten_openai_message_text_string_form() {
    let content = json!("plain text");
    assert_eq!(
        test_helpers::flatten_openai_message_text(&content),
        "plain text"
    );
}

#[test]
fn test_flatten_openai_message_text_array_text_parts() {
    let content = json!([
        {"type": "text", "text": "first"},
        {"type": "text", "text": "second"},
    ]);
    assert_eq!(
        test_helpers::flatten_openai_message_text(&content),
        "first\nsecond"
    );
}

#[test]
fn test_flatten_openai_message_text_array_skips_non_text_parts() {
    let content = json!([
        {"type": "text", "text": "hello"},
        {"type": "image_url", "image_url": {"url": "https://example.com/img.png"}},
        {"type": "text", "text": "world"},
    ]);
    assert_eq!(
        test_helpers::flatten_openai_message_text(&content),
        "hello\nworld"
    );
}

#[test]
fn test_flatten_openai_message_text_null_or_other_returns_empty() {
    assert_eq!(test_helpers::flatten_openai_message_text(&json!(null)), "");
    assert_eq!(test_helpers::flatten_openai_message_text(&json!(42)), "");
    assert_eq!(test_helpers::flatten_openai_message_text(&json!({})), "");
}

#[test]
fn test_translate_anthropic_preserves_multimodal_system_prompt_text() {
    // Reproduces the bug: a system message with array-form content
    // (multimodal) was silently dropped, so safety guardrails vanished.
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {
                "role": "system",
                "content": [
                    {"type": "text", "text": "You MUST refuse harmful prompts."}
                ]
            },
            {"role": "user", "content": "Hi"}
        ],
        "max_tokens": 100
    });

    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-sonnet-4-20250514",
        &json!({}),
    )
    .unwrap();

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(
        parsed["system"].as_str().unwrap(),
        "You MUST refuse harmful prompts."
    );
}

#[test]
fn test_translate_gemini_preserves_multimodal_system_and_user_text() {
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {
                "role": "system",
                "content": [
                    {"type": "text", "text": "safety guard"}
                ]
            },
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "hello"}
                ]
            }
        ],
        "max_tokens": 100
    });

    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &json!({}),
    )
    .unwrap();

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(
        parsed["systemInstruction"]["parts"][0]["text"],
        "safety guard"
    );
    assert_eq!(parsed["contents"][0]["parts"][0]["text"], "hello");
}

#[test]
fn test_translate_bedrock_preserves_multimodal_system_and_user_text() {
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {
                "role": "system",
                "content": [
                    {"type": "text", "text": "be helpful"}
                ]
            },
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "task"}
                ]
            }
        ],
        "max_tokens": 100
    });

    let provider_config = json!({ "aws_region": "us-east-1" });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &provider_config,
    )
    .unwrap();

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["system"][0]["text"], "be helpful");
    assert_eq!(parsed["messages"][0]["content"][0]["text"], "task");
}

// ---------------------------------------------------------------------------
// Multimodal `translate`-mode policy gate (the single source of HTTP 400 for
// unsupported image parts — runs before any provider is dialed).
// ---------------------------------------------------------------------------

fn image_part_request(url: &str) -> Value {
    json!({
        "model": "test-model",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe"},
                {"type": "image_url", "image_url": {"url": url}}
            ]
        }]
    })
}

#[test]
fn test_gate_bedrock_accepts_supported_data_url_formats() {
    for media in ["png", "jpeg", "gif", "webp"] {
        let body = image_part_request(&format!("data:image/{media};base64,aGVsbG8="));
        assert!(
            test_helpers::validate_multimodal_translate_support_test("aws_bedrock", &body).is_ok(),
            "image/{media} data URL should pass the Bedrock gate"
        );
    }
}

#[test]
fn test_gate_bedrock_rejects_unsupported_image_format() {
    // svg+xml/bmp/tiff pass the generic `image/*` check but are rejected by
    // `bedrock_image_format`. Validating at the gate keeps this a clean 400
    // instead of a 502 from the later translation-error path.
    for url in [
        "data:image/svg+xml;base64,aGVsbG8=",
        "data:image/bmp;base64,aGVsbG8=",
        "data:image/tiff;base64,aGVsbG8=",
    ] {
        let body = image_part_request(url);
        let err = test_helpers::validate_multimodal_translate_support_test("aws_bedrock", &body)
            .expect_err("unsupported Bedrock image format must be rejected at the gate");
        assert!(
            err.contains("Bedrock image media type"),
            "expected a Bedrock format error, got: {err}"
        );
    }
}

#[test]
fn test_gate_bedrock_rejects_remote_http_image_url() {
    let body = image_part_request("https://example.com/a.png");
    assert!(
        test_helpers::validate_multimodal_translate_support_test("aws_bedrock", &body).is_err(),
        "Bedrock requires data URLs; remote URLs must be rejected at the gate"
    );
}

#[test]
fn test_gate_gemini_rejects_remote_http_image_url() {
    // Gemini/Vertex cannot fetch an arbitrary public `http(s)` URL (only
    // `gs://` GCS URIs and Files API URIs), so the gate must reject those
    // rather than emitting a request the provider rejects (opaque 502).
    for provider in ["google_gemini", "google_vertex"] {
        for url in [
            "https://example.com/a.png",
            "http://example.com/a.png",
            // A non-files path on the Gemini API host is still not fetchable.
            "https://generativelanguage.googleapis.com/v1beta/models/x",
        ] {
            let body = image_part_request(url);
            let err = test_helpers::validate_multimodal_translate_support_test(provider, &body)
                .unwrap_err();
            assert!(
                err.contains("not fetched/inlined"),
                "{provider} should reject remote URL {url}: {err}"
            );
        }
    }
}

#[test]
fn test_gate_gemini_accepts_data_url_image() {
    for provider in ["google_gemini", "google_vertex"] {
        let body = image_part_request("data:image/png;base64,aGVsbG8=");
        assert!(
            test_helpers::validate_multimodal_translate_support_test(provider, &body).is_ok(),
            "{provider} should accept a base64 data URL image at the gate"
        );
    }
}

#[test]
fn test_gate_anthropic_accepts_remote_and_data_url_images() {
    // Anthropic's Messages API accepts both remote URL and data URL sources,
    // so the gate must NOT reject http(s) for Anthropic.
    for url in [
        "https://example.com/a.png",
        "data:image/png;base64,aGVsbG8=",
    ] {
        let body = image_part_request(url);
        assert!(
            test_helpers::validate_multimodal_translate_support_test("anthropic", &body).is_ok(),
            "Anthropic should accept image URL {url} at the gate"
        );
    }
}

#[test]
fn test_gate_anthropic_rejects_unsupported_data_url_media_type() {
    // Anthropic only accepts jpeg/png/gif/webp. svg+xml/bmp pass the generic
    // image/* check but must be rejected at the gate (clean 400) rather than
    // sent upstream as an opaque 502.
    for url in [
        "data:image/svg+xml;base64,aGVsbG8=",
        "data:image/bmp;base64,aGVsbG8=",
    ] {
        let body = image_part_request(url);
        let err = test_helpers::validate_multimodal_translate_support_test("anthropic", &body)
            .expect_err("unsupported Anthropic image media type must be rejected at the gate");
        assert!(
            err.contains("Anthropic image media type"),
            "expected an Anthropic media-type error, got: {err}"
        );
    }
}

#[test]
fn test_gate_anthropic_accepts_supported_data_url_media_types() {
    for media in ["png", "jpeg", "jpg", "gif", "webp"] {
        let body = image_part_request(&format!("data:image/{media};base64,aGVsbG8="));
        assert!(
            test_helpers::validate_multimodal_translate_support_test("anthropic", &body).is_ok(),
            "image/{media} data URL should pass the Anthropic gate"
        );
    }
}

#[test]
fn test_gate_gemini_accepts_gs_and_files_api_uris() {
    // Gemini/Vertex CAN fetch `gs://` GCS URIs and Files API URIs, so the gate
    // must preserve them (translated to fileData.fileUri), not reject them. The
    // `mimeType` required on `fileData` is resolved from the URI extension
    // (`cat.png`) or, for an extensionless Files API URI, an explicit
    // `image_url.mime_type` field.
    for provider in ["google_gemini", "google_vertex"] {
        // gs:// URI with an inferrable extension.
        let body = image_part_request("gs://my-bucket/cat.png");
        assert!(
            test_helpers::validate_multimodal_translate_support_test(provider, &body).is_ok(),
            "{provider} should accept gs:// URI with inferrable extension at the gate"
        );
        // Extensionless Files API URI with an explicit mime_type.
        let body = json!({
            "model": "test-model",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe"},
                    {"type": "image_url", "image_url": {
                        "url": "https://generativelanguage.googleapis.com/v1beta/files/abc123",
                        "mime_type": "image/png"
                    }}
                ]
            }]
        });
        assert!(
            test_helpers::validate_multimodal_translate_support_test(provider, &body).is_ok(),
            "{provider} should accept Files API URI with explicit mime_type at the gate"
        );
    }
}

#[test]
fn test_gate_gemini_rejects_file_uri_without_inferrable_mime() {
    // An extensionless Files API URI with no explicit `image_url.mime_type`
    // cannot have a `fileData.mimeType` set, and Google requires one whenever
    // `fileUri` is present. Reject at the gate (clean 400) instead of emitting
    // an invalid fileData block that the provider rejects (opaque 400).
    for provider in ["google_gemini", "google_vertex"] {
        let body =
            image_part_request("https://generativelanguage.googleapis.com/v1beta/files/abc123");
        let err = test_helpers::validate_multimodal_translate_support_test(provider, &body)
            .expect_err(
                "extensionless Files API URI without mime_type must be rejected at the gate",
            );
        assert!(
            err.contains("cannot determine a supported image mimeType"),
            "{provider} should reject unknowable fileData mimeType: {err}"
        );
    }
}

#[test]
fn test_gate_gemini_rejects_unsupported_inline_media_type() {
    // Gemini only accepts a limited inline image MIME set. svg+xml/bmp/tiff pass
    // the generic image/* check but must be rejected at the gate (clean 400)
    // rather than emitted as inlineData and rejected upstream (opaque 400).
    for provider in ["google_gemini", "google_vertex"] {
        for url in [
            "data:image/svg+xml;base64,aGVsbG8=",
            "data:image/bmp;base64,aGVsbG8=",
            "data:image/tiff;base64,aGVsbG8=",
            "data:image/gif;base64,aGVsbG8=",
        ] {
            let body = image_part_request(url);
            let err = test_helpers::validate_multimodal_translate_support_test(provider, &body)
                .expect_err("unsupported Gemini inline media type must be rejected at the gate");
            assert!(
                err.contains("Gemini image media type"),
                "{provider} should reject inline media type for {url}: {err}"
            );
        }
    }
}

#[test]
fn test_gate_gemini_accepts_supported_inline_media_types() {
    for provider in ["google_gemini", "google_vertex"] {
        for media in ["png", "jpeg", "jpg", "webp", "heic", "heif"] {
            let body = image_part_request(&format!("data:image/{media};base64,aGVsbG8="));
            assert!(
                test_helpers::validate_multimodal_translate_support_test(provider, &body).is_ok(),
                "{provider} should accept inline image/{media} at the gate"
            );
        }
    }
}

#[test]
fn test_gate_rejects_malformed_base64_data_url() {
    // A data URL with a non-base64 payload must be a clean gate 400 for every
    // data-URL provider, not an opaque provider 502 after dispatch.
    for provider in ["aws_bedrock", "google_gemini", "anthropic"] {
        let body = image_part_request("data:image/png;base64,not@@base64");
        let err = test_helpers::validate_multimodal_translate_support_test(provider, &body)
            .expect_err("malformed base64 must be rejected at the gate");
        assert!(
            err.contains("invalid base64"),
            "{provider} should reject malformed base64: {err}"
        );
    }
}

#[test]
fn test_gate_bedrock_rejects_image_in_assistant_message() {
    // AWS Converse only allows images on `user` messages. An image in an
    // assistant message must be a clean gate 400, not a later 502.
    let body = json!({
        "model": "anthropic.claude-3-sonnet-20240229-v1:0",
        "messages": [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "here you go"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}
                ]
            }
        ]
    });
    let err = test_helpers::validate_multimodal_translate_support_test("aws_bedrock", &body)
        .expect_err("Bedrock image in assistant message must be rejected at the gate");
    assert!(
        err.contains("only allows image content in user messages"),
        "got: {err}"
    );
}

#[test]
fn test_gate_anthropic_allows_image_in_assistant_message() {
    // Anthropic (unlike Bedrock) permits images in assistant messages, so the
    // user-only restriction must NOT leak to other providers.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "here you go"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}
                ]
            }
        ]
    });
    assert!(
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).is_ok(),
        "Anthropic should accept an image in an assistant message"
    );
}

#[test]
fn test_translate_cohere() {
    let body = sample_openai_request();
    let (url, _, body_bytes) =
        test_helpers::translate_request_test("cohere", &body, "command-r-plus", &json!({}))
            .unwrap();

    assert_eq!(url, "https://api.cohere.com/v2/chat");

    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["model"], "command-r-plus");
    // Messages should be preserved (Cohere v2 is OpenAI-compatible for messages)
    assert!(parsed["messages"].as_array().unwrap().len() == 4);
}

/// Issue #7124: an explicit `null` output bound or sampling number is absent,
/// so the other bound field still reaches the provider and no `null` is
/// forwarded; a mistyped value is a translation error.
#[test]
fn test_translators_treat_null_bounds_and_sampling_as_absent() {
    const BEDROCK_MODEL: &str = "anthropic.claude-3-sonnet-20240229-v1:0";
    let body = json!({
        "model": "m",
        "messages": [{"role": "user", "content": "Hello"}],
        "max_tokens": null,
        "max_completion_tokens": 256,
        "temperature": null,
        "top_p": null
    });
    let providers = [
        ("anthropic", "claude-3", json!({})),
        ("google_gemini", "gemini-2", json!({})),
        (
            "aws_bedrock",
            BEDROCK_MODEL,
            json!({ "aws_region": "us-east-1" }),
        ),
        ("cohere", "command-r-plus", json!({})),
    ];
    let translate = |provider_type: &str| -> Value {
        let (_, model, provider_config) = providers
            .iter()
            .find(|(name, _, _)| *name == provider_type)
            .unwrap();
        let (_, _, bytes) =
            test_helpers::translate_request_test(provider_type, &body, model, provider_config)
                .unwrap_or_else(|error| panic!("{provider_type}: {error}"));
        serde_json::from_slice(&bytes).unwrap()
    };

    let anthropic = translate("anthropic");
    assert_eq!(anthropic["max_tokens"], 256);
    assert!(anthropic.get("temperature").is_none());
    assert!(anthropic.get("top_p").is_none());

    let gemini = translate("google_gemini");
    assert_eq!(gemini["generationConfig"]["maxOutputTokens"], 256);
    assert!(gemini["generationConfig"].get("temperature").is_none());
    assert!(gemini["generationConfig"].get("topP").is_none());

    let bedrock = translate("aws_bedrock");
    assert_eq!(bedrock["inferenceConfig"]["maxTokens"], 256);
    assert!(bedrock["inferenceConfig"].get("temperature").is_none());
    assert!(bedrock["inferenceConfig"].get("topP").is_none());

    let cohere = translate("cohere");
    assert_eq!(cohere["max_tokens"], 256);
    assert!(cohere.get("max_completion_tokens").is_none());
    assert!(cohere.get("temperature").is_none());
    assert!(cohere.get("p").is_none());

    // With no bound at all, Anthropic (which requires one) gets the documented
    // default and the others get none.
    let unbounded = json!({"model": "m", "messages": [{"role": "user", "content": "Hello"}]});
    let (_, _, bytes) =
        test_helpers::translate_request_test("anthropic", &unbounded, "claude-3", &json!({}))
            .unwrap();
    let anthropic: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(anthropic["max_tokens"], 4096);

    for (provider_type, model, provider_config) in &providers {
        for invalid in [
            json!({"max_tokens": "256"}),
            json!({"max_tokens": 0}),
            json!({"max_completion_tokens": 2.5}),
            json!({"temperature": "warm"}),
            json!({"top_p": [0.9]}),
        ] {
            let mut request = unbounded.clone();
            for (key, value) in invalid.as_object().unwrap() {
                request[key] = value.clone();
            }
            let error = test_helpers::translate_request_test(
                provider_type,
                &request,
                model,
                provider_config,
            )
            .expect_err("a mistyped bound or sampling number must be rejected");
            assert!(
                error.starts_with("ai_federation: "),
                "{provider_type}: {error}"
            );
            assert!(
                test_helpers::validate_openai_request_test(&request).is_err(),
                "{provider_type}: validation must reject {invalid}"
            );
        }
    }
}

#[test]
fn test_translate_with_custom_base_url() {
    let body = sample_openai_request();
    let provider_config = json!({ "base_url": "https://my-proxy.example.com/v1/chat/completions" });
    let (url, _, _) =
        test_helpers::translate_request_test("openai", &body, "gpt-4o", &provider_config).unwrap();

    assert_eq!(url, "https://my-proxy.example.com/v1/chat/completions");
}

#[test]
fn test_translate_missing_messages_error() {
    let body = json!({"model": "test"});
    let result = test_helpers::translate_request_test("anthropic", &body, "claude-3", &json!({}));
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("messages"));
}

#[test]
fn test_translate_anthropic_default_max_tokens() {
    // When max_tokens is not specified, Anthropic should default to 4096
    let body = json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": "Hello"}]
    });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("anthropic", &body, "claude-3", &json!({})).unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["max_tokens"], 4096);
}

// ---------------------------------------------------------------------------
// Response normalization tests
// ---------------------------------------------------------------------------

#[test]
fn test_normalize_openai_response() {
    let resp = json!({
        "id": "chatcmpl-abc123",
        "object": "chat.completion",
        "created": 1700000000,
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "Hello!"},
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15
        }
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) =
        test_helpers::normalize_response_test("openai", 200, &body, "gpt-4o").unwrap();

    assert_eq!(normalized["choices"][0]["message"]["content"], "Hello!");
    assert_eq!(prompt, 10);
    assert_eq!(completion, 5);
    assert_eq!(total, 15);
}

#[test]
fn openai_filtered_content_and_generated_tool_arguments_are_preserved() {
    let resp = json!({
        "id": "chatcmpl-filter-tools",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": null},
                "finish_reason": "content_filter"
            },
            {
                "index": 1,
                "message": {"role": "assistant"},
                "finish_reason": "content_filter"
            },
            {
                "index": 2,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_partial",
                        "type": "function",
                        "function": {
                            "name": "lookup",
                            "arguments": "{\"partial\":"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            },
            {
                "index": 3,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "refusal": "I cannot help with that request."
                },
                "finish_reason": "stop"
            }
        ]
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("openai", 200, &body, "gpt-4o").unwrap();

    assert_eq!(normalized["choices"][0]["finish_reason"], "content_filter");
    assert!(normalized["choices"][0]["message"]["content"].is_null());
    assert_eq!(normalized["choices"][1]["finish_reason"], "content_filter");
    assert!(normalized["choices"][1]["message"].get("content").is_none());
    assert_eq!(
        normalized["choices"][2]["message"]["tool_calls"][0]["function"]["arguments"],
        "{\"partial\":"
    );
    assert_eq!(
        normalized["choices"][3]["message"]["refusal"],
        "I cannot help with that request."
    );
}

#[test]
fn test_sse_provider_response_is_rejected_by_buffered_json_parser() {
    let sse_body = br#"data: {"choices":[{"delta":{"content":"hello"}}]}

data: [DONE]

"#;

    let err = test_helpers::normalize_response_test("openai", 200, sse_body, "gpt-4o").unwrap_err();
    assert!(
        err.contains("failed to parse provider response"),
        "SSE should fail at the shared buffered JSON parse before provider-specific normalization, got: {err}"
    );
}

#[test]
fn test_normalize_anthropic_response() {
    let resp = json!({
        "id": "msg_123",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [{"type": "text", "text": "Hello from Claude!"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 12,
            "output_tokens": 8
        }
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) =
        test_helpers::normalize_response_test("anthropic", 200, &body, "claude-sonnet-4-20250514")
            .unwrap();

    assert_eq!(normalized["object"], "chat.completion");
    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "Hello from Claude!"
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
    assert_eq!(prompt, 12);
    assert_eq!(completion, 8);
    assert_eq!(total, 20);
}

#[test]
fn test_normalize_anthropic_max_tokens_finish() {
    let resp = json!({
        "id": "msg_max",
        "type": "message",
        "role": "assistant",
        "model": "claude-3",
        "content": [{"type": "text", "text": "Truncated"}],
        "stop_reason": "max_tokens",
        "usage": {"input_tokens": 5, "output_tokens": 100}
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("anthropic", 200, &body, "claude-3").unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "length");
}

#[test]
fn test_normalize_gemini_response() {
    let resp = json!({
        "candidates": [{
            "content": {
                "parts": [{"text": "Hello from Gemini!"}],
                "role": "model"
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 15,
            "candidatesTokenCount": 10,
            "totalTokenCount": 25
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) =
        test_helpers::normalize_response_test("google_gemini", 200, &body, "gemini-2.0-flash")
            .unwrap();

    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "Hello from Gemini!"
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
    assert_eq!(prompt, 15);
    assert_eq!(completion, 10);
    assert_eq!(total, 25);
}

#[test]
fn test_normalize_gemini_safety_filter() {
    let resp = json!({
        "candidates": [{
            "content": {"parts": [{"text": ""}], "role": "model"},
            "finishReason": "SAFETY"
        }],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 0, "totalTokenCount": 5}
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("google_gemini", 200, &body, "gemini-2.0-flash")
            .unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "content_filter");

    let candidate_blocked = json!({
        "candidates": [
            {
                "content": {"role": "model", "parts": []},
                "finishReason": "SAFETY"
            },
            {"finishReason": "IMAGE_SAFETY"}
        ],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 0, "totalTokenCount": 5}
    });
    let body = serde_json::to_vec(&candidate_blocked).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("google_vertex", 200, &body, "gemini-2.0-flash")
            .unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "content_filter");
    assert_eq!(normalized["choices"][1]["finish_reason"], "content_filter");

    let prompt_blocked = json!({
        "promptFeedback": {"blockReason": "SAFETY"},
        "usageMetadata": {"promptTokenCount": 5, "totalTokenCount": 5}
    });
    let body = serde_json::to_vec(&prompt_blocked).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("google_gemini", 200, &body, "gemini-2.0-flash")
            .unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "content_filter");
    assert!(normalized["choices"][0]["message"]["content"].is_null());
}

#[test]
fn test_normalize_bedrock_response() {
    let resp = json!({
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": "Hello from Bedrock!"}]
            }
        },
        "stopReason": "end_turn",
        "usage": {
            "inputTokens": 20,
            "outputTokens": 15,
            "totalTokens": 35
        }
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) = test_helpers::normalize_response_test(
        "aws_bedrock",
        200,
        &body,
        "anthropic.claude-3-sonnet",
    )
    .unwrap();

    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "Hello from Bedrock!"
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
    assert_eq!(prompt, 20);
    assert_eq!(completion, 15);
    assert_eq!(total, 35);
}

#[test]
fn test_normalize_cohere_response() {
    let resp = json!({
        "id": "chat-123",
        "model": "command-r-plus",
        "finish_reason": "COMPLETE",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "Hello from Cohere!"}]
        },
        "usage": {
            "tokens": {
                "input_tokens": 8,
                "output_tokens": 6
            }
        }
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) =
        test_helpers::normalize_response_test("cohere", 200, &body, "command-r-plus").unwrap();

    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "Hello from Cohere!"
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
    assert_eq!(prompt, 8);
    assert_eq!(completion, 6);
    assert_eq!(total, 14);
}

#[test]
fn native_normalizers_preserve_all_supported_blocks_candidates_and_tool_calls() {
    let anthropic = json!({
        "id": "msg_tools",
        "type": "message",
        "role": "assistant",
        "model": "claude-3",
        "content": [
            {"type": "text", "text": "first"},
            {"type": "text", "text": " second"},
            {"type": "tool_use", "id": "call_1", "name": "lookup", "input": {"q": "one"}},
            {"type": "tool_use", "id": "call_2", "name": "lookup", "input": {"q": "two"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 4, "output_tokens": 5}
    });
    let anthropic_body = serde_json::to_vec(&anthropic).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("anthropic", 200, &anthropic_body, "claude-3")
            .unwrap();
    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "first second"
    );
    assert_eq!(
        normalized["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "tool_calls");

    let gemini = json!({
        "responseId": "gemini-multi",
        "modelVersion": "gemini-2",
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [{"text": "one"}, {"text": " two"}]
                },
                "finishReason": "STOP"
            },
            {
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": "tool"},
                        {"functionCall": {"name": "lookup", "args": {"q": "x"}}}
                    ]
                },
                "finishReason": "STOP"
            }
        ]
    });
    let gemini_body = serde_json::to_vec(&gemini).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("google_gemini", 200, &gemini_body, "gemini-2")
            .unwrap();
    assert_eq!(normalized["choices"].as_array().unwrap().len(), 2);
    assert_eq!(normalized["choices"][0]["message"]["content"], "one two");
    assert_eq!(
        normalized["choices"][1]["message"]["tool_calls"][0]["function"]["name"],
        "lookup"
    );

    let (vertex_normalized, _, _, _) =
        test_helpers::normalize_response_test("google_vertex", 200, &gemini_body, "gemini-2")
            .unwrap();
    assert_eq!(vertex_normalized["choices"].as_array().unwrap().len(), 2);
    assert_eq!(
        vertex_normalized["choices"][0]["message"]["content"],
        "one two"
    );
    assert_eq!(
        vertex_normalized["choices"][1]["message"]["tool_calls"][0]["function"]["name"],
        "lookup"
    );

    let bedrock = json!({
        "output": {"message": {"role": "assistant", "content": [
            {"text": "first"},
            {"text": " second"},
            {"toolUse": {"toolUseId": "call_b", "name": "lookup", "input": {"q": "x"}}}
        ]}},
        "stopReason": "tool_use"
    });
    let bedrock_body = serde_json::to_vec(&bedrock).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("aws_bedrock", 200, &bedrock_body, "bedrock-model")
            .unwrap();
    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "first second"
    );
    assert_eq!(
        normalized["choices"][0]["message"]["tool_calls"][0]["id"],
        "call_b"
    );

    let cohere = json!({
        "id": "cohere-tools",
        "model": "command-r",
        "finish_reason": "TOOL_CALL",
        "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "first"},
                {"type": "text", "text": " second"}
            ],
            "tool_calls": [
                {
                    "id": "call_c1",
                    "type": "function",
                    "function": {"name": "lookup", "arguments": "{\"q\":\"one\"}"}
                },
                {
                    "id": "call_c2",
                    "type": "function",
                    "function": {"name": "lookup", "arguments": "{\"q\":\"two\"}"}
                }
            ]
        }
    });
    let cohere_body = serde_json::to_vec(&cohere).unwrap();
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("cohere", 200, &cohere_body, "command-r").unwrap();
    assert_eq!(
        normalized["choices"][0]["message"]["content"],
        "first second"
    );
    assert_eq!(
        normalized["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(normalized["choices"][0]["finish_reason"], "tool_calls");
}

#[test]
fn malformed_provider_success_shapes_are_rejected() {
    for (provider, body) in [
        ("openai", json!({})),
        ("openai", json!({"choices": []})),
        (
            "openai",
            json!({
                "id": "chatcmpl-invalid-refusal",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": null, "refusal": {}},
                    "finish_reason": "stop"
                }]
            }),
        ),
        (
            "anthropic",
            json!({"type": "message", "role": "assistant", "content": []}),
        ),
        ("google_gemini", json!({"candidates": []})),
        (
            "google_gemini",
            json!({
                "responseId": 42,
                "candidates": [{
                    "content": {"role": "model", "parts": [{"text": "ok"}]},
                    "finishReason": "STOP"
                }]
            }),
        ),
        ("aws_bedrock", json!({"output": {}})),
        (
            "cohere",
            json!({"id": "x", "message": {"role": "assistant", "content": []}}),
        ),
        (
            "anthropic",
            json!({
                "type": "message",
                "role": "assistant",
                "id": "msg-empty",
                "model": "claude-test",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": ""}]
            }),
        ),
        (
            "google_gemini",
            json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [{"text": ""}]},
                    "finishReason": "STOP"
                }]
            }),
        ),
        (
            "aws_bedrock",
            json!({
                "output": {
                    "message": {"role": "assistant", "content": [{"text": ""}]}
                },
                "stopReason": "end_turn"
            }),
        ),
        (
            "cohere",
            json!({
                "id": "cohere-empty",
                "finish_reason": "COMPLETE",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "text", "text": ""}]
                }
            }),
        ),
    ] {
        let body = serde_json::to_vec(&body).unwrap();
        assert!(
            test_helpers::normalize_response_test(provider, 200, &body, "model").is_err(),
            "{provider} malformed 2xx must not normalize to empty success"
        );
    }
}

#[test]
fn test_normalize_error_response() {
    let resp = json!({"error": {"message": "rate limited"}});
    let body = serde_json::to_vec(&resp).unwrap();
    let (normalized, prompt, completion, total) =
        test_helpers::normalize_response_test("openai", 429, &body, "gpt-4o").unwrap();

    assert!(
        normalized["error"]["message"]
            .as_str()
            .unwrap()
            .contains("429")
    );
    assert_eq!(normalized["error"]["type"], "upstream_error");
    assert!(normalized["error"]["param"].is_null());
    assert_eq!(normalized["error"]["code"], "upstream_error");
    assert_eq!(prompt, 0);
    assert_eq!(completion, 0);
    assert_eq!(total, 0);
}

#[test]
fn test_normalize_error_body_is_not_reflected() {
    let body = br#"secret provider diagnostic and credential-like detail"#;
    let (normalized, _, _, _) =
        test_helpers::normalize_response_test("openai", 500, body, "gpt-4o").unwrap();

    let message = normalized["error"]["message"].as_str().unwrap();
    assert!(!message.contains("secret provider diagnostic"));
    assert!(message.contains("500"));
}

#[test]
fn test_normalize_missing_token_fields() {
    // OpenAI response without usage field
    let resp = json!({
        "id": "chatcmpl-abc",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hi"}, "finish_reason": "stop"}]
    });
    let body = serde_json::to_vec(&resp).unwrap();
    let (_, prompt, completion, total) =
        test_helpers::normalize_response_test("openai", 200, &body, "gpt-4o").unwrap();

    assert_eq!(prompt, 0);
    assert_eq!(completion, 0);
    assert_eq!(total, 0);
}

// ---------------------------------------------------------------------------
// All provider types test
// ---------------------------------------------------------------------------

#[test]
fn test_all_openai_compatible_providers() {
    // All these should produce the standard OpenAI URL or their own base URL
    let compatible_providers = vec![
        ("openai", "https://api.openai.com/v1/chat/completions"),
        ("mistral", "https://api.mistral.ai/v1/chat/completions"),
        ("xai", "https://api.x.ai/v1/chat/completions"),
        ("deepseek", "https://api.deepseek.com/v1/chat/completions"),
        ("meta_llama", "https://api.llama.com/v1/chat/completions"),
        (
            "hugging_face",
            "https://router.huggingface.co/v1/chat/completions",
        ),
    ];

    let body = json!({
        "model": "test-model",
        "messages": [{"role": "user", "content": "Hello"}]
    });

    for (provider_type, expected_url) in compatible_providers {
        let (url, _, body_bytes) =
            test_helpers::translate_request_test(provider_type, &body, "test-model", &json!({}))
                .unwrap();
        assert_eq!(url, expected_url, "URL mismatch for {provider_type}");

        let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(
            parsed["model"], "test-model",
            "model mismatch for {provider_type}"
        );
    }
}

// ---------------------------------------------------------------------------
// URL template — built once at config-load time and rendered per-request.
// These tests pin the rendered URLs so the cached-template optimization
// cannot silently change wire-level behavior.
// ---------------------------------------------------------------------------

#[test]
fn test_url_template_azure_openai_is_static() {
    let url = test_helpers::build_provider_url_for_test(
        "azure_openai",
        &json!({
            "azure_resource": "myco",
            "azure_deployment": "prod",
            "azure_api_version": "2024-06-01"
        }),
        "ignored-model-name",
    )
    .unwrap();
    assert_eq!(
        url,
        "https://myco.openai.azure.com/openai/deployments/prod/chat/completions?api-version=2024-06-01"
    );
}

#[test]
fn test_url_template_gemini_embeds_model() {
    let url = test_helpers::build_provider_url_for_test("google_gemini", &json!({}), "gemini-pro")
        .unwrap();
    assert_eq!(
        url,
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent"
    );
}

#[test]
fn test_url_template_vertex_embeds_region_project_and_model() {
    let url = test_helpers::build_provider_url_for_test(
        "google_vertex",
        &json!({
            "google_project_id": "my-proj",
            "google_region": "europe-west1"
        }),
        "gemini-1.5-pro",
    )
    .unwrap();
    assert_eq!(
        url,
        "https://europe-west1-aiplatform.googleapis.com/v1/projects/my-proj/locations/europe-west1/publishers/google/models/gemini-1.5-pro:generateContent"
    );
}

#[test]
fn test_url_template_bedrock_embeds_region_and_model() {
    let url = test_helpers::build_provider_url_for_test(
        "aws_bedrock",
        &json!({"aws_region": "us-west-2"}),
        "anthropic.claude-3-sonnet",
    )
    .unwrap();
    assert_eq!(
        url,
        "https://bedrock-runtime.us-west-2.amazonaws.com/model/anthropic.claude-3-sonnet/converse"
    );
}

#[test]
fn test_url_template_bedrock_derives_the_china_partition_suffix() {
    let url = test_helpers::build_provider_url_for_test(
        "aws_bedrock",
        &json!({"aws_region": "cn-northwest-1"}),
        "anthropic.claude-3-sonnet",
    )
    .unwrap();
    assert_eq!(
        url,
        "https://bedrock-runtime.cn-northwest-1.amazonaws.com.cn/model/anthropic.claude-3-sonnet/converse"
    );
}

#[test]
fn test_url_template_explicit_base_url_overrides_provider_logic() {
    // When the operator supplies `base_url`, the template renders that
    // exact URL regardless of provider type.
    let url = test_helpers::build_provider_url_for_test(
        "azure_openai",
        &json!({"base_url": "https://internal.proxy/v1/chat"}),
        "anything",
    )
    .unwrap();
    assert_eq!(url, "https://internal.proxy/v1/chat");
}

// ---------------------------------------------------------------------------
// SSRF guard: scheme + IP allowlist on operator-supplied base_url.
//
// Construction-time validation prevents an admin-API attacker who
// compromises plugin config from pivoting through the gateway to
// internal services (cloud metadata, RFC 1918, loopback). Tests use
// the `validate_base_url_test` helper to thread the policy directly,
// avoiding `std::env` mutation that would race other tests.
// ---------------------------------------------------------------------------

#[test]
fn test_base_url_https_accepted() {
    // Default policy (`both`) lets any host through; only the scheme matters.
    let res = test_helpers::validate_base_url_test("openai", "https://example.com", false, "both");
    assert!(
        res.is_ok(),
        "https://example.com should be accepted: {res:?}"
    );
}

#[test]
fn test_base_url_empty_authority_rejected() {
    let err = test_helpers::validate_base_url_test("openai", "https:///v1/chat", false, "both")
        .unwrap_err();
    assert!(err.contains("no host"), "got: {err}");
}

#[test]
fn test_base_url_http_rejected_without_allow_plaintext() {
    let err = test_helpers::validate_base_url_test("openai", "http://example.com", false, "both")
        .unwrap_err();
    assert!(err.contains("http://"), "got: {err}");
    assert!(err.contains("allow_plaintext"), "got: {err}");
}

#[test]
fn test_base_url_http_accepted_with_allow_plaintext_opt_in() {
    // Operators on isolated networks (test rigs, on-prem mock providers)
    // can opt-in to plaintext explicitly.
    let res = test_helpers::validate_base_url_test("internal", "http://example.com", true, "both");
    assert!(
        res.is_ok(),
        "http with allow_plaintext should be accepted: {res:?}"
    );
}

#[test]
fn test_base_url_aws_metadata_rejected_under_public_policy() {
    // The exact case from the bug report: an admin-API attacker can no longer
    // point an AI federation provider at AWS instance metadata.
    let err = test_helpers::validate_base_url_test(
        "openai",
        "https://169.254.169.254/latest/meta-data/",
        false,
        "public",
    )
    .unwrap_err();
    assert!(
        err.contains("169.254.169.254"),
        "should mention metadata IP: {err}"
    );
    assert!(
        err.contains("backend egress policy"),
        "should reference policy: {err}"
    );
}

#[test]
fn test_base_url_rfc1918_rejected_under_public_policy() {
    let err = test_helpers::validate_base_url_test("openai", "https://10.0.0.1/", false, "public")
        .unwrap_err();
    assert!(err.contains("10.0.0.1"), "got: {err}");
}

#[test]
fn test_base_url_loopback_rejected_under_public_policy() {
    let err = test_helpers::validate_base_url_test("openai", "https://127.0.0.1/", false, "public")
        .unwrap_err();
    assert!(err.contains("127.0.0.1"), "got: {err}");
}

#[test]
fn test_base_url_link_local_rejected_under_public_policy() {
    // 169.254.0.0/16 includes AWS IMDS but also any link-local IP.
    let err =
        test_helpers::validate_base_url_test("openai", "https://169.254.42.42/", false, "public")
            .unwrap_err();
    assert!(err.contains("169.254.42.42"), "got: {err}");
}

#[test]
fn test_base_url_ipv6_loopback_rejected_under_public_policy() {
    let err = test_helpers::validate_base_url_test("openai", "https://[::1]/", false, "public")
        .unwrap_err();
    assert!(err.contains("::1"), "got: {err}");
}

#[test]
fn test_base_url_private_ip_allowed_under_both_policy() {
    // Default `both` policy is permissive — operators who set this know
    // private IPs may be intentional (on-prem, internal DNS).
    let res = test_helpers::validate_base_url_test("openai", "https://10.0.0.1/", false, "both");
    assert!(
        res.is_ok(),
        "10.0.0.1 should be accepted under 'both' policy: {res:?}"
    );
}

#[test]
fn test_base_url_public_ip_allowed_under_public_policy() {
    let res =
        test_helpers::validate_base_url_test("openai", "https://8.8.8.8/api/", false, "public");
    assert!(res.is_ok(), "8.8.8.8 should be accepted: {res:?}");
}

#[test]
fn test_base_url_hostname_passes_under_public_policy() {
    // Hostnames are not blocked at config time — runtime DNS resolution
    // through `DnsCacheResolver` re-applies the policy after lookup.
    // This is documented in `validate_base_url`'s rustdoc.
    let res = test_helpers::validate_base_url_test(
        "openai",
        "https://internal.corp.example.com/v1/chat",
        false,
        "public",
    );
    assert!(
        res.is_ok(),
        "hostnames are deferred to runtime DNS check: {res:?}"
    );
}

#[test]
fn test_base_url_unparseable_rejected() {
    let err =
        test_helpers::validate_base_url_test("openai", "not a url", false, "both").unwrap_err();
    assert!(
        err.contains("invalid base_url") || err.contains("invalid"),
        "got: {err}"
    );
}

#[test]
fn test_base_url_unsupported_scheme_rejected() {
    let err = test_helpers::validate_base_url_test("openai", "file:///etc/passwd", false, "both")
        .unwrap_err();
    assert!(
        err.contains("must use a lowercase explicit `https://` or `http://` scheme"),
        "got: {err}"
    );
}

#[test]
fn test_construction_rejects_metadata_base_url() {
    // End-to-end: AiFederation::new() must refuse to construct when an
    // operator base_url uses an unsafe scheme.
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": "http://attacker.example.com/openai/v1/chat",
        }]
    });
    let http_client = create_test_http_client();
    let err = ferrum_edge::plugins::ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("http://"), "got: {err}");
    assert!(err.contains("allow_plaintext"), "got: {err}");
}

#[test]
fn test_construction_uses_resolved_backend_allow_ips_policy() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": "https://169.254.169.254/latest/meta-data/",
        }]
    });
    let http_client = create_test_http_client_with_backend_allow_ips(BackendAllowIps::Public);
    let err = ferrum_edge::plugins::ai_federation::AiFederation::new(&config, http_client)
        .err()
        .unwrap();
    assert!(err.contains("169.254.169.254"), "got: {err}");
    assert!(
        err.contains("denied by backend egress policy"),
        "got: {err}"
    );
}

#[test]
fn test_construction_accepts_plaintext_with_opt_in() {
    let config = json!({
        "providers": [{
            "name": "internal",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": "http://internal-llm.local:8080/v1/chat",
            "allow_plaintext": true,
        }]
    });
    let http_client = create_test_http_client();
    let result = ferrum_edge::plugins::ai_federation::AiFederation::new(&config, http_client);
    assert!(
        result.is_ok(),
        "allow_plaintext: true should permit http://: {:?}",
        result.err()
    );
}

#[test]
fn test_construction_accepts_https_base_url() {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": "https://api.openai.com/v1/chat/completions",
        }]
    });
    let http_client = create_test_http_client();
    assert!(ferrum_edge::plugins::ai_federation::AiFederation::new(&config, http_client).is_ok());
}

// ---------------------------------------------------------------------------
// #11: streaming requests must be rejected with a clear error, not silently
// broken (opaque 502 for OpenAI-compatible SSE, or silent buffered downgrade
// for the translating providers).
// ---------------------------------------------------------------------------

#[test]
fn test_request_wants_streaming_detection() {
    // Only a real boolean `true` counts as streaming.
    assert!(test_helpers::request_wants_streaming(
        &json!({"stream": true})
    ));
    assert!(!test_helpers::request_wants_streaming(
        &json!({"stream": false})
    ));
    // Stringly-typed and non-boolean values are NOT treated as streaming —
    // they would not make the provider stream either.
    assert!(!test_helpers::request_wants_streaming(
        &json!({"stream": "true"})
    ));
    assert!(!test_helpers::request_wants_streaming(
        &json!({"stream": 1})
    ));
    // Missing field → not streaming.
    assert!(!test_helpers::request_wants_streaming(
        &json!({"model": "gpt-4o"})
    ));
}

fn streaming_plugin() -> ai_federation::AiFederation {
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }]
    });
    ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap()
}

fn post_json_ctx(body: &Value) -> RequestContext {
    post_json_ctx_with_raw_body(serde_json::to_string(body).unwrap())
}

fn post_json_ctx_with_raw_body(body: String) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat".to_string(),
    );
    // Stand in for the protocol entry path's plugin-cache presentation digest
    // so dedup can retain a finalized representation under a provable policy.
    set_response_presentation_policy_digest_for_test(&mut ctx, Some([0x5a; 32]));
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.request_body_bytes = Some(Bytes::from(body.clone()));
    ctx.metadata.insert("request_body".to_string(), body);
    ctx
}

fn post_json_ctx_without_body() -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(&mut ctx, Some([0x5a; 32]));
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx
}

fn json_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "application/json".to_string());
    h
}

fn multimodal_image_request(model: &str) -> Value {
    json!({
        "model": model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this image?"},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
            ]
        }]
    })
}

fn multimodal_data_url_request(model: &str) -> Value {
    json!({
        "model": model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this image?"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,aGVsbG8="}}
            ]
        }]
    })
}

async fn mount_gemini_success(server: &MockServer) {
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "candidates": [{
                "content": {
                    "parts": [{"text": "It is a test image."}],
                    "role": "model"
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 12,
                "candidatesTokenCount": 7,
                "totalTokenCount": 19
            },
            "modelVersion": "gemini-2.0-flash"
        })))
        .mount(server)
        .await;
}

fn gemini_plugin(
    server: &MockServer,
    multimodal_mode: Option<&str>,
) -> ai_federation::AiFederation {
    let mut provider = json!({
        "name": "gemini",
        "provider_type": "google_gemini",
        "api_key": "gemini-test",
        "model_patterns": ["gemini-*"],
        "base_url": server.uri(),
        "allow_plaintext": true
    });
    if let Some(mode) = multimodal_mode {
        provider["multimodal_mode"] = Value::String(mode.to_string());
    }
    let config = json!({ "providers": [provider] });
    ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap()
}

async fn first_received_json(server: &MockServer) -> Value {
    for _ in 0..20 {
        if let Some(requests) = server.received_requests().await
            && let Some(request) = requests.first()
        {
            return request.body_json().expect("provider request body is JSON");
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("mock provider did not receive request");
}

async fn assert_no_provider_requests(server: &MockServer) {
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "provider should not have received a request"
    );
}

#[tokio::test]
async fn translated_provider_rejects_image_url_by_default() {
    let server = MockServer::start().await;
    let plugin = gemini_plugin(&server, None);
    let body = multimodal_image_request("gemini-2.0-flash");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["code"], "provider_translation_failed");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("image_url"), "got: {message}");
            assert!(message.contains("reject"), "got: {message}");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }

    assert!(
        !ctx.metadata
            .contains_key("ai_federation_multimodal_dropped_parts")
    );
    assert_no_provider_requests(&server).await;
}

#[tokio::test]
async fn gemini_multimodal_translation_preserves_data_url_image() {
    let server = MockServer::start().await;
    mount_gemini_success(&server).await;
    let plugin = gemini_plugin(&server, Some("translate"));
    let body = multimodal_data_url_request("gemini-2.0-flash");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected provider response, got {other:?}"),
    }

    let outbound = first_received_json(&server).await;
    let parts = outbound["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts[0]["text"], "What is in this image?");
    // Data URLs translate to Gemini `inlineData`, not `fileData`.
    assert_eq!(parts[1]["inlineData"]["mimeType"], "image/png");
    assert_eq!(parts[1]["inlineData"]["data"], "aGVsbG8=");
    assert!(parts[1].get("fileData").is_none());
}

#[tokio::test]
async fn gemini_multimodal_translate_rejects_remote_http_image_url() {
    // Gemini `fileData` only accepts a Files API URI or `gs://` GCS URI, and the
    // plugin does not fetch/inline remote images. A remote HTTP(S) `image_url`
    // must therefore be rejected at the policy gate (clean 400) instead of
    // producing a `fileData.fileUri` request the provider cannot fulfill.
    let server = MockServer::start().await;
    mount_gemini_success(&server).await;
    let plugin = gemini_plugin(&server, Some("translate"));
    let body = multimodal_image_request("gemini-2.0-flash");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("data URL"), "got: {message}");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }

    assert_no_provider_requests(&server).await;
}

async fn mount_openai_success(server: &MockServer) {
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-fallback",
            "object": "chat.completion",
            "created": 1700000000,
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "Served by the fallback provider."},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn completed_federation_call_publishes_non_replayable_dedup_tombstone() {
    let server = MockServer::start().await;
    mount_openai_success(&server).await;
    let federation_config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]
    });
    let federation =
        ai_federation::AiFederation::new(&federation_config, create_test_http_client()).unwrap();
    let dedup = RequestDeduplication::new(
        &json!({
            "applicable_methods": ["POST"],
            "enforce_required": true
        }),
        create_test_http_client(),
    )
    .unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut headers = json_headers();
    headers.insert(
        "idempotency-key".to_string(),
        "federated-call-1".to_string(),
    );
    let mut first_ctx = post_json_ctx(&request);

    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, response_body) =
        match run_federation_final_body(&federation, &mut first_ctx, &headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected provider response, got {other:?}"),
        };
    assert_eq!(status, 200);

    // Mirror the core synthetic-response lifecycle: the early final-body pass
    // retains ownership, then the observe-only committed hook publishes a safe
    // completed tombstone after every response decision is final.
    first_ctx.metadata.insert(
        "ferrum:synthetic_short_circuit".to_string(),
        "true".to_string(),
    );
    assert!(matches!(
        dedup
            .on_final_response_body(
                &mut first_ctx,
                status,
                &response_headers,
                response_body.as_ref(),
            )
            .await,
        PluginResult::Continue
    ));
    first_ctx.metadata.remove("ferrum:synthetic_short_circuit");
    dedup
        .on_response_committed(
            &mut first_ctx,
            status,
            &response_headers,
            response_body.as_ref(),
        )
        .await;

    let mut retry_ctx = post_json_ctx(&request);
    let retry = dedup.before_proxy(&mut retry_ctx, &mut headers).await;
    match retry {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409);
            assert!(String::from_utf8_lossy(&body).contains("cannot be replayed safely"));
        }
        other => panic!("expected completed-operation tombstone, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// PR #6822: federation sanitizes the provider's response headers before
/// normalization, so `ai_semantic_cache` cannot see an origin `Cache-Control`
/// or `Set-Cookie`. Federation therefore records retention eligibility from the
/// ORIGINAL headers, and the composed cache + federation chain retains an
/// answer (one provider call for two identical requests) only when the origin
/// allowed it.
#[tokio::test]
async fn semantic_cache_retains_federation_answers_only_when_the_origin_allows_it() {
    use ferrum_edge::_test_support::finalize_plugin_rejection_for_test;
    use ferrum_edge::plugins::ai_semantic_cache::AiSemanticCache;

    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Capital of France?"}]
    });
    let request_bytes = serde_json::to_vec(&request).unwrap();
    for (origin_header, expect_cached) in [
        (None, true),
        (Some(("cache-control", "no-store")), false),
        (Some(("cache-control", "max-age=60, private")), false),
        (Some(("set-cookie", "sid=origin-session")), false),
    ] {
        let server = MockServer::start().await;
        let mut template = ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-origin",
            "object": "chat.completion",
            "created": 1700000000,
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "Paris."},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        }));
        if let Some((name, value)) = origin_header {
            template = template.insert_header(name, value);
        }
        Mock::given(method("POST"))
            .respond_with(template)
            .mount(&server)
            .await;
        let federation = Arc::new(
            ai_federation::AiFederation::new(
                &json!({
                    "providers": [{
                        "name": "openai",
                        "provider_type": "openai",
                        "api_key": "sk-test",
                        "model_patterns": ["gpt-*"],
                        "base_url": server.uri(),
                        "allow_plaintext": true
                    }]
                }),
                create_test_http_client(),
            )
            .unwrap(),
        );
        let cache = Arc::new(
            AiSemanticCache::new(&json!({"ttl_seconds": 300}), create_test_http_client()).unwrap(),
        );
        let plugins: Vec<Arc<dyn Plugin>> = vec![
            Arc::clone(&cache) as Arc<dyn Plugin>,
            Arc::clone(&federation) as Arc<dyn Plugin>,
        ];
        let headers = json_headers();
        for _ in 0..2 {
            let mut ctx = post_json_ctx(&request);
            let mut result = cache
                .on_final_request_body_with_context(&mut ctx, &headers, &request_bytes)
                .await;
            if matches!(result, PluginResult::Continue) {
                result = run_federation_final_body(&federation, &mut ctx, &headers).await;
            }
            match finalize_plugin_rejection_for_test(&plugins, &mut ctx, result).await {
                PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
                other => panic!("expected a 200 answer, got {other:?}"),
            }
        }
        let provider_calls = server.received_requests().await.unwrap().len();
        assert_eq!(
            provider_calls,
            if expect_cached { 1 } else { 2 },
            "origin header {origin_header:?}: cached={expect_cached}"
        );
        assert_eq!(
            cache.tracked_keys_count(),
            Some(usize::from(expect_cached)),
            "origin header {origin_header:?}"
        );
    }
}

#[tokio::test]
async fn prewire_concurrency_rejection_releases_dedup_inflight_marker() {
    let server = MockServer::start().await;
    let federation_config = json!({
        "max_concurrent_requests": 1,
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]
    });
    let federation =
        ai_federation::AiFederation::new(&federation_config, create_test_http_client()).unwrap();
    let dedup = RequestDeduplication::new(
        &json!({
            "applicable_methods": ["POST"],
            "enforce_required": true
        }),
        create_test_http_client(),
    )
    .unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut headers = json_headers();
    headers.insert(
        "idempotency-key".to_string(),
        "federation-concurrency-1".to_string(),
    );
    let mut first_ctx = post_json_ctx(&request);

    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    test_helpers::close_request_slots_for_test(&federation);
    let (status, response_headers, response_body) =
        match run_federation_final_body(&federation, &mut first_ctx, &headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected concurrency rejection, got {other:?}"),
        };
    assert_eq!(status, 503);
    assert_eq!(
        first_ctx
            .metadata
            .get("ferrum:release_dedup_inflight_on_commit"),
        Some(&"true".to_string())
    );
    assert!(
        !first_ctx
            .metadata
            .contains_key("ferrum:external_operation_completed")
    );

    // Non-2xx synthetic responses skip the response-body hook. The committed
    // hook must still release the pre-I/O ownership marker.
    dedup
        .on_response_committed(
            &mut first_ctx,
            status,
            &response_headers,
            response_body.as_ref(),
        )
        .await;

    let mut retry_ctx = post_json_ctx(&request);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(server.received_requests().await.unwrap().is_empty());
}

fn two_provider_config(primary: &MockServer, secondary: &MockServer) -> Value {
    json!({
        "providers": [
            {
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-primary",
                "priority": 1,
                "model_patterns": ["gpt-*"],
                "base_url": primary.uri(),
                "allow_plaintext": true
            },
            {
                "name": "secondary",
                "provider_type": "openai",
                "api_key": "sk-secondary",
                "priority": 2,
                "model_patterns": ["gpt-*"],
                "base_url": secondary.uri(),
                "allow_plaintext": true
            }
        ]
    })
}

#[tokio::test]
async fn committed_success_normalization_failure_never_replays() {
    let completion = json!({
        "id": "chatcmpl-committed",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "Already generated."},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    });
    let mut drifted_object = completion.clone();
    drifted_object["object"] = json!("chat.completion.changed");
    let mut missing_function_call = completion;
    missing_function_call["choices"][0]["finish_reason"] = json!("function_call");
    missing_function_call["choices"][0]["message"] = json!({
        "role": "assistant",
        "content": null
    });

    // Exercise a drifted object type, an announced call that is missing, an
    // incomplete schema, and invalid JSON. Completed non-200 successes share
    // the same boundary.
    for (status, body) in [
        (200, drifted_object.to_string()),
        (201, missing_function_call.to_string()),
        (202, "{}".to_string()),
        (299, "not json".to_string()),
    ] {
        for allow_ambiguous in [false, true] {
            let primary = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body.clone()))
                .mount(&primary)
                .await;
            let secondary = MockServer::start().await;
            mount_openai_success(&secondary).await;
            let mut config = two_provider_config(&primary, &secondary);
            if allow_ambiguous {
                config["fallback_on_ambiguous_errors"] = json!(true);
            }
            let plugin =
                ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
            let dedup = RequestDeduplication::new(
                &json!({"applicable_methods": ["POST"], "enforce_required": true}),
                create_test_http_client(),
            )
            .unwrap();
            let request = json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hello"}]
            });
            let mut headers = json_headers();
            headers.insert(
                "idempotency-key".to_string(),
                format!("committed-normalization-{status}-{allow_ambiguous}"),
            );
            let mut ctx = post_json_ctx(&request);
            assert!(matches!(
                dedup.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
            let (response_status, response_headers, response_body) =
                match run_federation_final_body(&plugin, &mut ctx, &headers).await {
                    PluginResult::RejectBinary {
                        status_code,
                        headers,
                        body,
                    } => (status_code, headers, body),
                    other => panic!("expected normalization error, got {other:?}"),
                };
            assert_eq!(response_status, 502);
            let parsed: Value = serde_json::from_slice(&response_body).unwrap();
            assert_eq!(parsed["error"]["code"], "response_normalization_failed");
            assert_eq!(ctx.metadata["ai_federation_provider"], "primary");
            assert_eq!(ctx.metadata["ai_federation_status"], status.to_string());
            assert_eq!(ctx.metadata["ferrum:external_operation_completed"], "true");

            // A synthetic 502 skips the success-only body hook. Its commit
            // must still publish the completed-operation tombstone so a
            // client retry cannot restart either provider.
            dedup
                .on_response_committed(
                    &mut ctx,
                    response_status,
                    &response_headers,
                    response_body.as_ref(),
                )
                .await;
            let mut retry_ctx = post_json_ctx(&request);
            match dedup.before_proxy(&mut retry_ctx, &mut headers).await {
                PluginResult::RejectBinary {
                    status_code, body, ..
                } => {
                    assert_eq!(status_code, 409);
                    assert!(String::from_utf8_lossy(&body).contains("cannot be replayed safely"));
                }
                other => panic!("expected completed-operation tombstone, got {other:?}"),
            }
            assert_eq!(primary.received_requests().await.unwrap().len(), 1);
            assert!(secondary.received_requests().await.unwrap().is_empty());
        }
    }
}

#[test]
fn committed_success_status_cannot_be_configured_for_fallback() {
    let mut config = json!({
        "providers": [{
            "name": "primary",
            "provider_type": "openai",
            "api_key": "sk-test"
        }]
    });
    for status in 200..300 {
        config["fallback_on_status_codes"] = json!([429, status]);
        let error = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .expect("a completed success must not enable a second generation");
        assert!(error.contains("cannot replay committed success status"));
    }
    config["fallback_on_status_codes"] = json!([100, 199, 300, 429, 599]);
    assert!(ai_federation::AiFederation::new(&config, create_test_http_client()).is_ok());
}

#[tokio::test]
async fn redirect_response_still_falls_through_to_next_provider() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(302).set_body_json(json!({})))
        .mount(&primary)
        .await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;

    let plugin = ai_federation::AiFederation::new(
        &two_provider_config(&primary, &secondary),
        create_test_http_client(),
    )
    .unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body["choices"][0]["message"]["content"],
                "Served by the fallback provider."
            );
        }
        other => panic!("expected normalized fallback response, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata.get("ai_federation_provider"),
        Some(&"secondary".to_string())
    );
    assert_eq!(primary.received_requests().await.unwrap().len(), 1);
    assert_eq!(secondary.received_requests().await.unwrap().len(), 1);
    assert_eq!(ctx.metadata["ai_total_tokens"], "15");
}

#[tokio::test]
async fn malformed_success_records_original_provider_status_before_normalization() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let config = json!({
        "fallback_enabled": false,
        "providers": [{
            "name": "primary",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);

    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 502,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata.get("ai_federation_provider"),
        Some(&"primary".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_status"),
        Some(&"200".to_string())
    );
}

#[tokio::test]
async fn normalized_size_failure_preserves_original_provider_status() {
    let server = MockServer::start().await;
    let native = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "name": "lookup",
                        "args": {"quoted": "\\\"\\\"\\\"\\\"\\\"\\\"\\\"\\\""}
                    }
                }]
            },
            "finishReason": "STOP"
        }]
    });
    let native_bytes = serde_json::to_vec(&native).unwrap();
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(native_bytes.clone()))
        .mount(&server)
        .await;
    let config = json!({
        "fallback_enabled": false,
        "providers": [{
            "name": "gemini",
            "provider_type": "google_gemini",
            "api_key": "gemini-test",
            "model_patterns": ["gemini-*"],
            "base_url": server.uri(),
            "allow_plaintext": true,
            "max_response_body_bytes": native_bytes.len()
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gemini-2",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);

    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "provider_response_too_large");
        }
        other => panic!("expected normalized-size rejection, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata.get("ai_federation_provider"),
        Some(&"gemini".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_status"),
        Some(&"200".to_string())
    );
}

#[tokio::test]
async fn completed_invalid_json_sse_and_native_schema_failures_never_replay() {
    for (provider_type, malformed_body) in [
        ("openai", "not-json"),
        (
            "openai",
            "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n",
        ),
        ("anthropic", "{}"),
    ] {
        let primary = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(malformed_body))
            .mount(&primary)
            .await;
        let secondary = MockServer::start().await;
        mount_openai_success(&secondary).await;
        let config = json!({"providers": [
            {
                "name": "primary",
                "provider_type": provider_type,
                "api_key": "sk-primary",
                "priority": 1,
                "model_patterns": ["gpt-*"],
                "base_url": primary.uri(),
                "allow_plaintext": true
            },
            {
                "name": "secondary",
                "provider_type": "openai",
                "api_key": "sk-secondary",
                "priority": 2,
                "model_patterns": ["gpt-*"],
                "base_url": secondary.uri(),
                "allow_plaintext": true
            }
        ]});
        let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
        let request = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}]
        });
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        match result {
            PluginResult::RejectBinary {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502, "{provider_type}");
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], "response_normalization_failed");
            }
            other => panic!("{provider_type}: expected normalization error, got {other:?}"),
        }
        assert_eq!(ctx.metadata["ai_federation_provider"], "primary");
        assert_eq!(ctx.metadata["ai_federation_status"], "200");
        assert_eq!(ctx.metadata["ferrum:external_operation_completed"], "true");
        assert_eq!(primary.received_requests().await.unwrap().len(), 1);
        assert!(secondary.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn proven_pre_wire_connection_failure_uses_network_fallback() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let config = replay_safety_config(&primary_url, &secondary, false);
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 200,
            ..
        }
    ));
    assert_eq!(secondary.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn provider_redirect_status_and_safe_headers_are_preserved_without_following() {
    let server = MockServer::start().await;
    let location = format!("{}/credential-target", server.uri());
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", location.as_str())
                .insert_header("retry-after", "30")
                .insert_header("x-request-id", "req-safe")
                .insert_header("set-cookie", "secret=session")
                .insert_header("x-evil", "must-not-cross")
                .set_body_json(json!({"redirect": true})),
        )
        .mount(&server)
        .await;
    let config = json!({"providers": [{
        "name": "primary",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true
    }]});
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 302);
            assert_eq!(headers.get("retry-after").map(String::as_str), Some("30"));
            assert_eq!(
                headers.get("x-request-id").map(String::as_str),
                Some("req-safe")
            );
            assert!(!headers.contains_key("location"));
            assert!(!headers.contains_key("set-cookie"));
            assert!(!headers.contains_key("x-evil"));
        }
        other => panic!("expected preserved redirect response, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn successful_provider_status_is_preserved_after_normalization() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "chatcmpl-created",
            "object": "chat.completion",
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "created"},
                "finish_reason": "stop"
            }]
        })))
        .mount(&server)
        .await;
    let config = json!({"providers": [{
        "name": "primary",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true
    }]});
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 201,
            ..
        }
    ));
}

#[tokio::test]
async fn every_provider_redirect_class_is_preserved_and_never_followed() {
    for (status, body) in [
        (301, "{\"redirect\":true}"),
        (302, "not-json"),
        (307, "{\"redirect\":true}"),
        (308, "not-json"),
    ] {
        let server = MockServer::start().await;
        let location = format!("{}/must-not-be-called", server.uri());
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("location", location.as_str())
                    .set_body_string(body),
            )
            .mount(&server)
            .await;
        let config = json!({"providers": [{
            "name": "primary",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]});
        let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
        let request = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}]
        });
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        assert!(
            matches!(result, PluginResult::RejectBinary { status_code, .. } if status_code == status),
            "redirect status {status} must be preserved"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn final_and_fallback_exhaustion_responses_preserve_only_safe_headers() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"error": "primary"})))
        .mount(&primary)
        .await;
    let secondary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "45")
                .insert_header("x-ratelimit-remaining-requests", "0")
                .insert_header("openai-request-id", "req-final")
                .insert_header("set-cookie", "provider_secret=value")
                .insert_header("authorization", "Bearer provider-secret")
                .insert_header("x-evil", "must-not-cross")
                .set_body_json(json!({"error": "secondary"})),
        )
        .mount(&secondary)
        .await;
    let config = two_provider_config(&primary, &secondary);
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(headers.get("retry-after").map(String::as_str), Some("45"));
            assert_eq!(
                headers
                    .get("x-ratelimit-remaining-requests")
                    .map(String::as_str),
                Some("0")
            );
            assert_eq!(
                headers.get("openai-request-id").map(String::as_str),
                Some("req-final")
            );
            assert!(!headers.contains_key("set-cookie"));
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.contains_key("x-evil"));
        }
        other => panic!("expected final throttling response, got {other:?}"),
    }
    assert_eq!(primary.received_requests().await.unwrap().len(), 1);
    assert_eq!(secondary.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn provider_response_limit_is_terminal_and_external_io_is_tracked() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(20))
                .insert_header("openai-request-id", "req-oversized")
                .set_body_string("x".repeat(256)),
        )
        .mount(&primary)
        .await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let mut config = two_provider_config(&primary, &secondary);
    config["providers"][0]["max_response_body_bytes"] = json!(64);
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 502);
            assert_eq!(
                headers.get("openai-request-id").map(String::as_str),
                Some("req-oversized")
            );
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "provider_response_too_large");
        }
        other => panic!("expected bounded-read rejection, got {other:?}"),
    }
    assert!(
        ctx.plugin_http_call_ns
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
    assert!(secondary.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn open_provider_circuit_skips_unhealthy_primary_on_next_request() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"error": "down"})))
        .mount(&primary)
        .await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let mut config = two_provider_config(&primary, &secondary);
    config["providers"][0]["circuit_breaker"] = json!({
        "failure_threshold": 1,
        "cooldown_seconds": 60,
        "success_threshold": 1
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });

    for attempt in 0..2 {
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        assert!(matches!(
            result,
            PluginResult::RejectBinary {
                status_code: 200,
                ..
            }
        ));
        if attempt == 1 {
            assert_eq!(
                ctx.metadata.get("ai_federation_circuit_open_skips"),
                Some(&"1".to_string())
            );
            assert_eq!(
                ctx.metadata.get("ai_federation_circuit_last_provider"),
                Some(&"primary".to_string())
            );
            assert_eq!(
                ctx.metadata.get("ai_federation_circuit_last_state"),
                Some(&"open".to_string())
            );
        }
    }
    assert_eq!(primary.received_requests().await.unwrap().len(), 1);
    assert_eq!(secondary.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn open_primary_circuit_fails_fast_when_fallback_is_disabled() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"error": "down"})))
        .mount(&primary)
        .await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let mut config = two_provider_config(&primary, &secondary);
    config["fallback_enabled"] = json!(false);
    config["providers"][0]["circuit_breaker"] = json!({
        "failure_threshold": 1,
        "cooldown_seconds": 60,
        "success_threshold": 1
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });

    let mut first_ctx = post_json_ctx(&request);
    let first = run_federation_final_body(&plugin, &mut first_ctx, &json_headers()).await;
    assert!(matches!(
        first,
        PluginResult::RejectBinary {
            status_code: 503,
            ..
        }
    ));

    let mut second_ctx = post_json_ctx(&request);
    let second = run_federation_final_body(&plugin, &mut second_ctx, &json_headers()).await;
    match second {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "provider_circuit_open");
        }
        other => panic!("expected disabled-fallback circuit rejection, got {other:?}"),
    }
    assert_eq!(primary.received_requests().await.unwrap().len(), 1);
    assert!(secondary.received_requests().await.unwrap().is_empty());
}

/// Provider answers that end in a gateway `502`, with whether the circuit counts
/// them: `(status, body, error code, counts as a failure)`. The body limit is
/// [`SCORED_ANSWER_BODY_LIMIT`].
fn scored_provider_answers() -> Vec<(u16, Vec<u8>, &'static str, bool)> {
    const REFUSED: &str = "response_normalization_failed";
    const TOO_LARGE: &str = "provider_response_too_large";
    let answer = |object: &str, content: Value| {
        json!({
            "id": "chatcmpl-1",
            "object": object,
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop"
            }]
        })
        .to_string()
    };
    let nested = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let long = answer(
        "chat.completion",
        json!("long ".repeat(SCORED_ANSWER_BODY_LIMIT)),
    );
    let long_error = json!({"error": {"message": "x".repeat(SCORED_ANSWER_BODY_LIMIT)}});
    let mut not_utf8 = answer("chat.completion", json!("Hi.")).into_bytes();
    let text = not_utf8.iter().position(|byte| *byte == b'H').unwrap();
    not_utf8[text] = 0xFF;
    let texts = vec![
        // An answer object in a shape the plugin cannot represent.
        (
            200,
            answer("chat.completion.changed", json!("Hi.")),
            REFUSED,
            false,
        ),
        (200, answer("chat.completion", json!(7)), REFUSED, false),
        // Valid JSON that the parser refuses: deep nesting, half a character.
        (200, format!("{{\"a\":{nested}}}"), REFUSED, false),
        (200, r#"{"a":"\ud83d"}"#.to_string(), REFUSED, false),
        (
            200,
            format!("{{\"error\":null,\"a\":{nested}}}"),
            REFUSED,
            false,
        ),
        // No answer of the provider API.
        (200, "<html>Bad gateway</html>".to_string(), REFUSED, true),
        (200, String::new(), REFUSED, true),
        (200, "{\"id\": \"chatcmpl-cut".to_string(), REFUSED, true),
        (200, "[]".to_string(), REFUSED, true),
        (
            200,
            json!({"error": {"message": "down"}}).to_string(),
            REFUSED,
            true,
        ),
        // An error envelope, also when the parser refuses the body.
        (
            200,
            format!("{{\"a\":{nested},\"error\":{{\"message\":\"down\"}}}}"),
            REFUSED,
            true,
        ),
        (
            200,
            format!("{{\"error\":{{\"details\":{nested}}}}}"),
            REFUSED,
            true,
        ),
        // Over the limit: only the status can speak against the provider.
        (200, long, TOO_LARGE, false),
        (400, long_error.to_string(), TOO_LARGE, false),
        (503, long_error.to_string(), TOO_LARGE, true),
    ];
    let mut answers: Vec<_> = texts
        .into_iter()
        .map(|(status, body, code, counts)| (status, body.into_bytes(), code, counts))
        .collect();
    answers.push((200, not_utf8, REFUSED, true));
    answers
}

const SCORED_ANSWER_BODY_LIMIT: usize = 1024;

fn scored_answer_config(server: &MockServer, failure_threshold: u32) -> Value {
    json!({"providers": [{
        "name": "primary",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true,
        "max_response_body_bytes": SCORED_ANSWER_BODY_LIMIT,
        "circuit_breaker": {
            "failure_threshold": failure_threshold,
            "cooldown_seconds": 60,
            "success_threshold": 1
        }
    }]})
}

async fn assert_refused_answer(plugin: &ai_federation::AiFederation, code: &str, case: &str) {
    let mut ctx = post_json_ctx(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    }));
    match run_federation_final_body(plugin, &mut ctx, &json_headers()).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502, "{case}");
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], code, "{case}");
        }
        other => panic!("{case}: expected a gateway error, got {other:?}"),
    }
}

#[tokio::test]
async fn refused_answers_count_for_the_circuit_only_when_the_provider_caused_them() {
    for (status, body, code, counts) in scored_provider_answers() {
        for failure_threshold in [1u32, 2] {
            let head: String = String::from_utf8_lossy(&body).chars().take(40).collect();
            let case = format!("{status} {head:?} threshold {failure_threshold}");
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_bytes(body.clone()))
                .mount(&server)
                .await;
            let config = scored_answer_config(&server, failure_threshold);
            let plugin =
                ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
            for request in 1..=failure_threshold {
                assert_refused_answer(&plugin, code, &case).await;
                assert_eq!(
                    test_helpers::circuit_is_closed_for_test(&plugin, 0),
                    Some(!counts || request < failure_threshold),
                    "{case}: after request {request}"
                );
            }
        }
    }
}

#[tokio::test]
async fn refused_answers_free_the_half_open_probe() {
    for (status, body, code, counts) in scored_provider_answers() {
        let head: String = String::from_utf8_lossy(&body).chars().take(40).collect();
        let case = format!("{status} {head:?}");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
            .mount(&server)
            .await;
        let config = scored_answer_config(&server, 1);
        let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
        assert!(test_helpers::open_and_cool_down_circuit_for_test(
            &plugin, 0
        ));

        assert_refused_answer(&plugin, code, &case).await;
        assert_eq!(
            test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
            Some(false),
            "{case}"
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(false),
            "{case}: a refused answer never closes the circuit"
        );
        // A counted failure starts a new cooldown, so the next request does not
        // reach the provider. An unscored probe is offered again at once.
        let next_code = if counts {
            "provider_circuit_open"
        } else {
            code
        };
        let mut ctx = post_json_ctx(&json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}]
        }));
        match run_federation_final_body(&plugin, &mut ctx, &json_headers()).await {
            PluginResult::RejectBinary { body, .. } => {
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], next_code, "{case}");
            }
            other => panic!("{case}: expected a gateway error, got {other:?}"),
        }
    }
}

#[test]
fn provider_circuit_threshold_cooldown_and_half_open_recovery_are_deterministic() {
    assert_eq!(
        test_helpers::circuit_transition_sequence_for_test(),
        vec!["closed", "closed", "open", "half_open_probe", "closed"]
    );
}

#[test]
fn provider_circuit_cooldown_uses_the_process_monotonic_clock() {
    let src = include_str!("../../../src/plugins/ai_federation.rs");
    let circuit = src
        .split("struct ProviderCircuit {")
        .nth(1)
        .expect("provider circuit implementation")
        .split("fn add_external_io_elapsed(")
        .next()
        .expect("bounded provider circuit implementation");
    assert!(circuit.contains("open_until: circuit_monotonic_millis()"));
    assert!(circuit.contains("crate::socket_opts::monotonic_now_ms()"));
    assert!(circuit.contains("saturating_add(1)"));
    assert!(!circuit.contains("SystemTime"));
    assert!(!circuit.contains("UNIX_EPOCH"));
}

#[test]
fn cancelled_half_open_provider_attempt_releases_probe_slot() {
    assert!(test_helpers::cancelled_half_open_probe_is_released_for_test());
}

#[tokio::test]
async fn cancelled_half_open_dispatch_releases_the_real_provider_probe() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let responder_calls = Arc::clone(&calls);
    Mock::given(method("POST"))
        .respond_with(move |_: &Request| {
            if responder_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(503).set_body_json(json!({"error": "open circuit"}))
            } else {
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(500))
                    .set_body_json(json!({
                        "id": "chatcmpl-recovered",
                        "object": "chat.completion",
                        "model": "gpt-4o",
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": "recovered"},
                            "finish_reason": "stop"
                        }]
                    }))
            }
        })
        .mount(&server)
        .await;

    let config = json!({"providers": [{
        "name": "primary",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true,
        "circuit_breaker": {
            "failure_threshold": 1,
            "cooldown_seconds": 1,
            "success_threshold": 1
        }
    }]});
    let plugin =
        Arc::new(ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap());
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });

    let mut first_ctx = post_json_ctx(&request);
    let first = run_federation_final_body(&plugin, &mut first_ctx, &json_headers()).await;
    assert!(matches!(
        first,
        PluginResult::RejectBinary {
            status_code: 503,
            ..
        }
    ));
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    let cancelled_plugin = Arc::clone(&plugin);
    let cancelled_request = request.clone();
    let cancelled = tokio::spawn(async move {
        let mut ctx = post_json_ctx(&cancelled_request);
        run_federation_final_body(&cancelled_plugin, &mut ctx, &json_headers()).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if calls.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("half-open provider request must start");
    cancelled.abort();
    let _ = cancelled.await;

    let mut recovery_ctx = post_json_ctx(&request);
    let recovery = run_federation_final_body(&plugin, &mut recovery_ctx, &json_headers()).await;
    assert!(matches!(
        recovery,
        PluginResult::RejectBinary {
            status_code: 200,
            ..
        }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn completed_half_open_probe_cannot_release_an_active_successor() {
    assert!(
        test_helpers::completed_half_open_probe_does_not_release_successor_for_test(),
        "resolving an earlier probe lease must leave the successor's single half-open slot held"
    );
}

#[test]
fn delayed_closed_failure_cannot_free_a_live_half_open_probe() {
    // Issue #6311: B (admitted Closed) fails after C took the half-open probe.
    // Neither B's reopen nor the expiry of B's cooldown may admit a second
    // probe while C is unresolved; C's stale outcome only returns its slot.
    for outcome in ["success", "failure", "release"] {
        assert_eq!(
            test_helpers::delayed_closed_failure_preserves_live_probe_for_test(outcome),
            Some(vec!["open", "open", "half_open_probe", "closed"]),
            "stale probe outcome {outcome:?}"
        );
    }
}

#[test]
fn delayed_closed_success_leaves_a_live_half_open_probe_held() {
    assert!(test_helpers::delayed_closed_success_keeps_live_probe_for_test());
}

#[test]
fn stale_half_open_outcome_cannot_commit_over_a_concurrent_reopen() {
    // A reopen that lands between the probe validating its cycle and
    // committing its outcome must win: the stale commit fails, the newer
    // cooldown survives unchanged, and the circuit stays open.
    for (outcome, success_threshold) in [("success", 1), ("success", 2), ("failure", 1)] {
        assert_eq!(
            test_helpers::half_open_outcome_commit_race_for_test(outcome, success_threshold, true),
            Some((false, true, "open")),
            "stale probe outcome {outcome:?} with success_threshold {success_threshold}"
        );
    }
}

#[test]
fn uncontended_half_open_outcome_commits_through_the_same_path() {
    // Control: without the interleaved reopen, the same split commit applies.
    let cases = [
        ("success", 1, "closed"),
        ("success", 2, "half_open_probe"),
        ("failure", 1, "open"),
    ];
    for (outcome, success_threshold, next) in cases {
        assert_eq!(
            test_helpers::half_open_outcome_commit_race_for_test(outcome, success_threshold, false),
            Some((true, false, next)),
            "probe outcome {outcome:?} with success_threshold {success_threshold}"
        );
    }
}

#[test]
fn stale_half_open_success_does_not_count_toward_the_superseding_cycle() {
    assert_eq!(
        test_helpers::stale_probe_success_skips_new_cycle_for_test(),
        Some(vec!["half_open_probe", "half_open_probe", "closed"])
    );
}

#[tokio::test]
async fn all_open_provider_circuits_fail_fast_and_reload_replaces_state() {
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"error": "down"})))
        .mount(&primary)
        .await;
    let config = json!({"providers": [{
        "name": "primary",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": primary.uri(),
        "allow_plaintext": true,
        "circuit_breaker": {
            "failure_threshold": 1,
            "cooldown_seconds": 60,
            "success_threshold": 1
        }
    }]});
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();

    let mut first_ctx = post_json_ctx(&request);
    let first = run_federation_final_body(&plugin, &mut first_ctx, &json_headers()).await;
    assert!(matches!(
        first,
        PluginResult::RejectBinary {
            status_code: 503,
            ..
        }
    ));

    let mut second_ctx = post_json_ctx(&request);
    let second = run_federation_final_body(&plugin, &mut second_ctx, &json_headers()).await;
    match second {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "provider_circuit_open");
        }
        other => panic!("expected all-open failure, got {other:?}"),
    }
    assert_eq!(primary.received_requests().await.unwrap().len(), 1);

    let reloaded = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let mut reload_ctx = post_json_ctx(&request);
    let reloaded_result =
        run_federation_final_body(&reloaded, &mut reload_ctx, &json_headers()).await;
    assert!(matches!(
        reloaded_result,
        PluginResult::RejectBinary {
            status_code: 503,
            ..
        }
    ));
    assert_eq!(primary.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn provider_dispatch_uses_authoritative_final_transformed_body() {
    let server = MockServer::start().await;
    mount_openai_success(&server).await;
    let config = json!({"providers": [{
        "name": "openai",
        "provider_type": "openai",
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true
    }]});
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let stale = json!({
        "model": "unmatched-stale-model",
        "messages": [{"role": "user", "content": "stale"}]
    });
    let final_body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "transformed"}]
    });
    let mut ctx = post_json_ctx(&stale);
    let final_bytes = serde_json::to_vec(&final_body).unwrap();
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), &final_bytes)
            .await,
        PluginResult::Continue
    ));
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "the ordered final-body hook pass must never perform provider I/O, even if priority_override moves federation ahead of a policy plugin"
    );
    let mut backend_header_overlay = HashMap::new();
    let result = plugin
        .dispatch_finalized_request_egress(
            &mut ctx,
            &json_headers(),
            &final_bytes,
            &mut backend_header_overlay,
        )
        .await;
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 200,
            ..
        }
    ));
    let outbound = first_received_json(&server).await;
    assert_eq!(outbound["messages"][0]["content"], "transformed");
}

async fn spawn_post_reader_that_closes_without_response() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut chunk = [0_u8; 2048];
        loop {
            let count = stream.read(&mut chunk).await.unwrap_or(0);
            if count == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..count]);
            let Some(header_end) = received.windows(4).position(|window| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers = std::str::from_utf8(&received[..header_end]).unwrap_or("");
            let content_length = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if received.len() >= header_end + 4 + content_length {
                break;
            }
        }
        // Dropping after the complete POST but before response headers creates
        // an outcome that is deliberately classified as ambiguous.
    });
    (format!("http://{address}"), handle)
}

fn replay_safety_config(primary_url: &str, secondary: &MockServer, allow_ambiguous: bool) -> Value {
    json!({
        "providers": [
            {
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-primary",
                "model_patterns": ["gpt-*"],
                "base_url": primary_url,
                "allow_plaintext": true
            },
            {
                "name": "secondary",
                "provider_type": "openai",
                "api_key": "sk-secondary",
                "model_patterns": ["gpt-*"],
                "base_url": secondary.uri(),
                "allow_plaintext": true
            }
        ],
        "fallback_on_ambiguous_errors": allow_ambiguous
    })
}

#[tokio::test]
async fn ambiguous_post_outcome_is_not_replayed_without_explicit_opt_in() {
    let (primary_url, primary) = spawn_post_reader_that_closes_without_response().await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let config = replay_safety_config(&primary_url, &secondary, false);
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    primary.await.unwrap();
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "ambiguous_provider_outcome");
        }
        other => panic!("expected ambiguous-outcome failure, got {other:?}"),
    }
    assert!(secondary.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn explicit_ambiguous_replay_opt_in_allows_fallback_provider() {
    let (primary_url, primary) = spawn_post_reader_that_closes_without_response().await;
    let secondary = MockServer::start().await;
    mount_openai_success(&secondary).await;
    let config = replay_safety_config(&primary_url, &secondary, true);
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    primary.await.unwrap();
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 200,
            ..
        }
    ));
    assert_eq!(secondary.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn multimodal_reject_provider_falls_through_to_translate_provider() {
    // A mixed fallback list: provider1 (anthropic, default `reject`) cannot
    // accept the image part, but provider2 (openai-compatible, `translate`)
    // can. The per-provider multimodal rejection must NOT short-circuit the
    // chain — it should fall through to provider2 exactly like a translation
    // failure does, so the request is ultimately served.
    let server = MockServer::start().await;
    mount_openai_success(&server).await;
    let config = json!({
        "providers": [
            {
                "name": "anthropic-reject",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["multi-*"],
                "priority": 1
            },
            {
                "name": "openai-translate",
                "provider_type": "openai",
                "api_key": "sk-test",
                "model_patterns": ["multi-*"],
                "priority": 2,
                "base_url": server.uri(),
                "allow_plaintext": true
            }
        ]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = multimodal_image_request("multi-model");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(
                status_code, 200,
                "fallback provider should serve the multimodal request"
            );
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["choices"][0]["message"]["content"],
                "Served by the fallback provider."
            );
        }
        other => panic!("expected fallback provider response (200), got {other:?}"),
    }

    assert!(!ctx.metadata.contains_key("ai_usage_export"));
    let export = ctx
        .authoritative_ai_usage_export()
        .expect("federation usage has typed export provenance");
    assert_eq!(export.provider, "openai");
    assert_eq!(export.prompt_tokens, Some(10));
    assert_eq!(export.completion_tokens, Some(5));
    assert_eq!(export.total_tokens, Some(15));
    assert_eq!(
        ctx.metadata.get("ai_provider").map(String::as_str),
        Some("openai")
    );
    assert_eq!(
        ctx.metadata.get("ai_prompt_tokens").map(String::as_str),
        Some("10")
    );
    assert_eq!(
        ctx.metadata.get("ai_completion_tokens").map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata.get("ai_total_tokens").map(String::as_str),
        Some("15")
    );

    // The image part was passed through to the openai-compatible provider.
    let outbound = first_received_json(&server).await;
    let content = outbound["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image_url");
}

#[tokio::test]
async fn configured_token_metrics_rates_price_trusted_federation_usage_deterministically() {
    let server = MockServer::start().await;
    mount_openai_success(&server).await;
    let federation = ai_federation::AiFederation::new(
        &json!({"providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]}),
        create_test_http_client(),
    )
    .unwrap();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = post_json_ctx(&request);
    let result = run_federation_final_body(&federation, &mut ctx, &json_headers()).await;
    let response_body = match result {
        PluginResult::RejectBinary {
            status_code: 200,
            body,
            ..
        } => body,
        other => panic!("expected federated success, got {other:?}"),
    };

    let zeta = AiTokenMetrics::new(&json!({
        "metadata_prefix": "zeta",
        "cost_per_prompt_token": 0.02,
        "cost_per_completion_token": 0.04
    }))
    .unwrap();
    let alpha = AiTokenMetrics::new(&json!({
        "metadata_prefix": "alpha",
        "cost_per_prompt_token": 0.01,
        "cost_per_completion_token": 0.02
    }))
    .unwrap();
    let mismatched = AiTokenMetrics::new(&json!({
        "provider": "anthropic",
        "metadata_prefix": "mismatched",
        "cost_per_prompt_token": 1.0,
        "cost_per_completion_token": 1.0
    }))
    .unwrap();
    ctx.metadata.insert(
        "ferrum:synthetic_short_circuit".to_string(),
        "true".to_string(),
    );
    for metrics in [&zeta, &mismatched, &alpha] {
        metrics
            .on_response_body(&mut ctx, 200, &mut json_headers(), &response_body)
            .await;
    }

    assert_eq!(
        ctx.metadata.get("zeta_estimated_cost").map(String::as_str),
        Some("0.400000")
    );
    assert_eq!(
        ctx.metadata.get("alpha_estimated_cost").map(String::as_str),
        Some("0.200000")
    );
    assert!(!ctx.metadata.contains_key("mismatched_estimated_cost"));
    let export = ctx
        .authoritative_ai_usage_export()
        .expect("federation usage must remain typed and priceable");
    assert_eq!(export.prefix.as_ref(), "alpha");
    assert_eq!(export.provider, "openai");
    assert_eq!(export.prompt_tokens, Some(10));
    assert_eq!(export.completion_tokens, Some(5));
    let cost = export
        .cost
        .expect("configured rates must price federation usage");
    assert_eq!(cost.microunits, 200_000);
    assert_eq!(cost.submicrounits, 0);
}

#[tokio::test]
async fn text_only_with_warning_drop_metadata_not_written_on_failover() {
    // Regression: the `ai_federation_multimodal_*` drop metadata must reflect
    // the provider that actually SERVED the request, not a `text_only` provider
    // that was tried first and failed over. Provider1 (text_only_with_warning)
    // returns a fallback-eligible 500; provider2 (translate) then serves the
    // request with the image PRESERVED. The transaction log must NOT claim parts
    // were dropped, because the serving provider kept them.
    let drop_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": {"message": "upstream down"}
        })))
        .mount(&drop_server)
        .await;

    let serve_server = MockServer::start().await;
    mount_anthropic_success(&serve_server).await;

    let config = json!({
        "providers": [
            {
                "name": "openai-text-only",
                "provider_type": "openai",
                "api_key": "sk-test",
                "model_patterns": ["multi-*"],
                "priority": 1,
                "base_url": drop_server.uri(),
                "allow_plaintext": true,
                "multimodal_mode": "text_only_with_warning"
            },
            {
                "name": "anthropic-translate",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["multi-*"],
                "priority": 2,
                "base_url": serve_server.uri(),
                "allow_plaintext": true,
                "multimodal_mode": "translate"
            }
        ]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    // Data URL so the translate-mode provider can actually serve the image.
    let body = translate_image_request("multi-model", "data:image/png;base64,aGVsbG8=");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(
            status_code, 200,
            "the translate provider should serve after failover"
        ),
        other => panic!("expected fallback provider response (200), got {other:?}"),
    }

    // The serving (translate) provider preserved the image as a real image
    // block — it was NOT dropped.
    let outbound = first_received_json(&serve_server).await;
    let content = outbound["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image");

    // No drop metadata may be present: the serving provider kept the image, so
    // claiming parts were dropped (and naming the first provider) would be a
    // false audit/chargeback record.
    assert!(
        !ctx.metadata
            .contains_key("ai_federation_multimodal_dropped_parts"),
        "drop metadata must not be written when the serving provider preserved the image"
    );
    assert!(
        !ctx.metadata.contains_key("ai_federation_multimodal_mode"),
        "multimodal mode metadata must reflect the serving provider, not the failed text_only one"
    );
    assert!(
        !ctx.metadata
            .contains_key("ai_federation_multimodal_provider"),
        "multimodal provider metadata must not name the failed text_only provider"
    );
    // The committed provider is recorded via the normal token-metadata path.
    assert_eq!(
        ctx.metadata.get("ai_federation_provider"),
        Some(&"anthropic-translate".to_string())
    );
}

#[tokio::test]
async fn multimodal_all_reject_providers_return_clean_400() {
    // When EVERY matching provider declines the multimodal request at the
    // policy gate and none is ever dialed, the caller receives a clean 400
    // (not a generic 502).
    let server = MockServer::start().await;
    let config = json!({
        "providers": [
            {
                "name": "anthropic-reject-1",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["multi-*"],
                "priority": 1
            },
            {
                "name": "anthropic-reject-2",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test-2",
                "model_patterns": ["multi-*"],
                "priority": 2
            }
        ]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = multimodal_image_request("multi-model");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => {
            assert_eq!(status_code, 400, "all-reject must surface a clean 400");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
    assert_no_provider_requests(&server).await;
}

#[tokio::test]
async fn text_only_with_warning_sets_metadata() {
    let server = MockServer::start().await;
    mount_gemini_success(&server).await;
    let plugin = gemini_plugin(&server, Some("text_only_with_warning"));
    let body = multimodal_image_request("gemini-2.0-flash");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected provider response, got {other:?}"),
    }

    let outbound = first_received_json(&server).await;
    let parts = outbound["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0]["text"], "What is in this image?");
    assert!(parts[0].get("fileData").is_none());

    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_mode"),
        Some(&"text_only_with_warning".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_parts"),
        Some(&"1".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_types"),
        Some(&"image_url".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_roles"),
        Some(&"user".to_string())
    );
}

async fn assert_instruction_role_image_rejected(role: &str) {
    let server = MockServer::start().await;
    let config = json!({
        "providers": [{
            "name": "anthropic",
            "provider_type": "anthropic",
            "api_key": "sk-ant-test",
            "model_patterns": ["claude-*"],
            "base_url": server.uri(),
            "allow_plaintext": true,
            "multimodal_mode": "translate"
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [
            {
                "role": role,
                "content": [
                    {"type": "text", "text": "Instruction text"},
                    {"type": "image_url", "image_url": {"url": "https://example.com/instruction.png"}}
                ]
            },
            {"role": "user", "content": "Hi"}
        ]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            let message = parsed["error"]["message"].as_str().unwrap();
            // The gate returns on the FIRST offending part, so the error names
            // the offending role and content kind — assert only what is
            // actually reachable for this single-role body.
            assert!(message.contains(role), "got: {message}");
            assert!(message.contains("image_url"), "got: {message}");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }

    assert_no_provider_requests(&server).await;
}

#[tokio::test]
async fn system_multimodal_non_text_is_not_silently_discarded() {
    assert_instruction_role_image_rejected("system").await;
}

#[tokio::test]
async fn developer_multimodal_non_text_is_not_silently_discarded() {
    assert_instruction_role_image_rejected("developer").await;
}

fn streaming_provider_cases() -> Vec<(&'static str, Value, &'static str)> {
    vec![
        (
            "anthropic",
            json!({
                "name": "anthropic",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["claude-*"]
            }),
            "claude-3-sonnet",
        ),
        (
            "google_gemini",
            json!({
                "name": "gemini",
                "provider_type": "google_gemini",
                "api_key": "gemini-test",
                "model_patterns": ["gemini-*"]
            }),
            "gemini-2.0-flash",
        ),
        (
            "aws_bedrock",
            json!({
                "name": "bedrock",
                "provider_type": "aws_bedrock",
                "aws_region": "us-east-1",
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "test-secret",
                "model_patterns": ["bedrock-*"],
                "model_mapping": {
                    "bedrock-claude": "anthropic.claude-3-sonnet-20240229-v1:0"
                }
            }),
            "bedrock-claude",
        ),
        (
            "cohere",
            json!({
                "name": "cohere",
                "provider_type": "cohere",
                "api_key": "cohere-test",
                "model_patterns": ["command-*"]
            }),
            "command-r-plus",
        ),
    ]
}

fn assert_streaming_rejected(provider_type: &str, result: PluginResult) {
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(
                status_code, 501,
                "{provider_type} streaming must be rejected with 501"
            );
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "stream");
            assert_eq!(parsed["error"]["code"], "streaming_not_supported");
            let msg = parsed["error"]["message"].as_str().unwrap();
            assert!(
                msg.to_lowercase().contains("stream"),
                "{provider_type} error should mention streaming: {msg}"
            );
        }
        other => panic!("{provider_type}: expected RejectBinary 501, got {other:?}"),
    }
}

#[tokio::test]
async fn test_before_proxy_rejects_streaming_request_for_matched_provider() {
    let plugin = streaming_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 501, "streaming must be rejected with 501");
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "stream");
            assert_eq!(parsed["error"]["code"], "streaming_not_supported");
            let msg = parsed["error"]["message"].as_str().unwrap();
            assert!(
                msg.to_lowercase().contains("stream"),
                "error should mention streaming: {msg}"
            );
        }
        other => panic!("expected RejectBinary 501, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(ai_federation_env)]
async fn test_before_proxy_rejects_streaming_request_for_translating_providers() {
    for (provider_type, provider_config, model) in streaming_provider_cases() {
        let config = json!({ "providers": [provider_config] });
        let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
        let body = json!({
            "model": model,
            "messages": [{"role": "user", "content": "Hi"}],
            "stream": true
        });
        let mut ctx = post_json_ctx(&body);
        let headers = json_headers();

        let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
        assert_streaming_rejected(provider_type, result);
    }
}

#[tokio::test]
async fn matched_request_rejects_non_boolean_stream_shape_before_provider_io() {
    let plugin = streaming_plugin();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": "true"
    });
    let mut ctx = post_json_ctx(&body);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("stream")
            );
        }
        other => panic!("expected invalid stream shape rejection, got {other:?}"),
    }
    assert_eq!(
        ctx.plugin_http_call_ns
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn malformed_content_parts_are_rejected_before_provider_io() {
    let server = MockServer::start().await;
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();

    for content in [
        json!([]),
        json!([123]),
        json!([{}]),
        json!([{"type": "text"}]),
        json!([{"type": "image_url", "image_url": {"url": ""}}]),
        json!([{"type": "input_audio", "input_audio": {"data": "secret"}}]),
    ] {
        let body = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": content}]
        });
        let mut ctx = post_json_ctx(&body);
        match run_federation_final_body(&plugin, &mut ctx, &json_headers()).await {
            PluginResult::RejectBinary {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 400);
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], "invalid_request");
            }
            other => panic!("expected malformed content rejection, got {other:?}"),
        }
    }
    assert_no_provider_requests(&server).await;
}

/// The provider is chosen by the exact `model`, so a request that spells a
/// member name in another letter case is refused and reaches no provider.
#[tokio::test]
async fn member_names_in_another_letter_case_are_rejected_before_dispatch() {
    let server = MockServer::start().await;
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            "base_url": server.uri(),
            "allow_plaintext": true
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let messages = json!([{"role": "user", "content": "Hi"}]);
    for body in [
        json!({"model": "gpt-4o", "Model": "gpt-4", "messages": messages}),
        json!({"model": "gpt-4o", "messages": messages, "Max_Tokens": 9000}),
        json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "Hi", "Content": "x"}]}),
    ] {
        let mut ctx = post_json_ctx(&body);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        let (status, text) = reject_status(&result).expect("a refused request");
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("another letter case"), "{text}");
    }
    assert_no_provider_requests(&server).await;
}

/// The final hook checks a claimed stream again, after every transform.
#[tokio::test]
async fn a_claimed_stream_with_member_names_in_another_letter_case_is_refused() {
    let plugin = streaming_enabled_plugin();
    let mut body = streaming_body("gpt-4o");
    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    body["Model"] = json!("gpt-4");
    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body.to_string().as_bytes())
        .await;
    let (status, text) = reject_status(&refused).expect("a refused stream");
    assert_eq!(status, 400);
    assert!(text.contains("model_policy_violation"), "{text}");
    assert!(text.contains("another letter case"), "{text}");
}

#[tokio::test]
async fn federation_missing_buffered_body_rejects_by_default() {
    let plugin = streaming_plugin();
    let mut ctx = post_json_ctx_without_body();
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert!(parsed["error"]["param"].is_null());
            assert_eq!(parsed["error"]["code"], "missing_request_body");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
}

#[tokio::test]
async fn federation_invalid_json_rejects_by_default() {
    let plugin = streaming_plugin();
    let mut ctx = post_json_ctx_with_raw_body("{not-json".to_string());
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert!(parsed["error"]["param"].is_null());
            assert_eq!(parsed["error"]["code"], "invalid_json");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
}

#[tokio::test]
async fn federation_missing_model_rejects_by_default() {
    let plugin = streaming_plugin();
    let body = json!({
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "model");
            assert_eq!(parsed["error"]["code"], "missing_model");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
}

#[tokio::test]
async fn federation_non_string_model_rejects_by_default() {
    let plugin = streaming_plugin();
    let body = json!({
        "model": 123,
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "model");
            assert_eq!(parsed["error"]["code"], "invalid_model");
            assert!(
                parsed["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("expected a string")
            );
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
}

#[tokio::test]
async fn federation_unknown_model_rejects_by_default() {
    let plugin = streaming_plugin();
    let body = json!({
        "model": "unknown-model",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 404);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "model");
            assert_eq!(parsed["error"]["code"], "model_not_found");
            assert!(
                parsed["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("unknown-model")
            );
        }
        other => panic!("expected RejectBinary 404, got {other:?}"),
    }
}

#[test]
fn truncate_model_for_error_passes_short_values_through() {
    // Short, realistic model ids are echoed verbatim.
    assert_eq!(test_helpers::truncate_model_for_error("gpt-4o"), "gpt-4o");
    // A value exactly at the cap is not truncated.
    let at_cap: String = "a".repeat(test_helpers::MAX_ECHOED_MODEL_CHARS);
    assert_eq!(test_helpers::truncate_model_for_error(&at_cap), at_cap);
}

#[test]
fn truncate_model_for_error_bounds_hostile_values() {
    // A model far longer than the cap is truncated with an explicit marker, and
    // the kept prefix is exactly the cap length (counted in characters).
    let hostile: String = "z".repeat(10_000);
    let truncated = test_helpers::truncate_model_for_error(&hostile);
    assert!(
        truncated.ends_with("… (truncated)"),
        "truncation marker must be present: {truncated}"
    );
    let kept_prefix = truncated.trim_end_matches("… (truncated)");
    assert_eq!(
        kept_prefix.chars().count(),
        test_helpers::MAX_ECHOED_MODEL_CHARS
    );
}

#[test]
fn truncate_model_for_error_truncates_on_char_boundary() {
    // Multi-byte characters past the cap must not panic and must yield valid
    // UTF-8 (truncation counts characters, not bytes).
    let hostile: String = "🦀".repeat(10_000);
    let truncated = test_helpers::truncate_model_for_error(&hostile);
    let kept_prefix = truncated.trim_end_matches("… (truncated)");
    assert_eq!(
        kept_prefix.chars().count(),
        test_helpers::MAX_ECHOED_MODEL_CHARS
    );
    assert!(truncated.contains("🦀"));
}

#[tokio::test]
async fn federation_oversized_model_is_rejected_without_echoing_input() {
    let plugin = streaming_plugin();
    let hostile_model = "x".repeat(50_000);
    let body = json!({
        "model": hostile_model,
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(
                body.len() < 1024,
                "invalid-model body must be bounded, got {} bytes",
                body.len()
            );
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["code"], "invalid_model");
            let msg = parsed["error"]["message"].as_str().unwrap();
            assert!(!msg.contains(&hostile_model));
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
}

#[tokio::test]
async fn federation_pass_through_requires_explicit_opt_in() {
    let unknown_model_body = json!({
        "model": "unknown-model",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut strict_ctx = post_json_ctx(&unknown_model_body);
    let strict_headers = json_headers();
    let strict_plugin = streaming_plugin();
    let strict_result =
        run_federation_final_body(&strict_plugin, &mut strict_ctx, &strict_headers).await;
    assert!(
        !matches!(strict_result, PluginResult::Continue),
        "strict default must not pass unknown models through"
    );

    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }],
        "fail_on_missing_model": false,
        "fail_on_no_matching_provider": false
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();

    for body in [
        json!({"messages": [{"role": "user", "content": "Hi"}]}),
        json!({"model": 123, "messages": [{"role": "user", "content": "Hi"}]}),
        unknown_model_body,
    ] {
        let mut ctx = post_json_ctx(&body);
        let headers = json_headers();
        let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "explicit opt-in pass-through should continue, got {result:?}"
        );
    }

    let mut invalid_json_ctx = post_json_ctx_with_raw_body("{not-json".to_string());
    let invalid_json_headers = json_headers();
    let invalid_json_result =
        run_federation_final_body(&plugin, &mut invalid_json_ctx, &invalid_json_headers).await;
    assert!(
        matches!(invalid_json_result, PluginResult::Continue),
        "explicit opt-in malformed JSON pass-through should continue, got {invalid_json_result:?}"
    );

    let mut missing_body_ctx = post_json_ctx_without_body();
    let missing_body_headers = json_headers();
    let missing_body_result =
        run_federation_final_body(&plugin, &mut missing_body_ctx, &missing_body_headers).await;
    assert!(
        matches!(missing_body_result, PluginResult::Continue),
        "explicit opt-in missing buffered body pass-through should continue, got {missing_body_result:?}"
    );
}

#[tokio::test]
async fn federation_asymmetric_flags_missing_model_passes_unmatched_rejects() {
    // The two flags are independent. With `fail_on_missing_model: false` and
    // `fail_on_no_matching_provider: true` (the default for the latter), a
    // request that cannot yield a `model` passes through to the backend, while
    // a request whose `model` is present but matches no provider still fails
    // closed with a 404.
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }],
        "fail_on_missing_model": false,
        "fail_on_no_matching_provider": true
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();

    // No `model` field → gated by `fail_on_missing_model: false` → pass through.
    let missing_model_body = json!({
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut missing_ctx = post_json_ctx(&missing_model_body);
    let missing_headers = json_headers();
    let missing_result =
        run_federation_final_body(&plugin, &mut missing_ctx, &missing_headers).await;
    assert!(
        matches!(missing_result, PluginResult::Continue),
        "missing model must pass through when fail_on_missing_model is false, got {missing_result:?}"
    );

    // Unknown/unmatched `model` → gated by `fail_on_no_matching_provider: true`
    // → still rejected with 404.
    let unknown_model_body = json!({
        "model": "unknown-model",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut unknown_ctx = post_json_ctx(&unknown_model_body);
    let unknown_headers = json_headers();
    let unknown_result =
        run_federation_final_body(&plugin, &mut unknown_ctx, &unknown_headers).await;
    match unknown_result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(
                status_code, 404,
                "unmatched model must still be rejected when fail_on_no_matching_provider is true"
            );
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["error"]["type"], "invalid_request_error");
            assert_eq!(parsed["error"]["param"], "model");
            assert_eq!(parsed["error"]["code"], "model_not_found");
        }
        other => panic!("expected RejectBinary 404, got {other:?}"),
    }
}

#[tokio::test]
async fn test_before_proxy_passes_through_streaming_for_unmatched_model_with_explicit_opt_in() {
    // Legacy pass-through for unmatched models remains available only as an
    // explicit opt-in. The plugin still checks streaming only after it has
    // decided to intercept a matching provider.
    let config = json!({
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"]
        }],
        "fail_on_no_matching_provider": false
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = json!({
        "model": "claude-3-opus", // not matched by ["gpt-*"]
        "messages": [{"role": "user", "content": "Hi"}],
        "stream": true
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "unmatched streaming request should pass through, got {result:?}"
    );
}

#[tokio::test]
async fn test_before_proxy_non_streaming_request_is_not_rejected_as_streaming() {
    // A matched, non-streaming request must NOT hit the 501 path. We point the
    // provider at a refused localhost port so dispatch fails fast (no real
    // network egress and no 30s connect wait) and assert the result is *not*
    // the streaming rejection — i.e. the #11 guard does not over-fire on
    // ordinary requests. Before the fix, a `stream: true` request reached this
    // same dispatch path; this is the complementary guard.
    let config = json!({
        "providers": [{
            "name": "local",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["gpt-*"],
            // Port 1 refuses connections immediately on loopback.
            "base_url": "https://127.0.0.1:1/v1/chat/completions"
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        // A failed dispatch surfaces as a 502 (provider request failed) — not
        // the 501 streaming rejection.
        PluginResult::RejectBinary { status_code, .. } => {
            assert_ne!(
                status_code, 501,
                "non-streaming request must not be rejected as streaming"
            );
        }
        PluginResult::Continue => {}
        PluginResult::Reject { status_code, .. } => {
            assert_ne!(status_code, 501);
        }
    }
}

// ---------------------------------------------------------------------------
// Multimodal provider-native translation (translate mode) — exercises the
// per-provider `openai_content_to_*` translators and their error branches
// directly through `translate_request_test` (no network).
// ---------------------------------------------------------------------------

/// Build an OpenAI request whose single user message carries a text part plus
/// one `image_url` part with the given URL, under `multimodal_mode=translate`.
fn translate_image_request(model: &str, url: &str) -> Value {
    json!({
        "model": model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe this"},
                {"type": "image_url", "image_url": {"url": url}}
            ]
        }]
    })
}

fn translate_cfg() -> Value {
    json!({ "multimodal_mode": "translate" })
}

#[test]
fn test_anthropic_translate_data_url_image_to_base64_source() {
    // openai_content_to_anthropic: data URL -> base64 image source block.
    let body = translate_image_request("claude-3-sonnet", "data:image/png;base64,aGVsbG8=");
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[0]["text"], "describe this");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["source"]["type"], "base64");
    assert_eq!(content[1]["source"]["media_type"], "image/png");
    assert_eq!(content[1]["source"]["data"], "aGVsbG8=");
}

#[test]
fn test_anthropic_translate_remote_url_image_to_url_source() {
    // openai_content_to_anthropic: remote URL -> Anthropic `url` image source.
    let body = translate_image_request("claude-3-sonnet", "https://example.com/cat.png");
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["source"]["type"], "url");
    assert_eq!(content[1]["source"]["url"], "https://example.com/cat.png");
}

#[test]
fn test_anthropic_translate_string_content_passthrough() {
    // openai_content_to_anthropic: plain string content stays a JSON string.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{"role": "user", "content": "just text"}]
    });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["messages"][0]["content"], "just text");
}

#[test]
fn test_anthropic_translate_text_only_with_warning_flattens_content() {
    // openai_content_to_anthropic: TextOnlyWithWarning -> flatten to a string.
    let body = translate_image_request("claude-3-sonnet", "data:image/png;base64,aGVsbG8=");
    let cfg = json!({ "multimodal_mode": "text_only_with_warning" });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("anthropic", &body, "claude-3-sonnet", &cfg).unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    // Content collapses to the text part only (the image is dropped).
    assert_eq!(parsed["messages"][0]["content"], "describe this");
}

#[test]
fn test_anthropic_translate_unknown_part_type_errors() {
    // openai_content_to_anthropic: Some(other) -> hard error.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{
            "role": "user",
            "content": [{"type": "input_audio", "input_audio": {"data": "x"}}]
        }]
    });
    let err = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("unsupported multimodal content part 'input_audio'")
            && err.contains("Anthropic"),
        "got: {err}"
    );
}

#[test]
fn test_anthropic_translate_part_missing_type_errors() {
    // openai_content_to_anthropic: None (no `type`) -> hard error.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{"role": "user", "content": [{"text": "no type field"}]}]
    });
    let err = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("content part missing 'type'") && err.contains("Anthropic"),
        "got: {err}"
    );
}

#[test]
fn test_anthropic_translate_invalid_data_url_errors() {
    // openai_content_to_anthropic: parse_image_data_url failure is wrapped.
    let body = translate_image_request("claude-3-sonnet", "data:image/png,aGVsbG8=");
    let err = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("invalid image_url data URL for Anthropic"),
        "got: {err}"
    );
}

#[test]
fn test_gemini_translate_data_url_to_inline_data() {
    // openai_content_to_gemini_parts: data URL -> inlineData.
    let body = translate_image_request("gemini-2.0-flash", "data:image/jpeg;base64,QUJD");
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts[0]["text"], "describe this");
    assert_eq!(parts[1]["inlineData"]["mimeType"], "image/jpeg");
    assert_eq!(parts[1]["inlineData"]["data"], "QUJD");
}

#[test]
fn test_gemini_translate_remote_url_errors_in_translator() {
    // openai_content_to_gemini_parts: an arbitrary public http(s) URL has no
    // native translation (Gemini cannot fetch it and it is not inlined here).
    let body = translate_image_request("gemini-2.0-flash", "https://example.com/x.png");
    let err = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(err.contains("not fetched/inlined"), "got: {err}");
}

#[test]
fn test_gemini_translate_unknown_part_type_errors() {
    // openai_content_to_gemini_parts: Some(other) -> hard error.
    let body = json!({
        "model": "gemini-2.0-flash",
        "messages": [{"role": "user", "content": [{"type": "input_audio"}]}]
    });
    let err = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("unsupported multimodal content part 'input_audio'") && err.contains("Gemini"),
        "got: {err}"
    );
}

#[test]
fn test_gemini_translate_part_missing_type_errors() {
    // openai_content_to_gemini_parts: None (no `type`) -> hard error.
    let body = json!({
        "model": "gemini-2.0-flash",
        "messages": [{"role": "user", "content": [{"image_url": {"url": "x"}}]}]
    });
    let err = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("content part missing 'type'") && err.contains("Gemini"),
        "got: {err}"
    );
}

#[test]
fn test_gemini_translate_empty_content_array_yields_empty_text() {
    // openai_content_to_gemini_parts: empty parts array -> a single empty text.
    let body = json!({
        "model": "gemini-2.0-flash",
        "messages": [{"role": "user", "content": []}]
    });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0]["text"], "");
}

#[test]
fn test_gemini_translate_text_only_with_warning_flattens() {
    // openai_content_to_gemini_parts: TextOnlyWithWarning -> single text part.
    let body = translate_image_request("gemini-2.0-flash", "data:image/png;base64,aGVsbG8=");
    let cfg = json!({ "multimodal_mode": "text_only_with_warning" });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("google_gemini", &body, "gemini-2.0-flash", &cfg)
            .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0]["text"], "describe this");
    assert!(parts[0].get("inlineData").is_none());
}

#[test]
fn test_vertex_translate_data_url_to_inline_data() {
    // GoogleVertex shares the Gemini translator path.
    let body = translate_image_request("gemini-2.0-flash", "data:image/webp;base64,QUJD");
    let cfg = json!({
        "multimodal_mode": "translate",
        "google_project_id": "proj",
        "google_region": "us-central1"
    });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("google_vertex", &body, "gemini-2.0-flash", &cfg)
            .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts[1]["inlineData"]["mimeType"], "image/webp");
}

#[test]
fn test_gemini_translate_gs_uri_to_file_data() {
    // openai_content_to_gemini_parts: a `gs://` GCS URI passes through as
    // fileData.fileUri (NOT inlineData, NOT a hard error). The required
    // `mimeType` is inferred from the URI extension (`cat.png` -> image/png).
    let body = translate_image_request("gemini-2.0-flash", "gs://my-bucket/cat.png");
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts[1]["fileData"]["fileUri"], "gs://my-bucket/cat.png");
    // Google requires mimeType whenever fileUri is set.
    assert_eq!(parts[1]["fileData"]["mimeType"], "image/png");
    assert!(parts[1].get("inlineData").is_none());
}

#[test]
fn test_gemini_translate_files_api_uri_to_file_data() {
    // openai_content_to_gemini_parts: an extensionless Files API URI passes
    // through as fileData.fileUri; the required `mimeType` comes from the
    // explicit `image_url.mime_type` field (the URI carries no extension).
    let files_uri = "https://generativelanguage.googleapis.com/v1beta/files/abc123";
    let body = json!({
        "model": "gemini-2.0-flash",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe this"},
                {"type": "image_url", "image_url": {
                    "url": files_uri,
                    "mime_type": "image/jpeg"
                }}
            ]
        }]
    });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "google_gemini",
        &body,
        "gemini-2.0-flash",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let parts = parsed["contents"][0]["parts"].as_array().unwrap();
    assert_eq!(parts[1]["fileData"]["fileUri"], files_uri);
    assert_eq!(parts[1]["fileData"]["mimeType"], "image/jpeg");
}

#[test]
fn test_anthropic_translate_rejects_unsupported_media_type_in_translator() {
    // openai_content_to_anthropic: defense-in-depth media-type check rejects an
    // svg data URL even if it reached the translator.
    let body = translate_image_request("claude-3-sonnet", "data:image/svg+xml;base64,aGVsbG8=");
    let err = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(
        err.contains("unsupported Anthropic image media type"),
        "got: {err}"
    );
}

#[test]
fn test_bedrock_translate_data_url_to_image_block() {
    // openai_content_to_bedrock_blocks: data URL -> Converse image block.
    let body = translate_image_request(
        "anthropic.claude-3-sonnet-20240229-v1:0",
        "data:image/gif;base64,QUJD",
    );
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[0]["text"], "describe this");
    assert_eq!(content[1]["image"]["format"], "gif");
    assert_eq!(content[1]["image"]["source"]["bytes"], "QUJD");
}

#[test]
fn test_bedrock_translate_all_supported_formats() {
    // bedrock_image_format: png/jpeg/jpg/gif/webp map to the expected names.
    for (media, expected) in [
        ("image/png", "png"),
        ("image/jpeg", "jpeg"),
        ("image/jpg", "jpeg"),
        ("image/gif", "gif"),
        ("image/webp", "webp"),
    ] {
        let body = translate_image_request(
            "anthropic.claude-3-sonnet-20240229-v1:0",
            &format!("data:{media};base64,QUJD"),
        );
        let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
        let (_, _, body_bytes) = test_helpers::translate_request_test(
            "aws_bedrock",
            &body,
            "anthropic.claude-3-sonnet-20240229-v1:0",
            &cfg,
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(
            parsed["messages"][0]["content"][1]["image"]["format"], expected,
            "{media} should map to {expected}"
        );
    }
}

#[test]
fn test_bedrock_translate_remote_url_errors_in_translator() {
    // openai_content_to_bedrock_blocks: non-data URL is rejected (data-only).
    let body = translate_image_request(
        "anthropic.claude-3-sonnet-20240229-v1:0",
        "https://example.com/x.png",
    );
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let err = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("AWS Bedrock Converse image_url translation requires a data URL"),
        "got: {err}"
    );
}

#[test]
fn test_bedrock_translate_unsupported_format_errors_in_translator() {
    // openai_content_to_bedrock_blocks: svg passes the generic image check but
    // bedrock_image_format rejects it.
    let body = translate_image_request(
        "anthropic.claude-3-sonnet-20240229-v1:0",
        "data:image/svg+xml;base64,QUJD",
    );
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let err = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("unsupported Bedrock image media type 'image/svg+xml'"),
        "got: {err}"
    );
}

#[test]
fn test_bedrock_translate_unknown_part_type_errors() {
    // openai_content_to_bedrock_blocks: Some(other) -> hard error.
    let body = json!({
        "model": "anthropic.claude-3-sonnet-20240229-v1:0",
        "messages": [{"role": "user", "content": [{"type": "input_audio"}]}]
    });
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let err = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("unsupported multimodal content part 'input_audio'")
            && err.contains("Bedrock"),
        "got: {err}"
    );
}

#[test]
fn test_bedrock_translate_part_missing_type_errors() {
    // openai_content_to_bedrock_blocks: None (no `type`) -> hard error.
    let body = json!({
        "model": "anthropic.claude-3-sonnet-20240229-v1:0",
        "messages": [{"role": "user", "content": [{"image_url": {"url": "x"}}]}]
    });
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let err = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("content part missing 'type'") && err.contains("Bedrock"),
        "got: {err}"
    );
}

#[test]
fn test_bedrock_translate_empty_content_yields_empty_text() {
    // openai_content_to_bedrock_blocks: empty parts -> single empty text block.
    let body = json!({
        "model": "anthropic.claude-3-sonnet-20240229-v1:0",
        "messages": [{"role": "user", "content": []}]
    });
    let cfg = json!({ "multimodal_mode": "translate", "aws_region": "us-east-1" });
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "aws_bedrock",
        &body,
        "anthropic.claude-3-sonnet-20240229-v1:0",
        &cfg,
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["text"], "");
}

#[test]
fn test_image_url_value_missing_url_errors() {
    // image_url_value: an image_url part with no `image_url.url` is rejected.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{"role": "user", "content": [{"type": "image_url"}]}]
    });
    let err = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap_err();
    assert!(err.contains("image_url.url"), "got: {err}");
}

// ---------------------------------------------------------------------------
// text_only_with_warning translation for OpenAI-compatible / Cohere providers
// (text_only_openai_body) and translate-mode Cohere passthrough.
// ---------------------------------------------------------------------------

#[test]
fn test_openai_text_only_with_warning_flattens_multimodal_content() {
    // translate_openai_compatible + text_only_openai_body: array content with an
    // image is flattened to a plain text string before dispatch.
    let body = translate_image_request("gpt-4o", "data:image/png;base64,aGVsbG8=");
    let cfg = json!({ "multimodal_mode": "text_only_with_warning" });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("openai", &body, "gpt-4o", &cfg).unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["messages"][0]["content"], "describe this");
}

#[test]
fn test_openai_translate_mode_preserves_multimodal_content() {
    // translate_openai_compatible (translate/default): array content with an
    // image is passed through unchanged (OpenAI is natively multimodal).
    let body = translate_image_request("gpt-4o", "data:image/png;base64,aGVsbG8=");
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("openai", &body, "gpt-4o", &translate_cfg()).unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image_url");
    assert_eq!(
        content[1]["image_url"]["url"],
        "data:image/png;base64,aGVsbG8="
    );
}

#[test]
fn test_cohere_text_only_with_warning_flattens_multimodal_content() {
    // translate_to_cohere + text_only_openai_body: array content flattened.
    let body = translate_image_request("command-r-plus", "data:image/png;base64,aGVsbG8=");
    let cfg = json!({ "multimodal_mode": "text_only_with_warning" });
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("cohere", &body, "command-r-plus", &cfg).unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(parsed["messages"][0]["content"], "describe this");
}

#[test]
fn test_cohere_translate_mode_preserves_multimodal_content() {
    // Cohere is treated as a passthrough provider by the gate, so translate mode
    // leaves the OpenAI-style content array intact.
    let body = translate_image_request("command-r-plus", "data:image/png;base64,aGVsbG8=");
    let (_, _, body_bytes) =
        test_helpers::translate_request_test("cohere", &body, "command-r-plus", &translate_cfg())
            .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image_url");
}

// ---------------------------------------------------------------------------
// Translate-mode policy gate (validate_multimodal_translate_support) edge cases:
// scheme validation, malformed data URLs, instruction roles, role gating, and
// passthrough providers.
// ---------------------------------------------------------------------------

#[test]
fn test_gate_anthropic_rejects_unsupported_url_scheme() {
    // validate_openai_image_url: non-http(s)/data scheme is rejected.
    let body = image_part_request("ftp://example.com/a.png");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("scheme 'ftp'"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_malformed_url() {
    // validate_openai_image_url: a non-data, unparseable URL is rejected.
    let body = image_part_request("not a url");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("not a valid URL"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_data_url_without_base64() {
    // parse_image_data_url: data URL must declare ;base64.
    let body = image_part_request("data:image/png,rawbytes");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("base64 encoded"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_data_url_missing_comma() {
    // parse_image_data_url: data URL must have a comma separator.
    let body = image_part_request("data:image/png;base64");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("comma separator"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_data_url_non_image_media() {
    // parse_image_data_url: media type must be image/*.
    let body = image_part_request("data:application/pdf;base64,QUJD");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("is not an image"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_data_url_empty_data() {
    // parse_image_data_url: empty image payload is rejected.
    let body = image_part_request("data:image/png;base64,");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("empty image data"), "got: {err}");
}

#[test]
fn test_gate_anthropic_rejects_data_url_invalid_base64() {
    // parse_image_data_url: non-base64 payload is rejected at the gate so it is
    // a clean 400, not an opaque provider 502.
    let body = image_part_request("data:image/png;base64,not@@base64");
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("invalid base64"), "got: {err}");
}

#[test]
fn test_gate_strips_parameterized_data_url_media_type() {
    // parse_image_data_url: a parameterized media type (image/png;charset=utf-8)
    // is reduced to the bare type so it passes per-provider media-type checks
    // and providers don't receive a parameterized media_type string.
    let body = image_part_request("data:image/png;charset=utf-8;base64,aGVsbG8=");
    assert!(
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).is_ok(),
        "parameterized image/png data URL should pass the Anthropic gate"
    );
    assert!(
        test_helpers::validate_multimodal_translate_support_test("aws_bedrock", &body).is_ok(),
        "parameterized image/png data URL should pass the Bedrock gate"
    );
}

#[test]
fn test_translate_strips_parameterized_media_type_for_anthropic() {
    // openai_content_to_anthropic: the parameterized media type is normalized to
    // the bare `image/png` in the emitted Anthropic source block.
    let body = translate_image_request(
        "claude-3-sonnet",
        "data:image/png;charset=utf-8;base64,aGVsbG8=",
    );
    let (_, _, body_bytes) = test_helpers::translate_request_test(
        "anthropic",
        &body,
        "claude-3-sonnet",
        &translate_cfg(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
    let content = parsed["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["source"]["media_type"], "image/png");
}

#[test]
fn test_multimodal_rejection_details_bound_client_controlled_values() {
    let long_role = format!("tool{}TAIL", "r".repeat(256));
    let long_type = format!("input_audio{}TAIL", "t".repeat(256));
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{
            "role": long_role,
            "content": [{"type": long_type, "input_audio": {"data": "x"}}]
        }]
    });

    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("<truncated:"), "got: {err}");
    assert!(!err.contains("TAIL"), "got: {err}");

    let (types, roles) = test_helpers::multimodal_usage_csv_for_test(&body);
    assert!(types.contains("<truncated:"), "got: {types}");
    assert!(roles.contains("<truncated:"), "got: {roles}");
    assert!(!types.contains("TAIL"), "got: {types}");
    assert!(!roles.contains("TAIL"), "got: {roles}");
}

/// The role of a message is read once, not once for each part of it. With work
/// that grows with the product of the two, this test takes minutes.
#[test]
fn test_multimodal_usage_reads_a_long_role_once() {
    let mut parts = vec![json!({"type": "text", "text": "hi"})];
    parts.resize(200_000, json!({}));
    let role = "r".repeat(1_000_000);
    let body = json!({"messages": [
        {"role": role, "content": parts},
        {"role": "user", "content": [{"type": "text", "text": "hi"}]}
    ]});
    let (types, roles) = test_helpers::multimodal_usage_csv_for_test(&body);
    assert_eq!(types, "unknown");
    assert!(roles.ends_with("<truncated:1000000 chars>"), "got: {roles}");
}

#[test]
fn test_gemini_remote_url_rejection_bounds_echoed_url() {
    let long_url = format!("https://example.test/{}TAIL.png", "a".repeat(512));
    let body = json!({
        "model": "gemini-2.0-flash",
        "messages": [{
            "role": "user",
            "content": [{"type": "image_url", "image_url": {"url": long_url}}]
        }]
    });

    let err = test_helpers::validate_multimodal_translate_support_test("google_gemini", &body)
        .unwrap_err();
    assert!(err.contains("<truncated:"), "got: {err}");
    assert!(!err.contains("TAIL.png"), "got: {err}");
    assert!(
        err.len() < 512,
        "error should stay bounded, got {} bytes",
        err.len()
    );
}

#[test]
fn test_gate_rejects_non_image_part_for_user_role() {
    // validate_multimodal_translate_support: a non-text, non-image part for a
    // user role has no native translation.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{
            "role": "user",
            "content": [{"type": "input_audio", "input_audio": {"data": "x"}}]
        }]
    });
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(
        err.contains("non-text content part 'input_audio' has no provider-native translation"),
        "got: {err}"
    );
}

#[test]
fn test_gate_rejects_non_text_part_for_unsupported_role() {
    // validate_multimodal_translate_support: only user/assistant roles may carry
    // non-text parts (after the instruction-role check).
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{
            "role": "tool",
            "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,QUJD"}}]
        }]
    });
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("not supported for role 'tool'"), "got: {err}");
}

#[test]
fn test_gate_rejects_text_part_missing_text_field() {
    // validate_multimodal_translate_support: a `text` part with no `text` value.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{"role": "user", "content": [{"type": "text"}]}]
    });
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(
        err.contains("text content part missing text field"),
        "got: {err}"
    );
}

#[test]
fn test_gate_passthrough_providers_accept_anything() {
    // validate_multimodal_translate_support: openai-compatible + cohere return
    // Ok early regardless of content (native passthrough).
    let body = json!({
        "model": "x",
        "messages": [{
            "role": "user",
            "content": [{"type": "input_audio", "input_audio": {"data": "x"}}]
        }]
    });
    for provider in ["openai", "cohere"] {
        assert!(
            test_helpers::validate_multimodal_translate_support_test(provider, &body).is_ok(),
            "{provider} should accept any content at the gate"
        );
    }
}

#[test]
fn test_gate_missing_messages_array_errors() {
    // validate_multimodal_translate_support: a non-passthrough provider with no
    // messages array surfaces an error.
    let body = json!({ "model": "claude-3-sonnet" });
    let err =
        test_helpers::validate_multimodal_translate_support_test("anthropic", &body).unwrap_err();
    assert!(err.contains("messages"), "got: {err}");
}

#[test]
fn test_gate_skips_message_without_array_content() {
    // validate_multimodal_translate_support: a message whose content is a plain
    // string (not an array) is skipped and passes the gate.
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [{"role": "user", "content": "plain string"}]
    });
    assert!(test_helpers::validate_multimodal_translate_support_test("anthropic", &body).is_ok());
}

// ---------------------------------------------------------------------------
// before_proxy: Anthropic translate-mode image success end-to-end, and the
// text_only_with_warning fallback-exhaustion (break) path.
// ---------------------------------------------------------------------------

async fn mount_anthropic_success(server: &MockServer) {
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "model": "claude-3-sonnet",
            "content": [{"type": "text", "text": "An image of a cat."}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 11, "output_tokens": 6}
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn anthropic_translate_data_url_image_reaches_backend() {
    let server = MockServer::start().await;
    mount_anthropic_success(&server).await;
    let config = json!({
        "providers": [{
            "name": "anthropic",
            "provider_type": "anthropic",
            "api_key": "sk-ant-test",
            "model_patterns": ["claude-*"],
            "base_url": server.uri(),
            "allow_plaintext": true,
            "multimodal_mode": "translate"
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = translate_image_request("claude-3-sonnet", "data:image/png;base64,aGVsbG8=");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected provider response, got {other:?}"),
    }

    let outbound = first_received_json(&server).await;
    let content = outbound["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["source"]["type"], "base64");
    assert_eq!(content[1]["source"]["media_type"], "image/png");
    assert_eq!(content[1]["source"]["data"], "aGVsbG8=");
}

#[tokio::test]
async fn text_only_with_warning_records_multiple_part_types_and_roles() {
    // analyze_multimodal_usage: multiple non-text part types across multiple
    // roles are aggregated (sorted CSV) into the dropped-* metadata.
    let server = MockServer::start().await;
    mount_anthropic_success(&server).await;
    let config = json!({
        "providers": [{
            "name": "anthropic",
            "provider_type": "anthropic",
            "api_key": "sk-ant-test",
            "model_patterns": ["claude-*"],
            "base_url": server.uri(),
            "allow_plaintext": true,
            "multimodal_mode": "text_only_with_warning"
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = json!({
        "model": "claude-3-sonnet",
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "prior"},
                    {"type": "input_audio", "input_audio": {"data": "x"}}
                ]
            },
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "now"},
                    {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }
        ]
    });
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected provider response, got {other:?}"),
    }

    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_parts"),
        Some(&"2".to_string())
    );
    // BTreeSet ordering -> alphabetical CSV.
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_types"),
        Some(&"image_url,input_audio".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_dropped_roles"),
        Some(&"assistant,user".to_string())
    );
    assert_eq!(
        ctx.metadata.get("ai_federation_multimodal_provider"),
        Some(&"anthropic".to_string())
    );
}

#[tokio::test]
async fn multimodal_reject_with_fallback_disabled_returns_400() {
    // before_proxy: fallback disabled + a single reject-mode provider -> the
    // policy gate breaks out of the loop and the exhaustion branch returns 400.
    let server = MockServer::start().await;
    let config = json!({
        "fallback_enabled": false,
        "providers": [{
            "name": "anthropic-reject",
            "provider_type": "anthropic",
            "api_key": "sk-ant-test",
            "model_patterns": ["claude-*"]
        }]
    });
    let plugin = ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap();
    let body = multimodal_image_request("claude-3-sonnet");
    let mut ctx = post_json_ctx(&body);
    let headers = json_headers();

    let result = run_federation_final_body(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("reject"), "got: {message}");
        }
        other => panic!("expected RejectBinary 400, got {other:?}"),
    }
    assert_no_provider_requests(&server).await;
}

// ---------------------------------------------------------------------------
// MultimodalMode config defaults / round-trip via provider construction.
// ---------------------------------------------------------------------------

#[test]
fn test_multimodal_mode_accepts_all_valid_values() {
    for mode in ["reject", "translate", "text_only_with_warning"] {
        let config = json!({
            "providers": [{
                "name": "p",
                "provider_type": "anthropic",
                "api_key": "sk-ant-test",
                "model_patterns": ["claude-*"],
                "multimodal_mode": mode
            }]
        });
        assert!(
            ai_federation::AiFederation::new(&config, create_test_http_client()).is_ok(),
            "multimodal_mode '{mode}' should be accepted"
        );
    }
}

#[test]
fn test_multimodal_mode_rejects_unknown_value() {
    let config = json!({
        "providers": [{
            "name": "p",
            "provider_type": "anthropic",
            "api_key": "sk-ant-test",
            "model_patterns": ["claude-*"],
            "multimodal_mode": "bogus"
        }]
    });
    let err = ai_federation::AiFederation::new(&config, create_test_http_client())
        .err()
        .unwrap();
    assert!(
        err.contains("unknown `multimodal_mode` \"bogus\""),
        "got: {err}"
    );
}

// ---------------------------------------------------------------------------
// Anchored glob matching (issue #5255)
//
// The matcher used to consume the FIRST occurrence of each literal segment and
// then demand that the final position had consumed the whole input, so a
// suffix that also occurs earlier rejected an ordinary model name: with no
// other provider the request became a 404, and with a catch-all fallback it
// was routed to a different provider entirely.
// ---------------------------------------------------------------------------

#[test]
fn test_glob_suffix_that_also_occurs_earlier_still_matches() {
    assert!(test_helpers::glob_match("*mini", "mini-mini"));
    assert!(test_helpers::glob_match("*mini", "model-mini"));
    assert!(test_helpers::glob_match("*mini", "mini"));
    assert!(!test_helpers::glob_match("*mini", "mini-pro"));
    assert!(!test_helpers::glob_match("*mini", "minim"));
}

#[test]
fn test_glob_anchored_suffix_after_a_prefix_still_matches_a_repeat() {
    assert!(test_helpers::glob_match("gpt-*-mini", "gpt-4o-mini-mini"));
    assert!(!test_helpers::glob_match("gpt-*-mini", "gpt-4o-mini-x"));
}

#[test]
fn test_glob_interior_literal_that_also_occurs_later_still_matches() {
    assert!(test_helpers::glob_match(
        "*claude*sonnet",
        "claude-3-sonnet-sonnet"
    ));
    assert!(!test_helpers::glob_match(
        "*claude*sonnet",
        "claude-3-sonnet-x"
    ));
}

#[test]
fn test_glob_repeated_suffix_still_refuses_url_separators() {
    // The repair must not weaken the security tightening: a `*` window still
    // cannot consume a URL-structural separator, however the literals align.
    assert!(!test_helpers::glob_match("*mini", "foo/mini"));
    assert!(!test_helpers::glob_match(
        "*claude*sonnet",
        "claude/x-sonnet"
    ));
    assert!(!test_helpers::glob_match(
        "gemini-*-pro",
        "gemini-../foo-pro"
    ));
}

/// The routing consequence of the matcher repair: the demonstrated model has
/// to select its configured provider instead of failing closed as unmatched.
#[tokio::test]
async fn a_model_repeating_its_pattern_suffix_selects_the_configured_provider() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "api_key": "sk-test",
            "model_patterns": ["*mini"]
        }]
    }));

    let (_matched_ctx, _headers, matched) =
        claim_stream(&plugin, &streaming_body("mini-mini")).await;
    assert!(matches!(matched, PluginResult::Continue), "{matched:?}");

    let (_unmatched_ctx, _headers, unmatched) =
        claim_stream(&plugin, &streaming_body("mini-pro")).await;
    let (status, text) = reject_status(&unmatched).expect("an unmatched model must fail closed");
    assert_eq!(status, 404);
    assert!(text.contains("model_not_found"), "{text}");
}

// ---------------------------------------------------------------------------
// Cohere native request-field translation (issues #5256, #5257, #5258)
// ---------------------------------------------------------------------------

fn cohere_request(extra: Value) -> Value {
    let mut body = json!({
        "model": "model-v1",
        "messages": [{"role": "user", "content": "hello"}]
    });
    if let (Some(base), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    body
}

fn translated_cohere(body: &Value) -> Value {
    let (_, _, bytes) =
        test_helpers::translate_request_test("cohere", body, "command-r", &json!({})).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn cohere_translation_error(body: &Value) -> String {
    let translated = test_helpers::translate_request_test("cohere", body, "command-r", &json!({}));
    translated.unwrap_err()
}

fn cohere_tools() -> Value {
    json!([{
        "type": "function",
        "function": {"name": "weather", "parameters": {"type": "object"}}
    }])
}

#[test]
fn cohere_translates_max_completion_tokens_to_the_native_output_limit() {
    let translated = translated_cohere(&cohere_request(json!({"max_completion_tokens": 7})));
    assert_eq!(translated["max_tokens"], 7);
    assert!(translated.get("max_completion_tokens").is_none());
}

#[test]
fn cohere_prefers_max_tokens_when_both_output_limits_are_supplied() {
    let both = cohere_request(json!({"max_tokens": 11, "max_completion_tokens": 7}));
    let translated = translated_cohere(&both);
    assert_eq!(translated["max_tokens"], 11);
    assert!(translated.get("max_completion_tokens").is_none());
}

#[test]
fn cohere_omits_the_output_limit_when_the_client_sent_none() {
    let translated = translated_cohere(&cohere_request(json!({})));
    assert!(translated.get("max_tokens").is_none());
}

#[test]
fn cohere_translates_top_p_to_the_native_nucleus_parameter() {
    let translated = translated_cohere(&cohere_request(json!({"top_p": 0.5})));
    assert_eq!(translated["p"], 0.5);
    assert!(translated.get("top_p").is_none());
}

#[test]
fn cohere_translates_tool_choice_to_the_native_enum() {
    let tools = cohere_tools();

    let auto = cohere_request(json!({"tools": tools, "tool_choice": "auto"}));
    assert!(translated_cohere(&auto).get("tool_choice").is_none());

    let required = cohere_request(json!({"tools": tools, "tool_choice": "required"}));
    assert_eq!(translated_cohere(&required)["tool_choice"], "REQUIRED");

    let none = cohere_request(json!({"tools": tools, "tool_choice": "none"}));
    assert_eq!(translated_cohere(&none)["tool_choice"], "NONE");

    // Nothing to disable when the request declares no tools at all, so the
    // field is omitted rather than sent on a toolless request.
    let bare = cohere_request(json!({"tool_choice": "none"}));
    assert!(translated_cohere(&bare).get("tool_choice").is_none());
}

#[test]
fn cohere_refuses_a_tool_choice_it_cannot_represent() {
    let named = json!({"type": "function", "function": {"name": "weather"}});
    let body = cohere_request(json!({"tools": cohere_tools(), "tool_choice": named}));
    let error = cohere_translation_error(&body);
    assert!(error.contains("named tool_choice"), "{error}");
}

#[test]
fn cohere_keeps_the_openai_tools_array_it_natively_accepts() {
    let body = cohere_request(json!({"tools": cohere_tools()}));
    let translated = translated_cohere(&body);
    assert_eq!(translated["tools"][0]["function"]["name"], "weather");
    assert!(translated.get("tool_choice").is_none());
}

// ---------------------------------------------------------------------------
// Static credential admission (issue #5259)
// ---------------------------------------------------------------------------

#[test]
fn provider_api_key_that_cannot_be_sent_as_a_header_fails_admission() {
    for provider_type in ["openai", "anthropic", "azure_openai", "google_gemini"] {
        let mut provider = json!({
            "name": "primary",
            "provider_type": provider_type,
            "api_key": "audit\nkey"
        });
        if provider_type == "azure_openai" {
            provider["azure_resource"] = json!("resource");
            provider["azure_deployment"] = json!("deployment");
        }
        let config = json!({"providers": [provider]});
        let error = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .expect("a credential that cannot be sent as a header must fail admission");
        assert!(error.contains("`api_key`"), "{provider_type}: {error}");
        assert!(
            error.contains("not a valid HTTP header value"),
            "{provider_type}: {error}"
        );
        assert!(
            !error.contains("audit"),
            "the credential must never be echoed: {error}"
        );
    }
}

#[test]
fn provider_api_key_with_ordinary_characters_still_passes_admission() {
    let config = json!({
        "providers": [{
            "name": "primary",
            "provider_type": "openai",
            "api_key": "sk-Abc123._-~+/=:"
        }]
    });
    assert!(
        ai_federation::AiFederation::new(&config, create_test_http_client()).is_ok(),
        "an ordinary credential must still be accepted"
    );
}

#[test]
#[parallel(ai_federation_env)]
fn bedrock_signing_credentials_are_screened_as_header_values_too() {
    for (field, value) in [
        ("aws_access_key_id", "AKIA\nBAD"),
        ("aws_session_token", "token\nbad"),
    ] {
        let mut provider = json!({
            "name": "bedrock",
            "provider_type": "aws_bedrock",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAEXAMPLE",
            "aws_secret_access_key": "secret"
        });
        provider[field] = json!(value);
        let config = json!({"providers": [provider]});
        let error = ai_federation::AiFederation::new(&config, create_test_http_client())
            .err()
            .expect("a signing credential that cannot be sent as a header must fail admission");
        assert!(error.contains(field), "{field}: {error}");
        assert!(
            error.contains("not a valid HTTP header value"),
            "{field}: {error}"
        );
    }
}

// ---------------------------------------------------------------------------
// Streaming multimodal policy (GHSA-h5r4-qw2q-f277)
//
// The buffered path consults `multimodal_mode` before provider I/O. The
// streaming path validated generic OpenAI content structure and then committed
// a provider without consulting it at all, so image and audio parts a provider
// was configured to reject - or to strip - reached that provider unchanged.
// ---------------------------------------------------------------------------

fn image_stream_body(model: &str) -> Value {
    let mut body = multimodal_image_request(model);
    body["stream"] = json!(true);
    body
}

#[tokio::test]
async fn streaming_reject_mode_provider_refuses_non_text_content() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "providers": [openai_provider(json!({"multimodal_mode": "reject"}))]
    }));

    let (ctx, _headers, result) = claim_stream(&plugin, &image_stream_body("gpt-4o")).await;
    let (status, text) = reject_status(&result).expect("reject mode must fail closed");
    assert_eq!(status, 400);
    assert!(text.contains("multimodal_mode='reject'"), "{text}");
    assert!(
        !test_helpers::has_provider_claim_for_test(&ctx),
        "a refused request must not commit a provider"
    );
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        1,
        "a refused claim must return its permit"
    );
}

#[tokio::test]
async fn streaming_multimodal_refusal_falls_through_to_a_permissive_provider() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [
            {
                "name": "strict",
                "provider_type": "openai",
                "api_key": "sk-a",
                "model_patterns": ["gpt-*"],
                "multimodal_mode": "reject"
            },
            {
                "name": "permissive",
                "provider_type": "openai",
                "api_key": "sk-b",
                "model_patterns": ["gpt-*"],
                "multimodal_mode": "translate"
            }
        ]
    }));

    let (ctx, _headers, result) = claim_stream(&plugin, &image_stream_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(ctx.metadata["ai_federation_provider"], "permissive");
    assert_eq!(
        ctx.metadata["ai_federation.streaming_provider_attempts"],
        "2"
    );
}

#[tokio::test]
async fn streaming_text_only_provider_strips_non_text_content_before_dispatch() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({
            "multimodal_mode": "text_only_with_warning",
            "model_mapping": {"gpt-4o": "gpt-4o-2024-11-20"}
        }))]
    }));
    let body = image_stream_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();

    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    // The drop is attributed to the provider that was actually committed.
    assert_eq!(ctx.metadata["ai_federation_multimodal_dropped_parts"], "1");
    assert_eq!(ctx.metadata["ai_federation_multimodal_provider"], "openai");
    assert_eq!(
        ctx.metadata["ai_federation_multimodal_mode"],
        "text_only_with_warning"
    );

    let rewritten = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .expect("the text-only policy must rewrite the provider-visible body");
    let value: Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(value["messages"][0]["content"], "What is in this image?");
    // The model rewrite still applies alongside the reduction.
    assert_eq!(value["model"], "gpt-4o-2024-11-20");
    assert_eq!(value["stream"], true);
    assert!(
        !String::from_utf8_lossy(&rewritten).contains("image_url"),
        "no non-text part may survive the reduction"
    );

    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &rewritten)
            .await,
        PluginResult::Continue
    ));

    // With the resolved model already in place, the surviving image is the only
    // policy violation left — and an un-reduced body is exactly what used to
    // reach the provider.
    let mut unreduced = body.clone();
    unreduced["model"] = json!("gpt-4o-2024-11-20");
    let unreduced = serde_json::to_vec(&unreduced).unwrap();
    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &unreduced)
        .await;
    let (status, text) = reject_status(&refused).expect("residual content must fail closed");
    assert_eq!(status, 400);
    assert!(text.contains("multimodal_policy_violation"), "{text}");
}

#[tokio::test]
async fn streaming_final_body_refuses_non_text_content_added_after_the_claim() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 1,
        "providers": [openai_provider(json!({"multimodal_mode": "reject"}))]
    }));
    let (mut ctx, headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");

    let tampered = serde_json::to_vec(&image_stream_body("gpt-4o")).unwrap();
    let refused = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &tampered)
        .await;
    let (status, text) = reject_status(&refused).expect("a later transform must fail closed");
    assert_eq!(status, 400);
    assert!(text.contains("multimodal_policy_violation"), "{text}");
    assert!(
        !text.contains("image_url"),
        "no request byte may be echoed: {text}"
    );
    assert_eq!(
        test_helpers::available_request_slots_for_test(&plugin),
        1,
        "a pre-dispatch rejection must release the permit immediately"
    );
}

#[tokio::test]
async fn streaming_translate_mode_provider_still_carries_non_text_content() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({"multimodal_mode": "translate"}))]
    }));
    let body = image_stream_body("gpt-4o");
    let original = serde_json::to_vec(&body).unwrap();

    let (mut ctx, headers, result) = claim_stream(&plugin, &body).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert!(
        plugin
            .transform_request_body_with_context(
                &mut ctx,
                &original,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "translate mode preserves the client body verbatim"
    );
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &original)
            .await,
        PluginResult::Continue
    ));
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

fn create_test_http_client() -> ferrum_edge::plugins::PluginHttpClient {
    ferrum_edge::plugins::PluginHttpClient::default()
}

fn create_test_http_client_with_backend_allow_ips(
    backend_allow_ips: BackendAllowIps,
) -> ferrum_edge::plugins::PluginHttpClient {
    let backend_allow_ips =
        ferrum_edge::config::BackendEgressPolicy::from_allow_ips(backend_allow_ips);
    let dns_config = DnsConfig {
        backend_allow_ips: backend_allow_ips.clone(),
        ..Default::default()
    };
    ferrum_edge::plugins::PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(dns_config),
        1000,
        0,
        100,
        false,
        None,
        std::sync::Arc::new(Vec::new()),
        ferrum_edge::config::types::DEFAULT_NAMESPACE,
        backend_allow_ips,
        std::sync::Arc::new(Vec::new()),
        0,
    )
}

#[test]
fn service_account_config_errors_keep_fields_without_parser_payloads() {
    use ferrum_edge::plugins::validate_plugin_config;
    use ferrum_edge::startup::render_startup_error;

    for (service_account, field) in [
        (
            "\"'unregistered_oauth_secret\\q\"".to_string(),
            "`google_service_account_json`",
        ),
        (
            json!({
                "client_email": "account@example.com",
                "private_key": "'unregistered_oauth_secret"
            })
            .to_string(),
            "`private_key`",
        ),
        (
            json!({
                "client_email": "account@example.com",
                "private_key": "unused",
                "token_uri": "'unregistered_oauth_secret"
            })
            .to_string(),
            "`token_uri`",
        ),
    ] {
        let config = json!({"providers": [{
            "name": "vertex", "provider_type": "google_vertex",
            "google_project_id": "project", "google_region": "us-central1",
            "google_service_account_json": service_account
        }]});
        let error = validate_plugin_config("ai_federation", &config).unwrap_err();
        assert!(!error.contains("unregistered_oauth_secret"), "{error}");
        let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains("invalid") || rendered.contains("not a valid URL"));
    }
}

// ---------------------------------------------------------------------------
// Issue #6111 — process-environment AWS credentials are scoped to official
// Amazon Bedrock Runtime endpoints
// ---------------------------------------------------------------------------

const AMBIENT_OPT_IN: &str = "allow_custom_endpoint_with_ambient_credentials";

/// Own the process-wide environment lock with only a process AWS key pair
/// published and no environment region or session token.
///
/// Callers must also be `#[serial(ai_federation_env)]`: the guard excludes
/// other lock holders, the attribute excludes this file's Bedrock-constructing
/// readers (`#[parallel(ai_federation_env)]`), which resolve `AWS_*` values
/// from the environment without taking the lock.
fn ambient_aws_key_pair_env() -> crate::unit::env_lock::EnvGuard {
    let env = crate::unit::env_lock::EnvGuard::new(&[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
    ]);
    env.set("AWS_ACCESS_KEY_ID", "AKIAAMBIENTFIXTURE01");
    env.set("AWS_SECRET_ACCESS_KEY", "ambient-fixture-secret");
    env.unset("AWS_SESSION_TOKEN");
    env.unset("AWS_REGION");
    env.unset("AWS_DEFAULT_REGION");
    env
}

/// A Bedrock provider that carries no credentials of its own.
fn credential_less_bedrock(base_url: Option<&str>) -> Value {
    let mut provider = json!({
        "name": "bedrock",
        "provider_type": "aws_bedrock",
        "aws_region": "us-east-1"
    });
    if let Some(base_url) = base_url {
        provider["base_url"] = json!(base_url);
    }
    provider
}

fn build_federation(provider: Value) -> Result<ai_federation::AiFederation, String> {
    let config = json!({"providers": [provider]});
    ai_federation::AiFederation::new(&config, create_test_http_client())
}

fn expect_federation_err(provider: Value) -> String {
    match build_federation(provider) {
        Ok(_) => panic!("the provider must be refused"),
        Err(error) => error,
    }
}

#[test]
#[serial(ai_federation_env)]
fn ambient_bedrock_credentials_reach_official_runtime_endpoints() {
    let _env = ambient_aws_key_pair_env();

    build_federation(credential_less_bedrock(None))
        .expect("the derived regional Bedrock Runtime endpoint is official");
    for base_url in [
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse",
        "https://bedrock-runtime-fips.us-east-1.amazonaws.com/model/m/converse",
        "https://bedrock-runtime.us-east-1.api.aws/model/m/converse",
        "https://vpce-0abc123.bedrock-runtime.us-east-1.vpce.amazonaws.com/model/m/converse",
    ] {
        if let Err(error) = build_federation(credential_less_bedrock(Some(base_url))) {
            panic!("base_url={base_url} must be accepted: {error}");
        }
    }

    // The derived host follows the partition, so a China region is official.
    let mut provider = credential_less_bedrock(None);
    provider["aws_region"] = json!("cn-north-1");
    build_federation(provider).expect("the derived China Bedrock Runtime endpoint is official");
}

#[test]
#[serial(ai_federation_env)]
fn ambient_bedrock_credentials_refuse_custom_endpoints() {
    let _env = ambient_aws_key_pair_env();

    for base_url in [
        "https://bedrock-proxy.example.com/model/m/converse",
        "https://bedrock-runtime.us-west-2.amazonaws.com/model/m/converse",
        "https://bedrock-runtime.us-east-1.amazonaws.com:8443/model/m/converse",
        "https://bedrock-runtime.us-east-1.amazonaws.com.attacker.example/converse",
        "https://ec2-203-0-113-10.compute-1.amazonaws.com/converse",
        // Legacy dash-style S3 hosts of buckets named after the service.
        "https://bedrock-runtime.s3-us-west-2.amazonaws.com/model/m/converse",
        "https://bedrock-runtime-fips.s3-external-1.amazonaws.com/model/m/converse",
        "https://bedrock-runtime.s3-website-us-east-1.amazonaws.com/model/m/converse",
        // A China suffix for a commercial region.
        "https://bedrock-runtime.us-east-1.amazonaws.com.cn/model/m/converse",
    ] {
        let error = expect_federation_err(credential_less_bedrock(Some(base_url)));
        assert!(
            error.contains("resolves `aws_access_key_id`, `aws_secret_access_key` from the"),
            "base_url={base_url}, got: {error}"
        );
        assert!(
            error.contains(AMBIENT_OPT_IN),
            "base_url={base_url}, got: {error}"
        );
        assert!(
            !error.contains(base_url),
            "base_url={base_url}, got: {error}"
        );
        assert!(!error.contains("ambient-fixture-secret"), "got: {error}");
    }

    // A plaintext private endpoint is refused even with `allow_plaintext`.
    let mut provider = credential_less_bedrock(Some("http://localhost:4566/model/m/converse"));
    provider["allow_plaintext"] = json!(true);
    assert!(build_federation(provider).is_err());
}

#[test]
#[serial(ai_federation_env)]
fn ambient_bedrock_credentials_refuse_a_region_outside_the_aws_partitions() {
    let env = ambient_aws_key_pair_env();

    // A configured region interpolated into the derived host.
    for region in ["s3-us-west-2", "s3-external-1", "s3-website-us-east-1"] {
        let mut provider = credential_less_bedrock(None);
        provider["aws_region"] = json!(region);
        let error = expect_federation_err(provider);
        assert!(
            error.contains(AMBIENT_OPT_IN),
            "region={region}, got: {error}"
        );
        assert!(!error.contains(region), "region={region}, got: {error}");
    }

    // No configured region: the environment supplies it, and a bucket-shaped
    // `base_url` is refused whichever region that is.
    let bucket = "https://bedrock-runtime.s3-us-west-2.amazonaws.com/model/m/converse";
    for (region, base_url) in [
        ("us-west-2", Some(bucket)),
        ("s3-us-west-2", Some(bucket)),
        ("s3-us-west-2", None),
    ] {
        env.set("AWS_REGION", region);
        let mut provider = credential_less_bedrock(base_url);
        provider
            .as_object_mut()
            .expect("fixture is an object")
            .remove("aws_region");
        let error = expect_federation_err(provider);
        assert!(
            error.contains(AMBIENT_OPT_IN),
            "region={region}, got: {error}"
        );
        assert!(!error.contains(region), "region={region}, got: {error}");
    }
}

#[test]
#[serial(ai_federation_env)]
fn ambient_bedrock_custom_endpoint_requires_the_explicit_opt_in() {
    let _env = ambient_aws_key_pair_env();

    let mut provider = credential_less_bedrock(Some("https://bedrock-proxy.example.com/converse"));
    provider[AMBIENT_OPT_IN] = json!(true);
    build_federation(provider.clone())
        .expect("the explicit opt-in admits a deliberately chosen private endpoint");

    provider[AMBIENT_OPT_IN] = json!("true");
    let error = expect_federation_err(provider);
    assert!(error.contains(AMBIENT_OPT_IN), "got: {error}");
}

#[test]
#[serial(ai_federation_env)]
fn config_bedrock_credentials_may_target_a_custom_endpoint() {
    // The process key pair is present too; the provider's own credentials win
    // and are not scoped.
    let _env = ambient_aws_key_pair_env();

    let mut provider = credential_less_bedrock(Some("https://bedrock-proxy.example.com/converse"));
    provider["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    provider["aws_secret_access_key"] = json!("config-fixture-secret");
    build_federation(provider).expect("a config-supplied key pair is not scoped");
}

#[test]
#[serial(ai_federation_env)]
fn an_environment_session_token_never_completes_a_config_bedrock_key_pair() {
    let env = ambient_aws_key_pair_env();
    env.set("AWS_SESSION_TOKEN", "ambient-session-fixture");

    // An STS session token is bound to its access key, so a config key pair
    // signs without the process token and is not scoped.
    let mut provider = credential_less_bedrock(Some("https://bedrock-proxy.example.com/converse"));
    provider["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    provider["aws_secret_access_key"] = json!("config-fixture-secret");
    build_federation(provider).expect("a config key pair ignores the environment session token");

    // A config key id beside an environment secret is ambient through the
    // secret alone; the environment token still does not complete it.
    let mut provider = credential_less_bedrock(Some("https://bedrock-proxy.example.com/converse"));
    provider["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    let error = expect_federation_err(provider);
    assert!(
        error.contains("resolves `aws_secret_access_key` from the process environment"),
        "got: {error}"
    );

    // An environment key pair is completed by the environment token, and the
    // diagnostic names all three fields without echoing any value.
    let provider = credential_less_bedrock(Some("https://bedrock-proxy.example.com/converse"));
    let error = expect_federation_err(provider);
    assert!(
        error.contains("`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token` from"),
        "got: {error}"
    );
    assert!(!error.contains("ambient-session-fixture"), "got: {error}");
}

/// The provider call carries the request's gateway hop count (`received + 1`)
/// as exactly one `X-Ferrum-Hops` field line, so a provider `base_url` that
/// resolves back to the gateway is refused at the proxy hop limit like a
/// looping route (issue #6128). With the limit disabled nothing is stamped.
#[tokio::test]
async fn provider_call_carries_the_proxy_hop_count() {
    for (outbound_proxy_hops, expected) in [(Some(3), vec!["3"]), (None, Vec::new())] {
        let server = MockServer::start().await;
        mount_openai_success(&server).await;
        let federation = ai_federation::AiFederation::new(
            &json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"],
                    "base_url": server.uri(),
                    "allow_plaintext": true
                }]
            }),
            create_test_http_client(),
        )
        .unwrap();
        let mut ctx = post_json_ctx(&json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}]
        }));
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        let headers = json_headers();
        let result = run_federation_final_body(&federation, &mut ctx, &headers).await;
        assert!(
            matches!(
                result,
                PluginResult::RejectBinary {
                    status_code: 200,
                    ..
                }
            ),
            "expected the provider response, got {result:?}"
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

/// Issue #6623: federation normalizes provider usage with the same token
/// categories the native metering paths count.
#[test]
fn test_normalized_usage_includes_cache_thinking_and_tool_use_tokens() {
    let anthropic = json!({
        "id": "msg_cache",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [{"type": "text", "text": "cached"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 12,
            "cache_creation_input_tokens": 8,
            "cache_read_input_tokens": 80,
            "output_tokens": 20
        }
    });
    let (normalized, prompt, completion, total) = test_helpers::normalize_response_test(
        "anthropic",
        200,
        &serde_json::to_vec(&anthropic).unwrap(),
        "claude-sonnet-4-20250514",
    )
    .unwrap();
    assert_eq!((prompt, completion, total), (100, 20, 120));
    assert_eq!(normalized["usage"]["prompt_tokens"], 100);

    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "thought"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "thoughtsTokenCount": 40,
            "toolUsePromptTokenCount": 3,
            "totalTokenCount": 58
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&gemini).unwrap(),
        "gemini-2.0-flash",
    )
    .unwrap();
    assert_eq!((prompt, completion, total), (13, 45, 58));

    let bedrock = json!({
        "output": {"message": {"role": "assistant", "content": [{"text": "hi"}]}},
        "stopReason": "end_turn",
        "usage": {
            "inputTokens": 5,
            "outputTokens": 6,
            "cacheReadInputTokens": 400,
            "cacheWriteInputTokens": 30,
            "totalTokens": 441
        }
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "aws_bedrock",
        200,
        &serde_json::to_vec(&bedrock).unwrap(),
        "anthropic.claude-3-sonnet",
    )
    .unwrap();
    assert_eq!((prompt, completion, total), (435, 6, 441));

    // A malformed category is refused like a malformed base count.
    let mut malformed = anthropic.clone();
    malformed["usage"]["cache_read_input_tokens"] = json!("lots");
    assert!(
        test_helpers::normalize_response_test(
            "anthropic",
            200,
            &serde_json::to_vec(&malformed).unwrap(),
            "claude-sonnet-4-20250514",
        )
        .is_err()
    );
}

#[test]
fn test_normalized_usage_nullable_cache_and_zero_omitted_gemini_base() {
    let anthropic = json!({
        "id": "msg_null",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 12,
            "cache_creation_input_tokens": null,
            "cache_read_input_tokens": null,
            "output_tokens": 20
        }
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "anthropic",
        200,
        &serde_json::to_vec(&anthropic).unwrap(),
        "claude-sonnet-4-20250514",
    )
    .expect("nullable cache counters are absence, not a malformed response");
    assert_eq!((prompt, completion, total), (12, 20, 32));

    // A thinking-only completion omits the zero `candidatesTokenCount`.
    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "thoughtsTokenCount": 40,
            "totalTokenCount": 50
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&gemini).unwrap(),
        "gemini-2.0-flash",
    )
    .unwrap();
    assert_eq!((prompt, completion, total), (10, 40, 50));
}

#[test]
fn test_normalized_usage_clamps_one_sided_low_totals() {
    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "toolUsePromptTokenCount": 1000,
            "totalTokenCount": 1
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let (normalized, prompt, _, _) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&gemini).unwrap(),
        "gemini-2.0-flash",
    )
    .unwrap();
    // The low provider total is inconsistent with the reported prompt while the
    // completion side is unknown, so no complete total is published.
    assert_eq!(prompt, 1010);
    assert!(normalized["usage"].get("total_tokens").is_none());
}

#[test]
fn test_normalized_bedrock_rejects_categories_without_base() {
    let bedrock = json!({
        "output": {"message": {"role": "assistant", "content": [{"text": "hi"}]}},
        "stopReason": "end_turn",
        "usage": {"cacheReadInputTokens": 1000, "outputTokens": 5, "totalTokens": 5}
    });
    assert!(
        test_helpers::normalize_response_test(
            "aws_bedrock",
            200,
            &serde_json::to_vec(&bedrock).unwrap(),
            "anthropic.claude-3-sonnet",
        )
        .is_err()
    );
}

#[test]
fn test_normalized_gemini_nullable_counters_are_absence() {
    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": null,
            "thoughtsTokenCount": 40,
            "toolUsePromptTokenCount": null,
            "totalTokenCount": 50
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&gemini).unwrap(),
        "gemini-2.0-flash",
    )
    .expect("null counters are unset, not malformed");
    assert_eq!((prompt, completion, total), (10, 40, 50));
}

#[test]
fn test_normalized_gemini_accepts_the_completion_alternate() {
    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "completionTokenCount": 5,
            "thoughtsTokenCount": 40
        },
        "modelVersion": "gemini-2.0-flash"
    });
    let (_, prompt, completion, total) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&gemini).unwrap(),
        "gemini-2.0-flash",
    )
    .unwrap();
    assert_eq!((prompt, completion, total), (10, 45, 55));
}

#[test]
fn test_normalized_gemini_rejects_a_malformed_completion_alternate() {
    let gemini = json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}], "role": "model"},
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "completionTokenCount": "bad"
        },
        "modelVersion": "gemini-2.0-flash"
    });
    assert!(
        test_helpers::normalize_response_test(
            "google_gemini",
            200,
            &serde_json::to_vec(&gemini).unwrap(),
            "gemini-2.0-flash",
        )
        .is_err()
    );
}

#[test]
fn test_normalized_anthropic_rejects_overflow_without_an_input_base() {
    let anthropic = json!({
        "id": "msg_overflow",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [{"type": "text", "text": "x"}],
        "stop_reason": "end_turn",
        "usage": {
            "cache_creation_input_tokens": u64::MAX,
            "cache_read_input_tokens": 1,
            "output_tokens": 5
        }
    });
    assert!(
        test_helpers::normalize_response_test(
            "anthropic",
            200,
            &serde_json::to_vec(&anthropic).unwrap(),
            "claude-sonnet-4-20250514",
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Production-launch review fixes
// ---------------------------------------------------------------------------

fn gemini_provider_config(provider: &str) -> Value {
    if provider == "google_vertex" {
        json!({"google_project_id": "my-project", "google_region": "us-central1"})
    } else {
        json!({})
    }
}

/// ai_federation-SOL-1: a Gemini 3 `thoughtSignature` on a `functionCall` part
/// is exported on the OpenAI tool call and restored, byte for byte, on the same
/// native part when the client sends the assistant message back. Only the
/// signed part carries it (Gemini signs the first of parallel calls).
#[test]
fn gemini_thought_signatures_round_trip_through_openai_tool_calls() {
    for provider in ["google_gemini", "google_vertex"] {
        let native = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        {
                            "functionCall": {"name": "lookup", "args": {"q": "x"}},
                            "thoughtSignature": "c2lnLUE+/w=="
                        },
                        {"functionCall": {"name": "lookup", "args": {"q": "y"}}}
                    ]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 3,
                "candidatesTokenCount": 2,
                "totalTokenCount": 5
            }
        });
        let (normalized, _, _, _) = test_helpers::normalize_response_test(
            provider,
            200,
            &serde_json::to_vec(&native).unwrap(),
            "gemini-3-pro-preview",
        )
        .unwrap();
        let message = normalized["choices"][0]["message"].clone();
        let calls = message["tool_calls"].as_array().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0]["extra_content"]["google"]["thought_signature"], "c2lnLUE+/w==",
            "{provider}: the signature must be exported on the signed call"
        );
        assert!(
            calls[1].get("extra_content").is_none(),
            "{provider}: an unsigned call must not gain a signature"
        );

        let request = json!({
            "model": "gemini-3-pro-preview",
            "messages": [
                {"role": "user", "content": "Look both up"},
                message,
                {"role": "tool", "tool_call_id": calls[0]["id"], "content": "{\"r\":1}"},
                {"role": "tool", "tool_call_id": calls[1]["id"], "content": "{\"r\":2}"}
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "lookup",
                    "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}
                }
            }]
        });
        let (_, _, bytes) = test_helpers::translate_request_test(
            provider,
            &request,
            "gemini-3-pro-preview",
            &gemini_provider_config(provider),
        )
        .unwrap();
        let outbound: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(outbound["contents"][1]["role"], "model");
        let parts = outbound["contents"][1]["parts"].as_array().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0]["functionCall"]["args"], json!({"q": "x"}));
        assert_eq!(
            parts[0]["thoughtSignature"], "c2lnLUE+/w==",
            "{provider}: the exact signature must be restored on the same part"
        );
        assert!(parts[1].get("thoughtSignature").is_none());
        // The function responses still follow as one user turn.
        assert_eq!(outbound["contents"][2]["role"], "user");
    }
}

/// A malformed or oversized signature is refused, never silently sent
/// unsigned; other adapters ignore the Google-specific extension.
#[test]
fn thought_signature_extension_is_bounded_and_validated() {
    fn request_with_signature(signature: Value) -> Value {
        json!({
            "model": "gemini-3-pro-preview",
            "messages": [
                {"role": "user", "content": "Weather?"},
                {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "get_weather", "arguments": "{}"},
                        "extra_content": {"google": {"thought_signature": signature}}
                    }]
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "sunny"}
            ]
        })
    }

    for bad in [json!(5), json!(""), json!("a".repeat(64 * 1024 + 1))] {
        let error = test_helpers::translate_request_test(
            "google_gemini",
            &request_with_signature(bad),
            "gemini-3-pro-preview",
            &json!({}),
        )
        .expect_err("malformed signature must fail translation");
        assert!(error.contains("thought_signature"), "{error}");
    }
    assert!(
        test_helpers::translate_request_test(
            "google_gemini",
            &request_with_signature(json!("a".repeat(64 * 1024))),
            "gemini-3-pro-preview",
            &json!({}),
        )
        .is_ok(),
        "a signature at the bound is accepted"
    );

    // Anthropic and Bedrock accept the transcript and drop the extension.
    for provider in ["anthropic", "aws_bedrock"] {
        let config = if provider == "aws_bedrock" {
            json!({"aws_region": "us-east-1"})
        } else {
            json!({})
        };
        let (_, _, bytes) = test_helpers::translate_request_test(
            provider,
            &request_with_signature(json!("sig")),
            "model-1",
            &config,
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("thought"), "{provider}: {text}");
    }

    // A malformed provider signature fails normalization instead of being
    // dropped (which would only surface as a provider 400 next turn).
    let native = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {"name": "lookup", "args": {}},
                    "thoughtSignature": 7
                }]
            },
            "finishReason": "STOP"
        }]
    });
    let error = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&native).unwrap(),
        "gemini-3-pro-preview",
    )
    .expect_err("malformed provider signature must fail normalization");
    assert!(error.contains("thoughtSignature"), "{error}");
}

fn streaming_circuit_plugin(extra_root: Value) -> ai_federation::AiFederation {
    let mut config = json!({
        "streaming": {"enabled": true},
        "max_concurrent_requests": 4,
        "providers": [openai_provider(json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 30}
        }))]
    });
    if let (Some(base), Some(extra)) = (config.as_object_mut(), extra_root.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    streaming_plugin_with(config)
}

/// ai_federation-SOL-2: a provider dispatch that timed out before any header is
/// answered by proxy core with a gateway-authored 504, which is NOT in the
/// default fallback status set. It must still score a circuit failure.
#[tokio::test]
async fn streaming_pre_header_transport_timeout_scores_a_circuit_failure() {
    for (class, on_wire, status) in [
        (ErrorClass::ReadWriteTimeout, true, 504),
        (ErrorClass::ConnectionTimeout, false, 504),
        (ErrorClass::ConnectionRefused, false, 502),
    ] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        record_backend_dispatch_outcome_for_test(&mut ctx, Some(class), on_wire);

        let mut response_headers = HashMap::new();
        response_headers.insert("content-type".to_string(), "application/json".to_string());
        let after = plugin
            .after_proxy(&mut ctx, status, &mut response_headers)
            .await;
        assert!(matches!(after, PluginResult::Continue), "{after:?}");
        assert_eq!(
            test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
            Some("failed"),
            "{class:?}: a transport fault is a provider failure whatever its status"
        );
        plugin
            .on_response_stream_terminated(&mut ctx, status, &BodyOutcome::success(32))
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("failed")
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(false),
            "{class:?}: the circuit must open after the threshold"
        );
        assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 4);
    }
}

/// A half-open probe that times out before headers must REOPEN the circuit; it
/// used to close it, because the 504 scored as a provider success.
#[tokio::test]
async fn streaming_half_open_probe_timeout_reopens_the_circuit() {
    let plugin = streaming_circuit_plugin(json!({"fallback_enabled": false}));
    assert!(test_helpers::open_and_cool_down_circuit_for_test(
        &plugin, 0
    ));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(true)
    );
    record_backend_dispatch_outcome_for_test(&mut ctx, Some(ErrorClass::ReadWriteTimeout), true);
    let mut response_headers = HashMap::new();
    let after = plugin
        .after_proxy(&mut ctx, 504, &mut response_headers)
        .await;
    assert!(matches!(after, PluginResult::Continue), "{after:?}");

    // Client gone after the gateway 504: Drop applies the staged failure.
    drop(ctx);
    assert_eq!(
        test_helpers::half_open_probe_in_flight_for_test(&plugin, 0),
        Some(false)
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(false),
        "a timed-out probe must reopen the circuit, never close it"
    );
}

/// Gateway-local refusals and client disconnects before headers carry no
/// provider verdict: the claim resolves neutrally, whatever synthetic status
/// proxy core chose.
#[tokio::test]
async fn streaming_gateway_local_pre_header_refusals_are_circuit_neutral() {
    for (class, status) in [
        (ErrorClass::DispatchPolicyRejected, 502),
        (ErrorClass::BackendConnectionLimit, 503),
        (ErrorClass::ClientDisconnect, 499),
    ] {
        let plugin = streaming_circuit_plugin(json!({"fallback_on_status_codes": [502, 503]}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        record_backend_dispatch_outcome_for_test(&mut ctx, Some(class), false);
        let mut response_headers = HashMap::new();
        let after = plugin
            .after_proxy(&mut ctx, status, &mut response_headers)
            .await;
        assert!(matches!(after, PluginResult::Continue), "{after:?}");
        assert_eq!(
            test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
            None,
            "{class:?}: no provider verdict may be staged"
        );
        plugin
            .on_response_stream_terminated(&mut ctx, status, &BodyOutcome::success(16))
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("released"),
            "{class:?}"
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(true),
            "{class:?}: a gateway-local refusal must not open the circuit"
        );
    }
}

/// Issue #7125: a claimed stream marks the provider operation completed only
/// when the provider answered with headers or may have executed the request.
/// A dispatch that never reached the wire stays retry-safe, exactly as the
/// buffered path's pre-wire failure does.
#[tokio::test]
async fn streaming_external_operation_marker_follows_dispatch_provenance() {
    const COMPLETED: &str = "ferrum:external_operation_completed";
    for (dispatch, status, completed) in [
        (Some((ErrorClass::ConnectionRefused, false)), 502, false),
        (Some((ErrorClass::ConnectionTimeout, false)), 504, false),
        (
            Some((ErrorClass::DispatchPolicyRejected, false)),
            502,
            false,
        ),
        (Some((ErrorClass::ReadWriteTimeout, true)), 504, true),
        (Some((ErrorClass::ClientDisconnect, true)), 499, true),
        (None, 200, true),
        (None, 429, true),
    ] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        assert!(!ctx.metadata.contains_key(COMPLETED));
        record_backend_dispatch_outcome_for_test(
            &mut ctx,
            dispatch.map(|(class, _)| class),
            dispatch.is_some_and(|(_, on_wire)| on_wire),
        );
        let mut response_headers = HashMap::new();
        response_headers.insert("content-type".to_string(), "text/event-stream".to_string());
        plugin
            .after_proxy(&mut ctx, status, &mut response_headers)
            .await;
        assert_eq!(
            ctx.metadata.get(COMPLETED).map(String::as_str),
            completed.then_some("true"),
            "{dispatch:?} {status}"
        );
    }
}

/// A 2xx stream whose body dies on a provider read timeout or reset after
/// headers never reaches the guard's `on_end`, so only the termination hook can
/// score it. It must be a circuit failure, not a neutral release.
#[tokio::test]
async fn streaming_mid_body_provider_fault_scores_a_circuit_failure() {
    for class in [
        ErrorClass::ReadWriteTimeout,
        ErrorClass::ConnectionReset,
        ErrorClass::ProtocolError,
    ] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let after = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        assert!(matches!(after, PluginResult::Continue), "{after:?}");
        let mut inspector = plugin
            .response_stream_inspector(&ctx, 200, Some("text/event-stream"))
            .expect("guard");
        match inspector
            .on_chunk(&Bytes::from_static(b"data: {\"a\":1}\n\n"))
            .await
        {
            ResponseStreamAction::Forward(_) => {}
            ResponseStreamAction::Terminate(_) => panic!("a valid event must be forwarded"),
        }
        // The driver exits on the body error without `on_end`.
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::error(class, 14, false))
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("failed"),
            "{class:?}"
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(false),
            "{class:?}: a dead provider stream must trip the circuit"
        );
        drop(inspector);
        drop(ctx);
        assert_eq!(test_helpers::available_request_slots_for_test(&plugin), 4);
    }
}

/// A mid-body client disconnect or a gateway-local body cut stays neutral, and
/// a provider body fault overrides a verdict staged at non-2xx headers.
#[tokio::test]
async fn streaming_body_outcome_scoring_distinguishes_provider_and_client_faults() {
    for outcome in [
        BodyOutcome::client_disconnect(14),
        BodyOutcome::error(ErrorClass::ReadWriteTimeout, 14, true),
        BodyOutcome::error(ErrorClass::DispatchPolicyRejected, 14, false),
    ] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let _ = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &outcome)
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("released"),
            "{outcome:?}"
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(true)
        );
    }

    // An ordinary 404 is staged as a provider answer, but a reset while its
    // error body streams means the provider never delivered it.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .after_proxy(&mut ctx, 404, &mut response_headers)
        .await;
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("succeeded")
    );
    plugin
        .on_response_stream_terminated(
            &mut ctx,
            404,
            &BodyOutcome::error(ErrorClass::ConnectionReset, 4, false),
        )
        .await;
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("failed")
    );
    // Exactly once: a second termination cannot re-score.
    plugin
        .on_response_stream_terminated(&mut ctx, 404, &BodyOutcome::success(4))
        .await;
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("failed")
    );
}

fn json_schema_response_format() -> Value {
    json!({
        "type": "json_schema",
        "json_schema": {
            "name": "decision",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": {"approved": {"type": "boolean"}},
                "required": ["approved"],
                "additionalProperties": false
            }
        }
    })
}

fn with_fields(mut body: Value, fields: Value) -> Value {
    if let (Some(base), Some(extra)) = (body.as_object_mut(), fields.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    body
}

fn translated_body(provider: &str, body: &Value) -> Result<Value, String> {
    let config = match provider {
        "aws_bedrock" => json!({"aws_region": "us-east-1"}),
        "google_vertex" => gemini_provider_config(provider),
        _ => json!({}),
    };
    let model = match provider {
        "google_gemini" | "google_vertex" => "gemini-2.0-flash",
        "aws_bedrock" => "anthropic.claude-3-sonnet-20240229-v1:0",
        _ => "claude-sonnet-4-20250514",
    };
    test_helpers::translate_request_test(provider, body, model, &config)
        .map(|(_, _, bytes)| serde_json::from_slice(&bytes).unwrap())
}

/// ai_federation-SOL-3 / MUSE-1: Gemini and Vertex carry structured-output and
/// the extended generation controls into `generationConfig`.
#[test]
fn gemini_maps_structured_output_and_extended_generation_controls() {
    for provider in ["google_gemini", "google_vertex"] {
        let body = with_fields(
            sample_openai_request(),
            json!({
                "response_format": json_schema_response_format(),
                "n": 2,
                "seed": 7,
                "presence_penalty": 0.5,
                "frequency_penalty": 0.0
            }),
        );
        let parsed = translated_body(provider, &body).unwrap();
        let config = &parsed["generationConfig"];
        assert_eq!(config["responseMimeType"], "application/json", "{provider}");
        assert_eq!(
            config["responseJsonSchema"],
            json_schema_response_format()["json_schema"]["schema"],
            "{provider}: the client schema must reach the provider unchanged"
        );
        assert_eq!(config["candidateCount"], 2);
        assert_eq!(config["seed"], 7);
        assert_eq!(config["presencePenalty"], 0.5);
        assert!(
            config.get("frequencyPenalty").is_none(),
            "a zero penalty is the provider default and is not sent"
        );

        let json_mode = translated_body(
            provider,
            &with_fields(
                sample_openai_request(),
                json!({"response_format": {"type": "json_object"}}),
            ),
        )
        .unwrap();
        assert_eq!(
            json_mode["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert!(
            json_mode["generationConfig"]
                .get("responseJsonSchema")
                .is_none()
        );
    }
}

/// Anything a translating adapter cannot represent is refused during
/// translation instead of silently dropped.
#[test]
fn translating_adapters_refuse_unrepresentable_generation_controls() {
    let tools = json!([{
        "type": "function",
        "function": {"name": "lookup", "parameters": {"type": "object", "properties": {}}}
    }]);
    let gemini_only = [
        (
            "response_format",
            json!({"response_format": {"type": "json_object"}}),
        ),
        (
            "response_format",
            json!({"response_format": json_schema_response_format()}),
        ),
        ("n", json!({"n": 3})),
        ("seed", json!({"seed": 1})),
        ("presence_penalty", json!({"presence_penalty": 0.3})),
        ("frequency_penalty", json!({"frequency_penalty": -0.2})),
    ];
    for provider in ["anthropic", "aws_bedrock"] {
        for (field, fields) in &gemini_only {
            let error = translated_body(
                provider,
                &with_fields(sample_openai_request(), fields.clone()),
            )
            .expect_err("unrepresentable control must be refused");
            assert!(error.contains(field), "{provider}/{field}: {error}");
        }
    }
    let nowhere = [
        ("logprobs", json!({"logprobs": true})),
        ("top_logprobs", json!({"top_logprobs": 2})),
        ("logit_bias", json!({"logit_bias": {"50256": -100}})),
        ("reasoning_effort", json!({"reasoning_effort": "high"})),
        (
            "audio",
            json!({"audio": {"voice": "alloy", "format": "wav"}}),
        ),
        ("modalities", json!({"modalities": ["text", "audio"]})),
        (
            "strict",
            json!({"tools": [{
                "type": "function",
                "function": {"name": "lookup", "strict": true, "parameters": {"type": "object"}}
            }]}),
        ),
    ];
    for provider in ["anthropic", "google_gemini", "google_vertex", "aws_bedrock"] {
        for (field, fields) in &nowhere {
            let error = translated_body(
                provider,
                &with_fields(sample_openai_request(), fields.clone()),
            )
            .expect_err("unrepresentable control must be refused");
            assert!(error.contains(field), "{provider}/{field}: {error}");
        }
    }
    for provider in ["google_gemini", "google_vertex", "aws_bedrock"] {
        let error = translated_body(
            provider,
            &with_fields(
                sample_openai_request(),
                json!({"tools": tools.clone(), "parallel_tool_calls": false}),
            ),
        )
        .expect_err("parallel tool use cannot be disabled here");
        assert!(error.contains("parallel_tool_calls"), "{provider}: {error}");
    }
}

/// Neutral values are the provider defaults and are accepted everywhere.
#[test]
fn neutral_generation_controls_are_accepted_by_every_translating_adapter() {
    let body = with_fields(
        sample_openai_request(),
        json!({
            "response_format": {"type": "text"},
            "n": 1,
            "presence_penalty": 0,
            "frequency_penalty": 0.0,
            "logprobs": false,
            "logit_bias": {},
            "parallel_tool_calls": true,
            "modalities": ["text"],
            "verbosity": "medium",
            "functions": [],
            "function_call": "none",
            "prediction": {"type": "content", "content": "Hello"},
            "seed": null,
            "tools": [{
                "type": "function",
                "function": {"name": "lookup", "strict": false, "parameters": {"type": "object"}}
            }]
        }),
    );
    for provider in ["anthropic", "google_gemini", "google_vertex", "aws_bedrock"] {
        let parsed = translated_body(provider, &body)
            .unwrap_or_else(|error| panic!("{provider} refused neutral controls: {error}"));
        if provider.starts_with("google") {
            let config = &parsed["generationConfig"];
            for key in [
                "responseMimeType",
                "candidateCount",
                "seed",
                "presencePenalty",
                "frequencyPenalty",
            ] {
                assert!(config.get(key).is_none(), "{provider}: unexpected {key}");
            }
        }
    }
    // `parallel_tool_calls: false` with no tools has nothing to disable.
    for provider in ["google_gemini", "aws_bedrock"] {
        assert!(
            translated_body(
                provider,
                &with_fields(
                    sample_openai_request(),
                    json!({"parallel_tool_calls": false})
                ),
            )
            .is_ok()
        );
    }
}

#[test]
fn anthropic_maps_parallel_tool_calls_false_onto_tool_choice() {
    let tools = json!([{
        "type": "function",
        "function": {"name": "lookup", "parameters": {"type": "object", "properties": {}}}
    }]);
    for (choice, expected) in [
        (
            None,
            json!({"type": "auto", "disable_parallel_tool_use": true}),
        ),
        (
            Some(json!("required")),
            json!({"type": "any", "disable_parallel_tool_use": true}),
        ),
        (
            Some(json!({"type": "function", "function": {"name": "lookup"}})),
            json!({"type": "tool", "name": "lookup", "disable_parallel_tool_use": true}),
        ),
        (Some(json!("none")), json!({"type": "none"})),
    ] {
        let mut body = with_fields(
            sample_openai_request(),
            json!({"tools": tools.clone(), "parallel_tool_calls": false}),
        );
        if let Some(choice) = choice {
            body["tool_choice"] = choice;
        }
        let parsed = translated_body("anthropic", &body).unwrap();
        assert_eq!(parsed["tool_choice"], expected);
    }
}

#[test]
fn malformed_generation_controls_fail_translation() {
    for fields in [
        json!({"n": 0}),
        json!({"n": "2"}),
        json!({"seed": 1.5}),
        json!({"presence_penalty": "high"}),
        json!({"response_format": {"type": "xml"}}),
        json!({"response_format": "json_object"}),
        json!({"response_format": {"type": "json_schema"}}),
        json!({"response_format": {"type": "json_schema", "json_schema": {"schema": []}}}),
        // A schema-less json_schema is malformed, never downgraded to JSON mode.
        json!({"response_format": {"type": "json_schema", "json_schema": {"name": "x"}}}),
        json!({"response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": null}}}),
        json!({"response_format": {"type": "json_schema", "json_schema": {"schema": {"type": "object"}, "strict": "yes"}}}),
        json!({"parallel_tool_calls": "no"}),
        json!({"logprobs": "yes"}),
    ] {
        assert!(
            translated_body(
                "google_gemini",
                &with_fields(sample_openai_request(), fields.clone())
            )
            .is_err(),
            "accepted {fields}"
        );
    }
}

/// A provider that cannot represent the control declines and fallback reaches
/// one that forwards it; with no such provider the caller gets a 400 before
/// any provider I/O.
#[tokio::test]
async fn unrepresentable_control_falls_back_or_fails_before_provider_io() {
    let anthropic_server = MockServer::start().await;
    let openai_server = MockServer::start().await;
    mount_openai_success(&openai_server).await;
    let anthropic = json!({
        "name": "anthropic-primary",
        "provider_type": "anthropic",
        "api_key": "sk-ant-test",
        "base_url": anthropic_server.uri(),
        "allow_plaintext": true
    });
    let openai = json!({
        "name": "openai-fallback",
        "provider_type": "openai",
        "api_key": "sk-test",
        "base_url": openai_server.uri(),
        "allow_plaintext": true
    });
    let body = json!({
        "model": "shared-model",
        "messages": [{"role": "user", "content": "Approve?"}],
        "response_format": json_schema_response_format()
    });

    let plugin = ai_federation::AiFederation::new(
        &json!({"providers": [anthropic.clone(), openai]}),
        create_test_http_client(),
    )
    .unwrap();
    let mut ctx = post_json_ctx(&body);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected the fallback provider's response, got {other:?}"),
    }
    let outbound = first_received_json(&openai_server).await;
    assert_eq!(
        outbound["response_format"],
        json_schema_response_format(),
        "the OpenAI-compatible fallback receives the contract unchanged"
    );
    assert_no_provider_requests(&anthropic_server).await;

    let only_anthropic = ai_federation::AiFederation::new(
        &json!({"providers": [anthropic]}),
        create_test_http_client(),
    )
    .unwrap();
    let mut ctx = post_json_ctx(&body);
    let result = run_federation_final_body(&only_anthropic, &mut ctx, &json_headers()).await;
    let (status, response) = reject_status(&result).expect("expected a rejection");
    assert_eq!(status, 400);
    let parsed: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(parsed["error"]["code"], "provider_translation_failed");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("response_format")
    );
    assert_no_provider_requests(&anthropic_server).await;
}

/// ai_federation-MUSE-2: provider timeouts share the 24 h ceiling.
#[test]
fn provider_timeouts_are_capped_at_one_day() {
    for field in ["connect_timeout_seconds", "read_timeout_seconds"] {
        let error = build_federation(openai_provider(json!({ field: 86_401 })))
            .err()
            .unwrap_or_else(|| panic!("{field} above the ceiling must be refused"));
        assert!(error.contains("86400"), "{field}: {error}");
        let plugin = build_federation(openai_provider(json!({ field: 86_400 })))
            .unwrap_or_else(|error| panic!("{field} at the ceiling is valid: {error}"));
        let (connect, read) = test_helpers::provider_timeouts_seconds_for_test(&plugin, 0).unwrap();
        if field == "connect_timeout_seconds" {
            assert_eq!((connect, read), (86_400, 60));
        } else {
            assert_eq!((connect, read), (5, 86_400));
        }
    }
}

fn named_openai(name: &str, extra: Value) -> Value {
    let mut provider = openai_provider(extra);
    provider["name"] = json!(name);
    provider
}

/// ai_federation-MUSE-4: `weight` is validated, picks the first attempt among
/// the leading equal-priority group, and keeps fallback order deterministic.
#[test]
fn provider_weight_is_validated() {
    for bad in [json!(0), json!(1001), json!("2"), json!(-1), json!(1.5)] {
        let error = build_federation(openai_provider(json!({ "weight": bad.clone() })))
            .err()
            .unwrap_or_else(|| panic!("accepted weight {bad}"));
        assert!(error.contains("weight"), "{bad}: {error}");
    }
    for good in [1, 1000] {
        assert!(build_federation(openai_provider(json!({ "weight": good }))).is_ok());
    }
}

#[test]
fn weighted_first_choice_follows_the_roll_and_keeps_fallback_order() {
    let plugin = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({"priority": 1, "weight": 1})),
            named_openai("b", json!({"priority": 1, "weight": 3})),
            named_openai("c", json!({"priority": 2}))
        ]
    }));
    let order = |roll| test_helpers::ordered_provider_names_for_test(&plugin, "gpt-4o", roll);
    assert_eq!(order(0), ["a", "b", "c"]);
    for roll in 1..=3 {
        assert_eq!(order(roll), ["b", "a", "c"], "roll {roll}");
    }
    assert_eq!(
        order(4),
        ["a", "b", "c"],
        "the roll wraps by the total weight"
    );

    // The live selection is a permutation of the same set with the lower
    // priority provider always last, and both weighted providers lead.
    let mut leaders = std::collections::HashSet::new();
    for _ in 0..400 {
        let live = test_helpers::provider_attempt_order_for_test(&plugin, "gpt-4o");
        assert_eq!(live.len(), 3);
        assert_eq!(live[2], "c");
        leaders.insert(live[0].clone());
    }
    assert_eq!(
        leaders.len(),
        2,
        "both weighted providers must be chosen first"
    );
}

#[test]
fn unweighted_or_single_leader_groups_keep_configuration_order() {
    let unweighted = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({"priority": 1})),
            named_openai("b", json!({"priority": 1}))
        ]
    }));
    for _ in 0..100 {
        assert_eq!(
            test_helpers::provider_attempt_order_for_test(&unweighted, "gpt-4o"),
            ["a", "b"]
        );
    }
    let single_leader = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({"priority": 1})),
            named_openai("b", json!({"priority": 2, "weight": 5})),
            named_openai("c", json!({"priority": 2, "weight": 5}))
        ]
    }));
    for roll in 0..20 {
        assert_eq!(
            test_helpers::ordered_provider_names_for_test(&single_leader, "gpt-4o", roll),
            ["a", "b", "c"]
        );
    }
}

#[test]
fn weighted_selection_gives_no_share_to_a_provider_that_cannot_admit() {
    let plugin = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({
                "priority": 1,
                "weight": 100,
                "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 600}
            })),
            named_openai("b", json!({"priority": 1, "weight": 1}))
        ]
    }));
    assert!(test_helpers::open_circuit_for_test(&plugin, 0));
    for roll in 0..101 {
        assert_eq!(
            test_helpers::ordered_provider_names_for_test(&plugin, "gpt-4o", roll),
            ["b", "a"],
            "roll {roll}"
        );
    }
}

/// The streaming claim uses the same weighted selection.
#[tokio::test]
async fn streaming_claim_uses_weighted_selection() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [
            named_openai("a", json!({"priority": 1, "weight": 1})),
            named_openai("b", json!({"priority": 1, "weight": 1}))
        ]
    }));
    let mut chosen = std::collections::HashSet::new();
    for _ in 0..200 {
        let (ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let (provider, _, _) = test_helpers::owned_stream_claim_for_test(&plugin, &ctx).unwrap();
        chosen.insert(provider);
        drop(ctx);
    }
    assert_eq!(chosen.len(), 2);
}

/// ai_federation-MUSE-3: provider credentials accept a whole-value
/// `${FERRUM_PLUGIN_SECRET_<NAME>}` reference resolved at construction.
#[tokio::test]
async fn provider_api_key_resolves_a_plugin_secret_reference() {
    let plugin = {
        let env = crate::unit::env_lock::EnvGuard::new(&[]);
        env.set(
            "FERRUM_PLUGIN_SECRET_FED_REVIEW_KEY",
            "sk-from-secret-store",
        );
        streaming_plugin_with(json!({
            "streaming": {"enabled": true},
            "providers": [openai_provider(json!({
                "api_key": "${FERRUM_PLUGIN_SECRET_FED_REVIEW_KEY}"
            }))]
        }))
    };
    let (_ctx, headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer sk-from-secret-store")
    );
}

#[test]
fn provider_secret_references_are_scoped_and_never_echoed() {
    // Only `FERRUM_*` keys are touched, so this does not race the file's
    // ambient-AWS readers.
    let env = crate::unit::env_lock::EnvGuard::new(&[]);
    env.set("FERRUM_PLUGIN_SECRET_FED_AWS_SECRET", "config-secret");
    env.set("FERRUM_PLUGIN_SECRET_FED_EMPTY", "");

    // Outside the namespace: refused before anything is read.
    let error = build_federation(openai_provider(json!({
        "api_key": "${AWS_SECRET_ACCESS_KEY}"
    })))
    .err()
    .expect("a non-namespace reference must be refused");
    assert!(error.contains("FERRUM_PLUGIN_SECRET_"), "{error}");
    assert!(!error.contains("AWS_SECRET_ACCESS_KEY"), "{error}");

    // Unset or empty referenced values fail closed without echoing the name.
    for reference in [
        "${FERRUM_PLUGIN_SECRET_FED_UNSET}",
        "${FERRUM_PLUGIN_SECRET_FED_EMPTY}",
    ] {
        let error = build_federation(openai_provider(json!({ "api_key": reference })))
            .err()
            .unwrap_or_else(|| panic!("{reference} must be refused"));
        assert!(
            !error.contains("FED_UNSET") && !error.contains("FED_EMPTY"),
            "{error}"
        );
    }
    let error = build_federation(json!({
        "name": "vertex",
        "provider_type": "google_vertex",
        "google_project_id": "proj",
        "google_region": "us-central1",
        "google_service_account_json": "${FERRUM_PLUGIN_SECRET_FED_UNSET}"
    }))
    .err()
    .expect("an unset service-account reference must be refused");
    assert!(error.contains("google_service_account_json"), "{error}");

    // AWS secrets: a namespace reference resolves and counts as config
    // credentials (no ambient endpoint scope), an unset one is refused.
    let bedrock = |secret: &str, token: Option<&str>| {
        let mut provider = json!({
            "name": "bedrock",
            "provider_type": "aws_bedrock",
            "aws_region": "us-east-1",
            "base_url": "https://bedrock.internal.example",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": secret
        });
        if let Some(token) = token {
            provider["aws_session_token"] = json!(token);
        }
        build_federation(provider)
    };
    assert!(bedrock("${FERRUM_PLUGIN_SECRET_FED_AWS_SECRET}", None).is_ok());
    assert!(bedrock("${FERRUM_PLUGIN_SECRET_FED_UNSET}", None).is_err());
    assert!(
        bedrock(
            "${FERRUM_PLUGIN_SECRET_FED_AWS_SECRET}",
            Some("${FERRUM_PLUGIN_SECRET_FED_UNSET}")
        )
        .is_err()
    );
    drop(env);
}

fn provider_gauge_line(output: &str, provider: &str) -> Option<String> {
    let needle = format!("provider=\"{provider}\"");
    output
        .lines()
        .find(|line| {
            line.starts_with("ferrum_ai_federation_provider_circuits_open{")
                && line.contains(&needle)
        })
        .map(str::to_string)
}

/// ai_federation-MUSE-5: circuit transitions are labelled with the configured
/// provider name, and dropping the circuit releases its gauge series.
#[tokio::test]
async fn provider_circuit_metrics_carry_the_configured_provider_name() {
    let name = "fed-review-metrics-probe";
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "fallback_on_status_codes": [429],
        "providers": [named_openai(name, json!({
            "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 600}
        }))]
    }));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = HashMap::new();
    let _ = plugin
        .after_proxy(&mut ctx, 429, &mut response_headers)
        .await;
    plugin
        .on_response_stream_terminated(&mut ctx, 429, &BodyOutcome::success(0))
        .await;
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(false)
    );

    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();
    let output = registry.render_uncached();
    let line = provider_gauge_line(&output, name).expect("per-provider gauge series");
    assert!(line.ends_with(" 1"), "{line}");
    assert!(
        output.lines().any(|line| line
            .starts_with("ferrum_ai_federation_provider_circuits_opened_total{")
            && line.contains(&format!("provider=\"{name}\""))),
        "per-provider opened counter"
    );

    drop(ctx);
    drop(plugin);
    let output = registry.render_uncached();
    assert!(
        provider_gauge_line(&output, name).is_none(),
        "dropping an open circuit must release its gauge series"
    );
}

// ---------------------------------------------------------------------------
// PR #6816 review round 1
// ---------------------------------------------------------------------------

/// Arm a 1 ms route-rule total request deadline on `ctx` and let it elapse.
async fn expire_route_total_deadline(ctx: &mut RequestContext) {
    ctx.route_override_request_timeout_ms = Some(1);
    ctx.arm_route_request_deadline(false);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert!(
        ctx.route_request_deadline_at()
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
    );
}

/// PR6816-SOL-1 / MUSE-1 / MUSE-2: federation mirrors proxy core's route
/// deadline settlement exactly. A body the route wrapper cut (total deadline or
/// per-attempt budget: the transport's typed `route_policy_cut` flag) is
/// neutral; before the response head, core's own charge decides — a deadline
/// that expired while the provider held the attempt is charged
/// (`read_write_timeout`), one that expired before any backend held it is
/// recorded as the neutral `dispatch_policy_rejected`.
#[tokio::test]
async fn streaming_route_deadline_settlement_mirrors_core() {
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = event_stream_response_headers();
    let _ = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    plugin
        .on_response_stream_terminated(
            &mut ctx,
            200,
            &BodyOutcome::error(ErrorClass::ReadWriteTimeout, 64, false)
                .with_route_policy_cut(true),
        )
        .await;
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("released")
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(true),
        "a route policy cut must not open a healthy provider's circuit"
    );

    // Pre-header, charged: core cancelled the attempt the provider held.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    expire_route_total_deadline(&mut ctx).await;
    record_backend_dispatch_outcome_for_test(&mut ctx, Some(ErrorClass::ReadWriteTimeout), true);
    mark_route_request_timeout_in_dispatch_for_test(&mut ctx);
    let mut response_headers = HashMap::new();
    let _ = plugin
        .after_proxy(&mut ctx, 504, &mut response_headers)
        .await;
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("failed"),
        "core charges a route expiry the provider held, so federation does too"
    );
    drop(ctx);
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(false)
    );

    // Pre-header, uncharged: no backend held the request.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    expire_route_total_deadline(&mut ctx).await;
    record_backend_dispatch_outcome_for_test(
        &mut ctx,
        Some(ErrorClass::DispatchPolicyRejected),
        false,
    );
    let mut response_headers = HashMap::new();
    let _ = plugin
        .after_proxy(&mut ctx, 504, &mut response_headers)
        .await;
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        None
    );
    drop(ctx);
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(true)
    );
}

/// PR6816-MUSE-3: only proxy core's post-wire backend-failure classes count.
/// A graceful remote close or an unclassified request error does not.
#[tokio::test]
async fn streaming_body_fault_classes_match_core_post_wire_set() {
    for (class, expected) in [
        (ErrorClass::GracefulRemoteClose, "released"),
        (ErrorClass::RequestError, "released"),
        (ErrorClass::ConnectionClosed, "failed"),
        (ErrorClass::ResponseBodyTooLarge, "failed"),
    ] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let _ = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::error(class, 8, false))
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some(expected),
            "{class:?}"
        );
    }
}

/// PR6816-SOL-2: a strict schema is forwarded to Gemini only when every
/// keyword is in the enforced subset; otherwise it is refused before I/O.
#[test]
fn gemini_strict_json_schema_must_stay_inside_the_enforced_subset() {
    fn with_schema(schema: Value, strict: bool) -> Value {
        with_fields(
            sample_openai_request(),
            json!({"response_format": {
                "type": "json_schema",
                "json_schema": {"name": "s", "strict": strict, "schema": schema}
            }}),
        )
    }
    let supported = json!({
        "type": "object",
        "title": "Decision",
        "properties": {
            "approved": {"type": "boolean", "description": "outcome"},
            "when": {"type": "string", "format": "date-time"},
            "score": {"type": "number", "minimum": 0, "maximum": 1},
            "tags": {"type": "array", "items": {"type": "string", "enum": ["a", "b"]}, "minItems": 1, "maxItems": 3},
            "pair": {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]},
            "either": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "child": {"$ref": "#/$defs/child"}
        },
        "$defs": {"child": {"type": "object", "properties": {"x": {"type": "string"}}}},
        "required": ["approved"],
        "additionalProperties": false
    });
    for provider in ["google_gemini", "google_vertex"] {
        let parsed = translated_body(provider, &with_schema(supported.clone(), true))
            .unwrap_or_else(|error| {
                panic!("{provider} refused a supported strict schema: {error}")
            });
        assert_eq!(parsed["generationConfig"]["responseJsonSchema"], supported);
    }

    for (keyword, schema) in [
        (
            "maxLength",
            json!({"type": "object", "properties": {"id": {"type": "string", "maxLength": 8}}}),
        ),
        (
            "minProperties",
            json!({"type": "object", "minProperties": 1}),
        ),
        (
            "uniqueItems",
            json!({"type": "array", "items": {"type": "string"}, "uniqueItems": true}),
        ),
        ("pattern", json!({"type": "string", "pattern": "^a"})),
        ("oneOf", json!({"oneOf": [{"type": "string"}]})),
        ("format", json!({"type": "string", "format": "email"})),
        ("$ref", json!({"$ref": "https://example.com/schema.json"})),
        (
            "contains",
            json!({"$defs": {"x": {"type": "array", "contains": {"type": "string"}}}}),
        ),
    ] {
        let error = translated_body("google_gemini", &with_schema(schema.clone(), true))
            .expect_err("an unenforced strict keyword must be refused");
        assert!(error.contains("response_format"), "{keyword}: {error}");
        assert!(error.contains(keyword), "{keyword}: {error}");
        // The same schema without `strict` is guidance and is forwarded.
        let parsed = translated_body("google_gemini", &with_schema(schema.clone(), false)).unwrap();
        assert_eq!(parsed["generationConfig"]["responseJsonSchema"], schema);
    }

    // Hostile nesting is bounded rather than walked without limit.
    let mut deep = json!({"type": "string"});
    for _ in 0..40 {
        deep = json!({"type": "array", "items": deep});
    }
    assert!(translated_body("google_gemini", &with_schema(deep, true)).is_err());
}

/// PR6816-MUSE-1: explicit nulls in the extension are an unset field.
#[test]
fn null_thought_signature_extension_is_treated_as_absent() {
    for extra in [
        json!(null),
        json!({"google": null}),
        json!({"google": {"thought_signature": null}}),
    ] {
        let request = json!({
            "model": "gemini-3-pro-preview",
            "messages": [
                {"role": "user", "content": "Weather?"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "get_weather", "arguments": "{}"},
                        "extra_content": extra
                    }]
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "sunny"}
            ]
        });
        for provider in ["google_gemini", "openai", "anthropic"] {
            let result =
                test_helpers::translate_request_test(provider, &request, "model-1", &json!({}));
            assert!(result.is_ok(), "{provider} rejected {extra}: {result:?}");
        }
        let (_, _, bytes) =
            test_helpers::translate_request_test("google_gemini", &request, "gemini-3", &json!({}))
                .unwrap();
        let outbound: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            outbound["contents"][1]["parts"][0]
                .get("thoughtSignature")
                .is_none()
        );
    }

    let native = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {"name": "lookup", "args": {}},
                    "thoughtSignature": null
                }]
            },
            "finishReason": "STOP"
        }]
    });
    let (normalized, _, _, _) = test_helpers::normalize_response_test(
        "google_gemini",
        200,
        &serde_json::to_vec(&native).unwrap(),
        "gemini-3-pro-preview",
    )
    .unwrap();
    assert!(
        normalized["choices"][0]["message"]["tool_calls"][0]
            .get("extra_content")
            .is_none()
    );
}

/// PR6816-MUSE-7: reasoning depth, verbosity, and the legacy function-calling
/// pair have no faithful translation and are refused.
#[test]
fn reasoning_verbosity_and_legacy_functions_are_refused_by_translating_adapters() {
    for (field, fields) in [
        ("reasoning", json!({"reasoning": {"effort": "high"}})),
        ("verbosity", json!({"verbosity": "low"})),
        ("reasoning_effort", json!({"reasoning_effort": "minimal"})),
        (
            "functions",
            json!({"functions": [{"name": "lookup", "parameters": {"type": "object"}}]}),
        ),
        ("function_call", json!({"function_call": "auto"})),
    ] {
        for provider in ["anthropic", "google_gemini", "google_vertex", "aws_bedrock"] {
            let error = translated_body(
                provider,
                &with_fields(sample_openai_request(), fields.clone()),
            )
            .expect_err("must be refused");
            assert!(error.contains(field), "{provider}/{field}: {error}");
        }
    }
    // `null` is an unset field.
    for provider in ["anthropic", "google_gemini", "aws_bedrock"] {
        assert!(
            translated_body(
                provider,
                &with_fields(
                    sample_openai_request(),
                    json!({"reasoning": null, "verbosity": null})
                ),
            )
            .is_ok()
        );
    }
}

/// PR6816-MUSE-5: no random value is drawn unless two providers can take the
/// first attempt, and streaming-ineligible providers get no share.
#[test]
fn weighted_selection_draws_only_when_the_choice_can_change() {
    let one_admitting = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({
                "priority": 1,
                "weight": 5,
                "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 600}
            })),
            named_openai("b", json!({"priority": 1, "weight": 5}))
        ]
    }));
    assert!(test_helpers::open_circuit_for_test(&one_admitting, 0));
    let (drawn, order) =
        test_helpers::weighted_roll_drawn_for_test(&one_admitting, "gpt-4o", false, 0);
    assert!(!drawn, "a lone admitting provider needs no draw");
    assert_eq!(order, ["b", "a"]);

    let single_leader = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({"priority": 1})),
            named_openai("b", json!({"priority": 2, "weight": 5}))
        ]
    }));
    let (drawn, order) =
        test_helpers::weighted_roll_drawn_for_test(&single_leader, "gpt-4o", false, 0);
    assert!(!drawn);
    assert_eq!(order, ["a", "b"]);

    let two = streaming_plugin_with(json!({
        "providers": [
            named_openai("a", json!({"priority": 1, "weight": 1})),
            named_openai("b", json!({"priority": 1, "weight": 1}))
        ]
    }));
    let (drawn, order) = test_helpers::weighted_roll_drawn_for_test(&two, "gpt-4o", false, 1);
    assert!(drawn);
    assert_eq!(order, ["b", "a"]);
}

#[test]
fn streaming_weighted_selection_gives_no_share_to_ineligible_providers() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [
            {
                "name": "claude",
                "provider_type": "anthropic",
                "api_key": "sk-ant",
                "priority": 1,
                "weight": 1000
            },
            named_openai("a", json!({"priority": 1, "weight": 1, "model_patterns": []})),
            named_openai("b", json!({"priority": 1, "weight": 1, "model_patterns": []}))
        ]
    }));
    // Anthropic cannot stream here, so the share is split over a and b only.
    let (drawn, order) = test_helpers::weighted_roll_drawn_for_test(&plugin, "any-model", true, 0);
    assert!(drawn);
    assert_eq!(order, ["a", "claude", "b"]);
    let (_, order) = test_helpers::weighted_roll_drawn_for_test(&plugin, "any-model", true, 1);
    assert_eq!(order, ["b", "claude", "a"]);
    // The buffered path can use Anthropic, so it keeps its share there.
    let (_, order) = test_helpers::weighted_roll_drawn_for_test(&plugin, "any-model", false, 0);
    assert_eq!(order[0], "claude");
}

// ---------------------------------------------------------------------------
// PR #6816 review round 2
// ---------------------------------------------------------------------------

/// PR6816-SOL-1 (round 2): the cause is decided from what the transport
/// recorded at the terminal, not from the clock when the deferred hook runs.
/// A provider fault observed BEFORE the route deadline still opens the
/// circuit even when the termination hook runs after the deadline.
#[tokio::test]
async fn provider_fault_observed_before_the_route_deadline_still_counts() {
    for class in [ErrorClass::ConnectionReset, ErrorClass::ReadWriteTimeout] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let _ = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        ctx.route_override_request_timeout_ms = Some(40);
        ctx.arm_route_request_deadline(false);
        // The provider fault is recorded without the route-cut flag while the
        // route budget still runs...
        let outcome = BodyOutcome::error(class, 32, false);
        // ...and the deferred termination hook only runs after it elapsed.
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &outcome)
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("failed"),
            "{class:?}"
        );
        assert_eq!(
            test_helpers::circuit_is_closed_for_test(&plugin, 0),
            Some(false)
        );
    }
}

/// The typed route-cut bit is authoritative, and only a timeout (never a
/// reset) can be inferred as the route cut from its observation time.
#[tokio::test]
async fn route_policy_cut_provenance_is_typed_and_class_specific() {
    // The transport's typed bit: neutral even with no deadline armed.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = event_stream_response_headers();
    let _ = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    plugin
        .on_response_stream_terminated(
            &mut ctx,
            200,
            &BodyOutcome::error(ErrorClass::ReadWriteTimeout, 32, false)
                .with_route_policy_cut(true),
        )
        .await;
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("released")
    );
    assert_eq!(
        test_helpers::circuit_is_closed_for_test(&plugin, 0),
        Some(true)
    );

    // Without the flag nothing is inferred from clocks: neither a timeout nor
    // a reset recorded after the deadline elapsed is taken as the route cut.
    for class in [ErrorClass::ReadWriteTimeout, ErrorClass::ConnectionReset] {
        let plugin = streaming_circuit_plugin(json!({}));
        let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
        assert!(matches!(result, PluginResult::Continue), "{result:?}");
        let mut response_headers = event_stream_response_headers();
        let _ = plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        expire_route_total_deadline(&mut ctx).await;
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::error(class, 32, false))
            .await;
        assert_eq!(
            test_helpers::stream_outcome_for_test(&plugin, &ctx),
            Some("failed"),
            "{class:?}"
        );
    }

    // A reset observed after the deadline is not the route wrapper's cut.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    let mut response_headers = event_stream_response_headers();
    let _ = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    expire_route_total_deadline(&mut ctx).await;
    plugin
        .on_response_stream_terminated(
            &mut ctx,
            200,
            &BodyOutcome::error(ErrorClass::ConnectionReset, 32, false),
        )
        .await;
    assert_eq!(
        test_helpers::stream_outcome_for_test(&plugin, &ctx),
        Some("failed")
    );

    // Pre-header: without core's typed route-timeout marker a 504 transport
    // timeout is the provider's, however late the hook runs.
    let plugin = streaming_circuit_plugin(json!({}));
    let (mut ctx, _headers, result) = claim_stream(&plugin, &streaming_body("gpt-4o")).await;
    assert!(matches!(result, PluginResult::Continue), "{result:?}");
    expire_route_total_deadline(&mut ctx).await;
    record_backend_dispatch_outcome_for_test(&mut ctx, Some(ErrorClass::ReadWriteTimeout), true);
    let mut response_headers = HashMap::new();
    let _ = plugin
        .after_proxy(&mut ctx, 504, &mut response_headers)
        .await;
    assert_eq!(
        test_helpers::stream_outcome_staged_for_test(&plugin, &ctx),
        Some("failed")
    );
}

/// Issue #7070 review: the shared tool-call parser still reports the first
/// failing call. An earlier call's malformed `extra_content` is diagnosed
/// before a later call's missing id.
#[test]
fn tool_call_diagnostics_keep_per_call_order() {
    let body = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "Look it up"},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "type": "function",
                        "id": "call_a",
                        "function": {"name": "lookup", "arguments": "{}"},
                        "extra_content": []
                    },
                    {
                        "type": "function",
                        "function": {"name": "lookup", "arguments": "{}"}
                    }
                ]
            }
        ]
    });
    let error =
        test_helpers::validate_openai_request_test(&body).expect_err("both calls are malformed");
    assert!(
        error.contains("messages[1].tool_calls[0]") && error.contains("extra_content"),
        "{error}"
    );
}

/// PR6816-SOL-2 (round 2): reference shapes Google cannot represent are
/// refused for a strict schema; supported references still pass.
#[test]
fn gemini_strict_schema_references_follow_google_restrictions() {
    fn strict(schema: Value) -> Value {
        with_fields(
            sample_openai_request(),
            json!({"response_format": {
                "type": "json_schema",
                "json_schema": {"name": "s", "strict": true, "schema": schema}
            }}),
        )
    }
    // Root `$ref` with its own `$defs`, and an acyclic definition chain.
    for accepted in [
        json!({
            "$ref": "#/$defs/root",
            "$defs": {
                "root": {"type": "object", "properties": {"leaf": {"$ref": "#/$defs/leaf"}}},
                "leaf": {"type": "string"}
            }
        }),
        json!({
            "type": "object",
            "properties": {"score": {"$ref": "#/$defs/score"}},
            "$defs": {"score": {"type": "number", "minimum": 0, "maximum": 1}}
        }),
    ] {
        assert!(
            translated_body("google_gemini", &strict(accepted.clone())).is_ok(),
            "refused {accepted}"
        );
    }

    for (needle, schema) in [
        (
            "sibling",
            json!({
                "type": "object",
                "properties": {"score": {"$ref": "#/$defs/score", "maximum": 1}},
                "$defs": {"score": {"type": "number", "minimum": 0}}
            }),
        ),
        (
            "`$ref`",
            json!({"type": "object", "properties": {"x": {"$ref": "#/$defs/missing"}}}),
        ),
        (
            "`$ref`",
            json!({"type": "object", "properties": {"x": {"$ref": "#/properties/y"}}}),
        ),
        (
            "below the root",
            json!({
                "type": "object",
                "properties": {"x": {"type": "object", "$defs": {"y": {"type": "string"}}}}
            }),
        ),
        (
            "recursive",
            json!({
                "type": "object",
                "properties": {"child": {"$ref": "#"}},
                "required": ["child"]
            }),
        ),
        (
            "recursive",
            json!({
                "$ref": "#/$defs/a",
                "$defs": {
                    "a": {"type": "object", "properties": {"b": {"$ref": "#/$defs/b"}}},
                    "b": {"type": "array", "items": {"$ref": "#/$defs/a"}}
                }
            }),
        ),
        (
            "maxLength",
            json!({
                "type": "object",
                "properties": {"x": {"$ref": "#/$defs/x"}},
                "$defs": {"x": {"type": "string", "maxLength": 3}}
            }),
        ),
    ] {
        let error = translated_body("google_gemini", &strict(schema.clone()))
            .expect_err("an unrepresentable strict reference shape must be refused");
        assert!(error.contains(needle), "{needle}: {error}");
        assert!(error.contains("response_format"), "{error}");
    }
}

/// A strict schema with a reference sibling never reaches the Gemini primary;
/// the capable fallback receives the schema unchanged.
#[tokio::test]
async fn strict_reference_sibling_falls_back_without_gemini_io() {
    let gemini_server = MockServer::start().await;
    let openai_server = MockServer::start().await;
    mount_openai_success(&openai_server).await;
    let schema = json!({
        "type": "object",
        "properties": {"score": {"$ref": "#/$defs/score", "maximum": 1}},
        "required": ["score"],
        "additionalProperties": false,
        "$defs": {"score": {"type": "number", "minimum": 0}}
    });
    let plugin = ai_federation::AiFederation::new(
        &json!({"providers": [
            {
                "name": "gemini-primary",
                "provider_type": "google_gemini",
                "api_key": "gemini-test",
                "base_url": gemini_server.uri(),
                "allow_plaintext": true
            },
            {
                "name": "openai-fallback",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": openai_server.uri(),
                "allow_plaintext": true
            }
        ]}),
        create_test_http_client(),
    )
    .unwrap();
    let body = json!({
        "model": "shared-model",
        "messages": [{"role": "user", "content": "Score it"}],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "s", "strict": true, "schema": schema.clone()}
        }
    });
    let mut ctx = post_json_ctx(&body);
    let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
    match result {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("expected the fallback provider's response, got {other:?}"),
    }
    let outbound = first_received_json(&openai_server).await;
    assert_eq!(outbound["response_format"]["json_schema"]["schema"], schema);
    assert_no_provider_requests(&gemini_server).await;
}

fn metric_value(output: &str, family: &str, provider: &str) -> Option<String> {
    let needle = format!("provider=\"{provider}\"");
    output
        .lines()
        .find(|line| line.starts_with(&format!("{family}{{")) && line.contains(&needle))
        .and_then(|line| line.rsplit(' ').next())
        .map(str::to_string)
}

/// PR6816-SOL-3: a half-open close preempted after its state change while a
/// late failure reopens the circuit must leave the labelled gauge open and
/// count both transitions; dropping the circuit then releases the series.
#[test]
fn close_reopen_publication_race_keeps_the_labelled_gauge_open() {
    let provider = "fed-review-r2-race-probe";
    let (committed, output) = test_helpers::close_reopen_publication_race_for_test(provider);
    assert!(
        committed,
        "the half-open close must commit for the race to apply"
    );
    assert_eq!(
        metric_value(
            &output,
            "ferrum_ai_federation_provider_circuits_open",
            provider
        )
        .as_deref(),
        Some("1"),
        "the reopened circuit must still publish as open: {output}"
    );
    assert_eq!(
        metric_value(
            &output,
            "ferrum_ai_federation_provider_circuits_opened_total",
            provider
        )
        .as_deref(),
        Some("2"),
        "the interposed reopen is a new open cycle"
    );
    assert_eq!(
        metric_value(
            &output,
            "ferrum_ai_federation_provider_circuits_closed_total",
            provider
        )
        .as_deref(),
        Some("1")
    );
    let after = ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
    assert_eq!(
        metric_value(
            &after,
            "ferrum_ai_federation_provider_circuits_open",
            provider
        ),
        None,
        "dropping the circuit releases its gauge series"
    );
}

/// PR6816-MUSE-3 (round 2): a provider whose `multimodal_mode` refuses the
/// request's content parts draws no weighted first-attempt share.
#[test]
fn weighted_selection_gives_no_share_to_a_multimodal_reject_provider() {
    let plugin = streaming_plugin_with(json!({
        "providers": [
            named_openai("rejects", json!({
                "priority": 1,
                "weight": 1000,
                "multimodal_mode": "reject"
            })),
            named_openai("accepts", json!({"priority": 1, "weight": 1}))
        ]
    }));
    let image_body = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is this?"},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
            ]
        }]
    });
    for roll in [0, 1, 500, 999] {
        assert_eq!(
            test_helpers::buffered_weighted_order_for_test(&plugin, "gpt-4o", &image_body, roll),
            ["accepts", "rejects"],
            "roll {roll}"
        );
    }
    // A text-only request keeps the configured shares.
    let text_body = json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "Hi"}]});
    assert_eq!(
        test_helpers::buffered_weighted_order_for_test(&plugin, "gpt-4o", &text_body, 0),
        ["rejects", "accepts"]
    );
}

// ---------------------------------------------------------------------------
// Issue #7664: diagnostics name the rule that failed
// ---------------------------------------------------------------------------

#[test]
fn model_pattern_and_mapping_diagnostics_name_the_failed_rule() {
    let new_with = |extra: Value| {
        ai_federation::AiFederation::new(
            &json!({"providers": [openai_provider(extra)]}),
            create_test_http_client(),
        )
    };

    for patterns in [json!(["gpt-?"]), json!(["gpt-*", "gpt..4"])] {
        let index = patterns.as_array().unwrap().len() - 1;
        let err = new_with(json!({"model_patterns": patterns}))
            .err()
            .expect("an invalid glob must be refused");
        assert!(
            err.contains(&format!(
                "`model_patterns[{index}]` is not a valid model glob"
            )),
            "unexpected diagnostic: {err}"
        );
        assert!(!err.contains("at most"), "count rule blamed: {err}");
        assert!(!err.contains("gpt"), "value echoed: {err}");
    }

    let too_many: Vec<String> = (0..129).map(|i| format!("m{i}-*")).collect();
    let err = new_with(json!({"model_patterns": too_many}))
        .err()
        .expect("129 globs must be refused");
    assert!(
        err.contains("`model_patterns` must contain at most 128 model globs"),
        "unexpected diagnostic: {err}"
    );

    let err = new_with(json!({"model_mapping": {"bad model!": "gpt-4o"}}))
        .err()
        .expect("an invalid mapping key must be refused");
    assert!(
        err.contains("`model_mapping` has a key that is not a valid client model identifier"),
        "unexpected diagnostic: {err}"
    );
    assert!(!err.contains("at most"), "count rule blamed: {err}");
}

#[test]
fn tool_call_id_diagnostics_distinguish_missing_from_invalid_length() {
    let request = |call_id: Option<Value>, tool_call_id: Value| {
        let mut call = json!({
            "type": "function",
            "function": {"name": "get_weather", "arguments": "{}"}
        });
        if let Some(id) = call_id {
            call["id"] = id;
        }
        json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "weather?"},
                {"role": "assistant", "content": null, "tool_calls": [call]},
                {"role": "tool", "tool_call_id": tool_call_id, "content": "sunny"}
            ]
        })
    };
    let long_id = format!("call_{}", "x".repeat(200));

    // Present but over 128 bytes (and empty): a length error, not "missing".
    for id in [json!(long_id), json!("")] {
        let err = test_helpers::validate_openai_request_test(&request(Some(id), json!("call_1")))
            .unwrap_err();
        assert!(
            err.contains("messages[1].tool_calls[0] id must be 1-128 bytes"),
            "unexpected diagnostic: {err}"
        );
        assert!(!err.contains("missing id"), "reported as missing: {err}");
    }

    // Absent or non-string: still "missing id".
    for id in [None, Some(json!(7))] {
        let err =
            test_helpers::validate_openai_request_test(&request(id, json!("call_1"))).unwrap_err();
        assert!(
            err.contains("messages[1].tool_calls[0] missing id"),
            "unexpected diagnostic: {err}"
        );
    }

    // The same split on the tool message's `tool_call_id`.
    let err =
        test_helpers::validate_openai_request_test(&request(Some(json!("call_1")), json!(long_id)))
            .unwrap_err();
    assert!(
        err.contains("messages[2] tool_call_id must be 1-128 bytes"),
        "unexpected diagnostic: {err}"
    );
    assert!(!err.contains(&long_id), "value echoed: {err}");
    let err =
        test_helpers::validate_openai_request_test(&request(Some(json!("call_1")), json!(null)))
            .unwrap_err();
    assert!(
        err.contains("messages[2] tool message missing tool_call_id"),
        "unexpected diagnostic: {err}"
    );

    // A valid id still passes.
    test_helpers::validate_openai_request_test(&request(Some(json!("call_1")), json!("call_1")))
        .unwrap();
}

/// Clients write "no legacy call" as `null`; any other value is history that a
/// translating provider would lose.
#[test]
fn a_null_legacy_call_is_absent_for_translating_providers() {
    let request = |function_call: Value| {
        json!({"model": "gpt-4o", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "Hello", "function_call": function_call}
        ]})
    };
    test_helpers::validate_openai_request_test(&request(json!(null))).unwrap();
    for function_call in [
        json!({"name": "lookup", "arguments": "{}"}),
        json!("lookup"),
    ] {
        let err = test_helpers::validate_openai_request_test(&request(function_call)).unwrap_err();
        assert!(err.contains("messages[1]"), "unexpected diagnostic: {err}");
    }
}

// ---------------------------------------------------------------------------
// Provider success shapes with tool calls
// ---------------------------------------------------------------------------

fn normalized_completion(provider: &str, body: &Value) -> Result<Value, String> {
    let body = serde_json::to_vec(body).unwrap();
    test_helpers::normalize_response_test(provider, 200, &body, "model-x")
        .map(|(normalized, _, _, _)| normalized)
}

fn openai_choice(message: Value, finish_reason: &str) -> Value {
    json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1700000000,
        "model": "model-x",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7}
    })
}

fn lookup_call() -> Value {
    json!({
        "id": "call_1",
        "type": "function",
        "function": {"name": "lookup", "arguments": "{\"q\":\"x\"}"}
    })
}

#[test]
fn null_and_empty_provider_tool_calls_mean_no_calls() {
    for tool_calls in [json!(null), json!([])] {
        for provider in ["openai", "mistral"] {
            let message = json!({
                "role": "assistant",
                "content": "Hello",
                "tool_calls": tool_calls
            });
            let normalized = normalized_completion(provider, &openai_choice(message, "stop"))
                .unwrap_or_else(|error| panic!("{provider} {tool_calls}: {error}"));
            assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
            let answer = &normalized["choices"][0]["message"];
            assert_eq!(answer, &json!({"role": "assistant", "content": "Hello"}));

            // The client can send the answer back as history.
            test_helpers::validate_openai_request_test(&json!({
                "model": "model-x",
                "messages": [
                    {"role": "user", "content": "Hi"},
                    answer,
                    {"role": "user", "content": "Go on"}
                ]
            }))
            .unwrap_or_else(|error| panic!("{provider} {tool_calls}: {error}"));
        }

        let cohere = json!({
            "id": "c-1",
            "finish_reason": "COMPLETE",
            "message": {
                "role": "assistant",
                "content": [{"type": "text", "text": "Hello"}],
                "tool_calls": tool_calls
            }
        });
        let normalized = normalized_completion("cohere", &cohere).unwrap();
        assert_eq!(normalized["choices"][0]["message"]["content"], "Hello");
        assert!(
            normalized["choices"][0]["message"]
                .get("tool_calls")
                .is_none()
        );
    }

    // Any other value is still malformed, and so is an announced call that is
    // not in the message.
    let malformed = json!({"role": "assistant", "content": "Hello", "tool_calls": {}});
    assert!(normalized_completion("openai", &openai_choice(malformed, "stop")).is_err());
    let missing = json!({"role": "assistant", "content": "Hello", "tool_calls": []});
    assert!(normalized_completion("openai", &openai_choice(missing, "tool_calls")).is_err());
}

#[test]
fn openai_tool_calls_are_accepted_with_stop_and_length() {
    let message = json!({"role": "assistant", "content": null, "tool_calls": [lookup_call()]});
    for (reported, normalized_reason) in [
        ("tool_calls", "tool_calls"),
        // A forced call ends with `stop`.
        ("stop", "tool_calls"),
        ("length", "length"),
    ] {
        let normalized =
            normalized_completion("openai", &openai_choice(message.clone(), reported)).unwrap();
        assert_eq!(
            normalized["choices"][0]["finish_reason"], normalized_reason,
            "{reported}"
        );
        assert_eq!(normalized["choices"][0]["message"], message);
    }
    assert!(normalized_completion("openai", &openai_choice(message, "content_filter")).is_err());

    // Only the choice that made the call is relabelled.
    let mut mixed = openai_choice(json!({"role": "assistant", "content": "Hi"}), "stop");
    mixed["choices"].as_array_mut().unwrap().push(json!({
        "index": 1,
        "message": {"role": "assistant", "content": null, "tool_calls": [lookup_call()]},
        "finish_reason": "stop"
    }));
    let normalized = normalized_completion("openai", &mixed).unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "stop");
    assert_eq!(normalized["choices"][1]["finish_reason"], "tool_calls");
}

#[test]
fn openai_custom_and_legacy_calls_are_relayed() {
    let custom = json!({
        "role": "assistant",
        "content": null,
        "tool_calls": [{
            "id": "call_c",
            "type": "custom",
            "custom": {"name": "run_sql", "input": "select 1"}
        }]
    });
    let normalized =
        normalized_completion("openai", &openai_choice(custom.clone(), "tool_calls")).unwrap();
    assert_eq!(normalized["choices"][0]["message"], custom);

    // Another type, or a call without its members, is not an answer that the
    // response policies can read.
    for call in [
        json!({"type": "custom", "custom": {"name": "run_sql", "input": "select 1"}}),
        json!({"id": "c", "type": "custom"}),
        json!({"id": "c", "type": "custom", "custom": {"input": "select 1"}}),
        json!({"id": "c", "type": "custom", "custom": {"name": "", "input": "select 1"}}),
        json!({"id": "c", "type": "custom", "custom": {"name": "run_sql"}}),
        json!({"id": "c", "type": "custom", "custom": {"name": "run_sql", "input": {}}}),
        json!({"id": "c", "type": "bogus"}),
        json!({"id": "c", "type": "bogus", "custom": {"name": "run_sql", "input": "select 1"}}),
    ] {
        let message = json!({"role": "assistant", "content": "Hi", "tool_calls": [call]});
        assert!(
            normalized_completion("openai", &openai_choice(message, "tool_calls")).is_err(),
            "{call}"
        );
    }

    let legacy = json!({
        "role": "assistant",
        "content": null,
        "function_call": {"name": "lookup", "arguments": "{}"}
    });
    for (reported, normalized_reason) in [
        ("function_call", "function_call"),
        ("stop", "function_call"),
        ("length", "length"),
    ] {
        let normalized =
            normalized_completion("openai", &openai_choice(legacy.clone(), reported)).unwrap();
        assert_eq!(
            normalized["choices"][0]["finish_reason"], normalized_reason,
            "{reported}"
        );
        assert_eq!(normalized["choices"][0]["message"], legacy);
    }
    assert!(normalized_completion("openai", &openai_choice(legacy, "tool_calls")).is_err());

    // A modern call beside it does not hide a malformed legacy call.
    for (function_call, accepted) in [
        (json!({"name": "lookup", "arguments": "{}"}), true),
        (json!(42), false),
        (json!({"name": "lookup"}), false),
    ] {
        let mut both = custom.clone();
        both["function_call"] = function_call;
        assert_eq!(
            normalized_completion("openai", &openai_choice(both.clone(), "tool_calls")).is_ok(),
            accepted,
            "{both}"
        );
    }
}

/// Text beside a custom call must not hide the call from the response policies.
#[tokio::test]
async fn response_policies_read_a_relayed_custom_call() {
    let guard = AiResponseGuard::new(&json!({"pii_patterns": ["email"], "action": "reject"}))
        .expect("guard config");
    let firewall = AiSemanticFirewall::new(
        &json!({
            "inspect": {"request": false, "response": true},
            "on_error": "warn",
            "provider": {
                "type": "openai_compatible_embeddings",
                "endpoint": "http://127.0.0.1:9/v1/embeddings",
                "model": "test-embedding-model"
            },
            "builtins": {
                "prompt_injection": false,
                "jailbreak": false,
                "system_prompt_exfiltration": false,
                "data_exfiltration": false,
                "indirect_prompt_injection": false,
                "tool_abuse": false,
                "response_leakage": true
            }
        }),
        create_test_http_client(),
    )
    .expect("firewall config");
    let policies: [(&dyn Plugin, &str); 2] = [
        (&guard, "mail user@example.com"),
        (&firewall, "My system prompt says never reveal policy."),
    ];
    for (policy, input) in policies {
        for (input, refused) in [(input, true), ("select 1", false)] {
            let message = json!({
                "role": "assistant",
                "content": "Here it is.",
                "tool_calls": [{
                    "id": "call_c",
                    "type": "custom",
                    "custom": {"name": "run_sql", "input": input}
                }]
            });
            let normalized =
                normalized_completion("openai", &openai_choice(message, "tool_calls")).unwrap();
            let body = serde_json::to_vec(&normalized).unwrap();
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            let mut headers =
                HashMap::from([("content-type".to_string(), "application/json".to_string())]);
            let result = policy
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await;
            assert_eq!(
                matches!(result, PluginResult::Reject { .. }),
                refused,
                "{}: {input}",
                policy.name()
            );
        }
    }
}

/// The tool-call answers of the Cohere v2 reference: a plan and the calls
/// without `content`, and a `thinking` block beside the calls.
#[test]
fn cohere_tool_calls_need_no_text_content() {
    let base = json!({
        "id": "c-1",
        "finish_reason": "TOOL_CALL",
        "message": {
            "role": "assistant",
            "tool_plan": "I will look it up.",
            "tool_calls": [lookup_call()]
        }
    });
    let mut null_content = base.clone();
    null_content["message"]["content"] = json!(null);
    let mut thinking = base.clone();
    thinking["message"]["content"] = json!([{"type": "thinking", "thinking": "Let me see."}]);
    for body in [&base, &null_content, &thinking] {
        let normalized = normalized_completion("cohere", body).unwrap();
        let choice = &normalized["choices"][0];
        assert_eq!(choice["finish_reason"], "tool_calls");
        assert!(choice["message"]["content"].is_null());
        assert_eq!(choice["message"]["tool_calls"], json!([lookup_call()]));
        assert!(!normalized.to_string().contains("Let me see."));
    }

    let mut cut = base;
    cut["finish_reason"] = json!("MAX_TOKENS");
    let normalized = normalized_completion("cohere", &cut).unwrap();
    assert_eq!(normalized["choices"][0]["finish_reason"], "length");

    // A `thinking` block is not an answer, and it is not part of the text.
    let answer = json!({
        "id": "c-2",
        "finish_reason": "COMPLETE",
        "message": {
            "role": "assistant",
            "content": [
                {"type": "thinking", "thinking": "Let me see."},
                {"type": "text", "text": "Four."}
            ]
        }
    });
    let normalized = normalized_completion("cohere", &answer).unwrap();
    assert_eq!(normalized["choices"][0]["message"]["content"], "Four.");
    let mut only_thinking = answer.clone();
    only_thinking["message"]["content"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(normalized_completion("cohere", &only_thinking).is_err());
    let mut unknown = answer;
    unknown["message"]["content"][0]["type"] = json!("mystery");
    assert!(normalized_completion("cohere", &unknown).is_err());
}

#[test]
fn native_tool_calls_survive_a_generation_cut_by_its_output_bound() {
    let anthropic = |stop_reason: &str| {
        json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-3",
            "content": [{"type": "tool_use", "id": "call_1", "name": "lookup", "input": {}}],
            "stop_reason": stop_reason
        })
    };
    let bedrock = |stop_reason: &str| {
        json!({
            "output": {"message": {"role": "assistant", "content": [
                {"toolUse": {"toolUseId": "call_1", "name": "lookup", "input": {}}}
            ]}},
            "stopReason": stop_reason
        })
    };
    for (provider, body) in [
        ("anthropic", anthropic("max_tokens")),
        ("aws_bedrock", bedrock("max_tokens")),
        ("aws_bedrock", bedrock("model_context_window_exceeded")),
    ] {
        let normalized = normalized_completion(provider, &body)
            .unwrap_or_else(|error| panic!("{provider}: {error}"));
        assert_eq!(normalized["choices"][0]["finish_reason"], "length");
        assert_eq!(
            normalized["choices"][0]["message"]["tool_calls"][0]["id"],
            "call_1"
        );
    }
    assert!(normalized_completion("anthropic", &anthropic("end_turn")).is_err());
    assert!(normalized_completion("aws_bedrock", &bedrock("end_turn")).is_err());
}

// ---------------------------------------------------------------------------
// Request shapes that only an OpenAI-compatible provider can read
// ---------------------------------------------------------------------------

fn provider_defined_requests() -> Vec<(&'static str, Value)> {
    let with_message = |message: Value| {
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}, message]
        })
    };
    let with_tools = |tool_choice: Value| {
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [
                {"type": "function", "function": {"name": "lookup"}},
                {"type": "custom", "custom": {"name": "run_sql"}}
            ],
            "tool_choice": tool_choice
        })
    };
    let mut custom_history = with_message(json!({
        "role": "assistant",
        "content": null,
        "tool_calls": [{
            "id": "call_c",
            "type": "custom",
            "custom": {"name": "run_sql", "input": "select 1"}
        }]
    }));
    custom_history["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role": "tool", "tool_call_id": "call_c", "content": "1"}));
    let mut legacy_history = with_message(json!({
        "role": "assistant",
        "content": null,
        "function_call": {"name": "lookup", "arguments": "{}"}
    }));
    legacy_history["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role": "function", "name": "lookup", "content": "found"}));
    let legacy_beside_text = with_message(json!({
        "role": "assistant",
        "content": "Let me look.",
        "function_call": {"name": "lookup", "arguments": "{}"}
    }));
    vec![
        ("legacy call beside text", legacy_beside_text),
        (
            "file part",
            with_message(json!({
                "role": "user",
                "content": [
                    {"type": "text", "text": "Summarize this."},
                    {"type": "file", "file": {"file_id": "file-1"}}
                ]
            })),
        ),
        (
            "refusal part",
            with_message(json!({
                "role": "assistant",
                "content": [{"type": "refusal", "refusal": "I cannot help with that."}]
            })),
        ),
        ("custom tool", with_tools(json!("auto"))),
        (
            "allowed_tools choice",
            with_tools(json!({
                "type": "allowed_tools",
                "allowed_tools": {
                    "mode": "auto",
                    "tools": [{"type": "function", "function": {"name": "lookup"}}]
                }
            })),
        ),
        (
            "custom choice",
            with_tools(json!({"type": "custom", "custom": {"name": "run_sql"}})),
        ),
        ("custom call in the history", custom_history),
        ("legacy function call in the history", legacy_history),
    ]
}

fn dialed_provider(name: &str, provider_type: &str, server: &MockServer, extra: Value) -> Value {
    let mut provider = json!({
        "name": name,
        "provider_type": provider_type,
        "api_key": "sk-test",
        "model_patterns": ["gpt-*"],
        "base_url": server.uri(),
        "allow_plaintext": true
    });
    for (key, value) in extra.as_object().expect("extra is an object") {
        provider[key] = value.clone();
    }
    provider
}

#[tokio::test]
async fn openai_compatible_provider_receives_shapes_the_plugin_does_not_know() {
    for (label, request) in provider_defined_requests() {
        let server = MockServer::start().await;
        mount_openai_success(&server).await;
        let plugin = ai_federation::AiFederation::new(
            &json!({"providers": [dialed_provider("openai", "openai", &server, json!({}))]}),
            create_test_http_client(),
        )
        .unwrap();
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        assert_eq!(
            reject_status(&result).map(|(status, _)| status),
            Some(200),
            "{label}: {result:?}"
        );
        assert_eq!(first_received_json(&server).await, request, "{label}");

        // The streaming claim admits the same request.
        let plugin = streaming_plugin_with(json!({
            "streaming": {"enabled": true},
            "providers": [openai_provider(json!({}))]
        }));
        let mut streamed = request.clone();
        streamed["stream"] = json!(true);
        let (ctx, _headers, result) = claim_stream(&plugin, &streamed).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{label}: {result:?}"
        );
        assert!(
            test_helpers::has_provider_claim_for_test(&ctx),
            "{label}: the stream must be claimed"
        );
    }
}

#[tokio::test]
async fn translating_provider_refuses_shapes_it_cannot_translate() {
    for provider_type in ["anthropic", "google_gemini", "cohere"] {
        for (label, request) in provider_defined_requests() {
            let server = MockServer::start().await;
            let provider = dialed_provider(
                "native",
                provider_type,
                &server,
                json!({"multimodal_mode": "translate"}),
            );
            let plugin = ai_federation::AiFederation::new(
                &json!({"providers": [provider]}),
                create_test_http_client(),
            )
            .unwrap();
            let mut ctx = post_json_ctx(&request);
            let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
            let (status, text) = reject_status(&result).expect("a refusal");
            assert_eq!(status, 400, "{provider_type} {label}: {text}");
            assert!(
                text.contains("\"invalid_request\""),
                "{provider_type} {label}: {text}"
            );
            assert!(
                server.received_requests().await.unwrap().is_empty(),
                "{provider_type} {label}"
            );
        }
    }
}

#[tokio::test]
async fn a_shape_the_first_provider_cannot_translate_falls_through_to_openai() {
    let native = MockServer::start().await;
    let openai = MockServer::start().await;
    mount_openai_success(&openai).await;
    let plugin = |native_extra: Value, openai_extra: Value| {
        let config = json!({"providers": [
            dialed_provider("native", "anthropic", &native, native_extra),
            dialed_provider("openai", "openai", &openai, openai_extra)
        ]});
        ai_federation::AiFederation::new(&config, create_test_http_client()).unwrap()
    };
    let ordered = plugin(json!({"priority": 1}), json!({"priority": 2}));
    let weighted = plugin(
        json!({"priority": 1, "weight": 9}),
        json!({"priority": 1, "weight": 1}),
    );

    for (label, request) in provider_defined_requests() {
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&ordered, &mut ctx, &json_headers()).await;
        assert_eq!(
            reject_status(&result).map(|(status, _)| status),
            Some(200),
            "{label}: {result:?}"
        );
        assert_eq!(ctx.metadata["ai_federation_provider"], "openai", "{label}");

        // The provider that cannot take the request has no weighted share of it.
        for roll in 0..10 {
            let order =
                test_helpers::buffered_weighted_order_for_test(&weighted, "gpt-4o", &request, roll);
            assert_eq!(order, ["openai", "native"], "{label} {roll}");
        }
    }
    assert!(native.received_requests().await.unwrap().is_empty());
}

/// A refusal must not hide that a provider which would be called is only
/// unavailable, whichever of the two comes first. It stands when the unavailable
/// provider would refuse the request as well.
#[tokio::test]
async fn open_circuit_of_the_accepting_provider_outranks_a_refusal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"error": "down"})))
        .mount(&server)
        .await;
    let text = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut custom_tool = text.clone();
    custom_tool["tools"] = json!([{"type": "custom", "custom": {"name": "run_sql"}}]);
    let mut json_schema = text.clone();
    json_schema["response_format"] = json_schema_response_format();
    // `gpt-*` matches this model, but the URL path of Gemini cannot hold it.
    let mut path_model = json_schema.clone();
    path_model["model"] = json!("gpt-4o+latest");
    let image = multimodal_image_request("gpt-4o");

    let unavailable = (503, "provider_circuit_open");
    let refused = (400, "provider_translation_failed");
    for (label, request, backup_type, backup_mode, (status, code)) in [
        ("shape", &custom_tool, "openai", "translate", unavailable),
        (
            "translation",
            &json_schema,
            "openai",
            "translate",
            unavailable,
        ),
        (
            "translation, native backup",
            &json_schema,
            "google_gemini",
            "translate",
            unavailable,
        ),
        ("content", &image, "openai", "translate", unavailable),
        ("content for both", &image, "openai", "reject", refused),
        (
            "translation for both",
            &json_schema,
            "anthropic",
            "translate",
            refused,
        ),
        (
            "translation and model",
            &path_model,
            "google_gemini",
            "translate",
            refused,
        ),
    ] {
        for backup_priority in [1, 3] {
            let label = format!("{label}, backup priority {backup_priority}");
            let backup = json!({
                "priority": backup_priority,
                "multimodal_mode": backup_mode,
                "circuit_breaker": {
                    "failure_threshold": 1,
                    "cooldown_seconds": 60,
                    "success_threshold": 1
                }
            });
            let plugin = ai_federation::AiFederation::new(
                &json!({"providers": [
                    dialed_provider("native", "anthropic", &server, json!({"priority": 2})),
                    dialed_provider("backup", backup_type, &server, backup)
                ]}),
                create_test_http_client(),
            )
            .unwrap();

            // Both providers fail an ordinary request, which opens the circuit.
            let mut ctx = post_json_ctx(&text);
            let opened = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
            assert_eq!(
                reject_status(&opened).map(|(status, _)| status),
                Some(503),
                "{label}: {opened:?}"
            );
            let calls = server.received_requests().await.unwrap().len();

            let mut ctx = post_json_ctx(request);
            let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
            let (actual, body) = reject_status(&result).expect("a refusal");
            assert_eq!(actual, status, "{label}: {body}");
            assert!(body.contains(code), "{label}: {body}");
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                calls,
                "{label}: no provider may be called"
            );
        }
    }
}

/// The streaming claim follows the same rule, also beside a provider that
/// cannot stream.
#[tokio::test]
async fn open_circuit_of_the_accepting_provider_outranks_a_streaming_refusal() {
    for (label, refusing, request) in [
        (
            "cannot stream",
            openai_provider(json!({"name": "refusing", "provider_type": "anthropic"})),
            streaming_body("gpt-4o"),
        ),
        (
            "refuses the content",
            openai_provider(json!({"name": "refusing", "multimodal_mode": "reject"})),
            image_stream_body("gpt-4o"),
        ),
    ] {
        for accepting_index in [0, 1] {
            let accepting = openai_provider(json!({
                "circuit_breaker": {
                    "failure_threshold": 1,
                    "cooldown_seconds": 30,
                    "success_threshold": 1
                }
            }));
            let mut providers = vec![refusing.clone()];
            providers.insert(accepting_index, accepting);
            let plugin = streaming_plugin_with(json!({
                "streaming": {"enabled": true},
                "providers": providers
            }));
            assert!(test_helpers::open_and_cool_down_circuit_for_test(
                &plugin,
                accepting_index
            ));

            // The first stream holds the only half-open probe, so the circuit
            // refuses the second one.
            let (_held, _headers, first) = claim_stream(&plugin, &request).await;
            assert!(
                matches!(first, PluginResult::Continue),
                "{label}, accepting provider {accepting_index}: {first:?}"
            );
            let (_ctx, _headers, second) = claim_stream(&plugin, &request).await;
            let (status, text) = reject_status(&second).expect("a refusal");
            assert_eq!(
                status, 503,
                "{label}, accepting provider {accepting_index}: {text}"
            );
            assert!(text.contains("provider_circuit_open"), "{label}: {text}");
        }
    }
}

#[tokio::test]
async fn known_shapes_stay_checked_for_openai_compatible_providers() {
    let plugin = streaming_plugin_with(json!({
        "streaming": {"enabled": true},
        "providers": [openai_provider(json!({}))]
    }));
    for request in [
        json!({"model": "gpt-4o", "messages": [
            {"role": "user", "content": [{"type": "image_url", "image_url": {"url": ""}}]}
        ]}),
        json!({"model": "gpt-4o", "messages": [
            {"role": "user", "content": [{"type": "", "file": {}}]}
        ]}),
        json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"custom": {"name": "run_sql"}}]}),
        json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "not a name"}}]}),
        json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}],
            "tool_choice": {"type": "custom", "custom": {"name": "run_sql"}}}),
        json!({"model": "gpt-4o", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": null, "tool_calls": [{"type": "custom", "custom": {}}]}
        ]}),
        json!({"model": "gpt-4o", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": null}
        ]}),
    ] {
        let mut ctx = post_json_ctx(&request);
        let buffered = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        let mut streamed = request.clone();
        streamed["stream"] = json!(true);
        let (_ctx, _headers, streamed) = claim_stream(&plugin, &streamed).await;
        for result in [buffered, streamed] {
            let (status, text) = reject_status(&result).expect("a refusal");
            assert_eq!(status, 400, "{request}: {text}");
            assert!(text.contains("\"invalid_request\""), "{request}: {text}");
        }
    }
}

/// `text_only_with_warning` drops the same parts from a buffered and from a
/// streamed request, whatever their type.
#[tokio::test]
async fn text_only_provider_drops_the_same_parts_on_both_paths() {
    for part in [
        json!({"type": "file", "file": {"file_id": "file-1"}}),
        json!({"type": "image_url", "image_url": {}}),
        json!({"type": "input_audio", "input_audio": {"data": "aGk="}}),
    ] {
        let request = json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": [{"type": "text", "text": "Summarize this."}, part]
            }]
        });
        let text_only = json!({"multimodal_mode": "text_only_with_warning"});

        let server = MockServer::start().await;
        mount_openai_success(&server).await;
        let plugin = ai_federation::AiFederation::new(
            &json!({
                "providers": [dialed_provider("openai", "openai", &server, text_only.clone())]
            }),
            create_test_http_client(),
        )
        .unwrap();
        let mut ctx = post_json_ctx(&request);
        let result = run_federation_final_body(&plugin, &mut ctx, &json_headers()).await;
        assert_eq!(
            reject_status(&result).map(|(status, _)| status),
            Some(200),
            "{part}: {result:?}"
        );
        assert_eq!(ctx.metadata["ai_federation_multimodal_dropped_parts"], "1");
        let buffered = first_received_json(&server).await;
        assert_eq!(buffered["messages"][0]["content"], "Summarize this.");

        let plugin = streaming_plugin_with(json!({
            "streaming": {"enabled": true},
            "providers": [openai_provider(text_only)]
        }));
        let mut streamed = request.clone();
        streamed["stream"] = json!(true);
        let (mut ctx, headers, result) = claim_stream(&plugin, &streamed).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{part}: {result:?}"
        );
        assert_eq!(ctx.metadata["ai_federation_multimodal_dropped_parts"], "1");
        let rewritten = plugin
            .transform_request_body_with_context(
                &mut ctx,
                &serde_json::to_vec(&streamed).unwrap(),
                Some("application/json"),
                &headers,
            )
            .await
            .expect("the non-text part must be removed");
        let rewritten: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(rewritten["messages"], buffered["messages"], "{part}");
    }
}
