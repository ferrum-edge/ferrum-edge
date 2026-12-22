//! Buffered-response inspection next to the `compression` plugin.
//!
//! `compression` commits `Content-Encoding` in `after_proxy`, but the body is
//! encoded only in the transport-encoding stage, after every hook that reads it.
//! A plugin that takes the live header for the coding of the bytes it was handed
//! tries to decode plaintext. These tests drive the real hook chain in priority
//! order, so the header is committed exactly when it is in production.

use ferrum_edge::_test_support::{
    gateway_response_compression_algorithm_for_test, stamp_original_response_metadata_for_test,
};
use ferrum_edge::plugins::ai_rate_limiter::AiRateLimiter;
use ferrum_edge::plugins::ai_token_metrics::AiTokenMetrics;
use ferrum_edge::plugins::ai_tool_governor::AiToolGovernor;
use ferrum_edge::plugins::body_validator::BodyValidator;
use ferrum_edge::plugins::compression::CompressionPlugin;
use ferrum_edge::plugins::{Plugin, PluginHttpClient, PluginResult, RequestContext};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

use super::plugin_utils::{assert_continue, assert_reject, create_test_context};

const CODINGS: [&str; 3] = ["gzip", "br", "zstd"];

fn compression() -> Arc<dyn Plugin> {
    Arc::new(
        CompressionPlugin::new(&json!({
            "min_content_length": 1,
            "algorithms": CODINGS,
        }))
        .unwrap(),
    )
}

fn limiter(on_unmetered_response: &str) -> Arc<dyn Plugin> {
    Arc::new(
        AiRateLimiter::new(
            &json!({
                "token_limit": 100_000,
                "window_seconds": 60,
                "count_mode": "total_tokens",
                "limit_by": "ip",
                "expose_headers": true,
                "on_unmetered_response": on_unmetered_response,
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    )
}

fn token_metrics() -> Arc<dyn Plugin> {
    Arc::new(AiTokenMetrics::new(&json!({})).unwrap())
}

fn governor() -> Arc<dyn Plugin> {
    Arc::new(
        AiToolGovernor::new(
            &json!({
                "default_action": "deny",
                "tools": {"search": {"action": "allow"}},
                "inspect": {"response_tool_calls": true},
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    )
}

fn gzip(plaintext: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(plaintext).unwrap();
    encoder.finish().unwrap()
}

fn chat_completion(message: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42}
    }))
    .unwrap()
}

/// One exchange as far as the buffered-body hooks: request hooks, the backend
/// response snapshot, every `after_proxy`, then every `on_response_body`, each
/// in priority order. Stops at the first refusal.
struct Exchange {
    ctx: RequestContext,
    response_headers: HashMap<String, String>,
    result: PluginResult,
}

async fn exchange(
    mut chain: Vec<Arc<dyn Plugin>>,
    accept_encoding: Option<&str>,
    origin_encoding: Option<&str>,
    body: &[u8],
) -> Exchange {
    chain.sort_by_key(|plugin| plugin.priority());
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.max_response_body_size_bytes = 10 * 1024 * 1024;
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    if let Some(value) = accept_encoding {
        ctx.headers
            .insert("accept-encoding".to_string(), value.to_string());
    }
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}],
            "max_tokens": 5000
        })
        .to_string(),
    );
    let mut request_headers = ctx.headers.clone();
    for plugin in &chain {
        assert_continue(plugin.before_proxy(&mut ctx, &mut request_headers).await);
    }

    let mut response_headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
    ]);
    if let Some(value) = origin_encoding {
        response_headers.insert("content-encoding".to_string(), value.to_string());
    }
    stamp_original_response_metadata_for_test(&mut ctx, 200, &response_headers);

    let mut result = PluginResult::Continue;
    for plugin in &chain {
        assert_continue(
            plugin
                .after_proxy(&mut ctx, 200, &mut response_headers)
                .await,
        );
    }
    for plugin in &chain {
        result = plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, body)
            .await;
        if !matches!(result, PluginResult::Continue) {
            break;
        }
    }
    Exchange {
        ctx,
        response_headers,
        result,
    }
}

/// The precondition of every compressed case: the header names a coding that the
/// body does not have yet.
fn assert_coding_committed(exchange: &Exchange, coding: &str) {
    assert_eq!(
        gateway_response_compression_algorithm_for_test(&exchange.ctx),
        Some(coding)
    );
    assert_eq!(
        exchange
            .response_headers
            .get("content-encoding")
            .map(String::as_str),
        Some(coding)
    );
}

fn assert_continued(exchange: &Exchange) {
    assert!(
        matches!(exchange.result, PluginResult::Continue),
        "expected Continue, got {:?}",
        exchange.result
    );
}

fn charged(exchange: &Exchange) -> Option<&str> {
    exchange
        .response_headers
        .get("x-ai-ratelimit-usage")
        .map(String::as_str)
}

#[tokio::test]
async fn rate_limiter_charges_the_reported_usage_whatever_coding_the_client_accepts() {
    let body = chat_completion(json!({"role": "assistant", "content": "hello"}));
    for policy in ["reject", "charge_estimate", "warn"] {
        let plain = exchange(vec![compression(), limiter(policy)], None, None, &body).await;
        assert_continued(&plain);
        assert_eq!(charged(&plain), Some("42"), "{policy}: no coding accepted");

        for coding in CODINGS {
            let compressed = exchange(
                vec![compression(), limiter(policy)],
                Some(coding),
                None,
                &body,
            )
            .await;
            assert_coding_committed(&compressed, coding);
            assert_continued(&compressed);
            assert_eq!(charged(&compressed), Some("42"), "{policy}: {coding}");
        }
    }
}

#[tokio::test]
async fn rate_limiter_still_applies_its_policy_to_a_compressed_response_without_usage() {
    let body = json!({"id": "chatcmpl-1", "object": "chat.completion", "choices": []})
        .to_string()
        .into_bytes();
    let refused = exchange(
        vec![compression(), limiter("reject")],
        Some("gzip"),
        None,
        &body,
    )
    .await;
    assert_coding_committed(&refused, "gzip");
    assert_reject(refused.result, Some(502));
}

#[tokio::test]
async fn token_metrics_are_recorded_whatever_coding_the_client_accepts() {
    let body = chat_completion(json!({"role": "assistant", "content": "hello"}));
    for coding in CODINGS {
        let exchange = exchange(
            vec![compression(), token_metrics()],
            Some(coding),
            None,
            &body,
        )
        .await;
        assert_coding_committed(&exchange, coding);
        assert_continued(&exchange);
        for (key, expected) in [
            ("ai_prompt_tokens", "30"),
            ("ai_completion_tokens", "12"),
            ("ai_total_tokens", "42"),
        ] {
            assert_eq!(
                exchange.ctx.metadata.get(key).map(String::as_str),
                Some(expected),
                "{coding}: {key}"
            );
        }
        assert!(!exchange.ctx.metadata.contains_key("ai_unmetered_reason"));
    }
}

#[tokio::test]
async fn an_origin_coding_is_still_decoded_next_to_compression() {
    // The backend coded the body itself, so `compression` leaves it alone and
    // the bytes really carry what the header says.
    let plaintext = chat_completion(json!({"role": "assistant", "content": "hello"}));
    let exchange = exchange(
        vec![compression(), token_metrics(), limiter("reject")],
        Some("gzip"),
        Some("gzip"),
        &gzip(&plaintext),
    )
    .await;
    assert_eq!(
        gateway_response_compression_algorithm_for_test(&exchange.ctx),
        None
    );
    assert_continued(&exchange);
    assert_eq!(charged(&exchange), Some("42"));
    assert_eq!(exchange.ctx.metadata["ai_total_tokens"], "42");
}

#[tokio::test]
async fn tool_governor_judges_the_plaintext_it_was_handed() {
    let call = |name: &str| {
        chat_completion(json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {"name": name, "arguments": "{}"}
            }]
        }))
    };
    for coding in CODINGS {
        let allowed = exchange(
            vec![compression(), governor()],
            Some(coding),
            None,
            &call("search"),
        )
        .await;
        assert_coding_committed(&allowed, coding);
        assert_continue(allowed.result);

        let denied = exchange(
            vec![compression(), governor()],
            Some(coding),
            None,
            &call("delete_everything"),
        )
        .await;
        assert_coding_committed(&denied, coding);
        assert_reject(denied.result, None);

        // Not one JSON document and no tool call in it: the same verdict as
        // without a coding, not a failed decode of plaintext.
        let records = b"{\"message\":{\"content\":\"a\"}}\n{\"message\":{\"content\":\"b\"}}\n";
        let plain = exchange(vec![compression(), governor()], None, None, records).await;
        assert_continue(plain.result);
        let compressed =
            exchange(vec![compression(), governor()], Some(coding), None, records).await;
        assert_coding_committed(&compressed, coding);
        assert_continue(compressed.result);
    }
}

#[tokio::test]
async fn log_only_validation_measures_a_response_the_gateway_will_compress() {
    for (body, expected) in [
        (&br#"{"id":1}"#[..], None),
        (&br#"{"other":1}"#[..], Some("would_reject")),
    ] {
        let validator: Arc<dyn Plugin> = Arc::new(
            BodyValidator::new(&json!({
                "response_required_fields": ["id"],
                "enforcement_mode": "log_only"
            }))
            .unwrap(),
        );
        let mut exchange = exchange(
            vec![compression(), validator.clone()],
            Some("gzip"),
            None,
            body,
        )
        .await;
        assert_coding_committed(&exchange, "gzip");
        assert_continued(&exchange);
        assert_continue(
            validator
                .finalize_client_visible_response_body(
                    &mut exchange.ctx,
                    200,
                    &exchange.response_headers,
                    body,
                )
                .await,
        );
        assert_eq!(
            exchange
                .ctx
                .metadata
                .get("body_validator.response_outcome")
                .map(String::as_str),
            expected
        );
    }
}
