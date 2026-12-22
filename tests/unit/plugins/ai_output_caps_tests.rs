//! The output-token caps that `ai_request_guard` enforces and `ai_rate_limiter`
//! reserves. Both read `plugins::utils::ai_output_caps`, so each request shape
//! below is one row that every consumer has to pass.

use ferrum_edge::plugins::ai_rate_limiter::AiRateLimiter;
use ferrum_edge::plugins::ai_request_guard::AiRequestGuard;
use ferrum_edge::plugins::utils::ai_output_caps::{
    CapBackend, OUTPUT_CAP_FIELDS, OutputCap, clamp_output_caps, largest_output_cap,
    output_cap_field, replace_no_limit, requested_output_tokens,
};
use ferrum_edge::plugins::{Plugin, PluginHttpClient, PluginResult, RequestContext};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::plugin_utils::{assert_continue, create_test_context};

/// One request per cap field, with the JSON pointer of the cap. The value is a
/// placeholder that [`with_cap`] replaces.
fn capped_requests() -> Vec<(&'static str, Value)> {
    let messages = json!([{"role": "user", "content": "hi"}]);
    let contents = json!([{"role": "user", "parts": [{"text": "hi"}]}]);
    vec![
        (
            "/max_tokens",
            json!({"model": "m", "messages": messages, "max_tokens": 0}),
        ),
        (
            "/max_completion_tokens",
            json!({"model": "m", "messages": messages, "max_completion_tokens": 0}),
        ),
        (
            "/max_output_tokens",
            json!({"model": "m", "input": "hi", "max_output_tokens": 0}),
        ),
        (
            "/max_new_tokens",
            json!({"inputs": "hi", "max_new_tokens": 0}),
        ),
        (
            "/max_tokens_to_sample",
            json!({"model": "m", "prompt": "hi", "max_tokens_to_sample": 0}),
        ),
        ("/max_gen_len", json!({"prompt": "hi", "max_gen_len": 0})),
        (
            "/maxOutputTokens",
            json!({"model": "m", "prompt": "hi", "maxOutputTokens": 0}),
        ),
        ("/maxTokens", json!({"prompt": "hi", "maxTokens": 0})),
        ("/n_predict", json!({"prompt": "hi", "n_predict": 0})),
        (
            "/generationConfig/maxOutputTokens",
            json!({"contents": contents, "generationConfig": {"maxOutputTokens": 0}}),
        ),
        (
            "/generationConfig/max_output_tokens",
            json!({"contents": contents, "generationConfig": {"max_output_tokens": 0}}),
        ),
        (
            "/generation_config/maxOutputTokens",
            json!({"contents": contents, "generation_config": {"maxOutputTokens": 0}}),
        ),
        (
            "/generation_config/max_output_tokens",
            json!({"contents": contents, "generation_config": {"max_output_tokens": 0}}),
        ),
        (
            "/inferenceConfig/maxTokens",
            json!({"messages": messages, "inferenceConfig": {"maxTokens": 0}}),
        ),
        (
            "/inferenceConfig/max_new_tokens",
            json!({"messages": messages, "inferenceConfig": {"max_new_tokens": 0}}),
        ),
        (
            "/inference_config/max_tokens",
            json!({"messages": messages, "inference_config": {"max_tokens": 0}}),
        ),
        (
            "/textGenerationConfig/maxTokenCount",
            json!({"inputText": "hi", "textGenerationConfig": {"maxTokenCount": 0}}),
        ),
        (
            "/parameters/max_new_tokens",
            json!({"inputs": "hi", "parameters": {"max_new_tokens": 0}}),
        ),
        (
            "/parameters/maxOutputTokens",
            json!({"instances": [{"prompt": "hi"}], "parameters": {"maxOutputTokens": 0}}),
        ),
        (
            "/options/num_predict",
            json!({"model": "m", "messages": messages, "options": {"num_predict": 0}}),
        ),
    ]
}

fn with_cap(request: &Value, pointer: &str, cap: Value) -> Value {
    let mut request = request.clone();
    *request.pointer_mut(pointer).expect("the cap is present") = cap;
    request
}

fn guard(config: Value) -> AiRequestGuard {
    AiRequestGuard::new(&config).expect("valid config")
}

fn json_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

fn post(path: &str, body: &Value) -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = path.to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    ctx
}

/// Drive the guard over the whole request pipeline. `Ok` is the document the
/// backend receives, `Err` the refusal's `error` and `details`.
async fn run_guard(
    plugin: &AiRequestGuard,
    path: &str,
    body: &Value,
) -> Result<Value, (String, String)> {
    let refusal = |result: PluginResult| match result {
        PluginResult::Continue => None,
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            let body: Value = serde_json::from_str(&body).expect("a JSON refusal");
            let text = |member: &str| body[member].as_str().unwrap_or_default().to_string();
            Some((text("error"), text("details")))
        }
        other => panic!("unexpected result {other:?}"),
    };
    let mut ctx = post(path, body);
    let mut headers = json_headers();
    if let Some(refused) = refusal(plugin.before_proxy(&mut ctx, &mut headers).await) {
        return Err(refused);
    }
    let original = body.to_string().into_bytes();
    let forwarded = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &original,
            Some("application/json"),
            &headers,
        )
        .await
        .unwrap_or(original);
    let last = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &forwarded)
        .await;
    match refusal(last) {
        Some(refused) => Err(refused),
        None => Ok(serde_json::from_slice(&forwarded).expect("a JSON body")),
    }
}

/// The tokens the limiter reserves for `body` in `count_mode`.
async fn reserved(count_mode: &str, body: &Value) -> u64 {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000_000,
            "window_seconds": 60,
            "count_mode": count_mode,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .expect("valid config");
    let mut ctx = post("/v1/chat/completions", body);
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    ctx.metadata
        .iter()
        .find(|(key, _)| key.starts_with("ai_ratelimit_reserved_tokens"))
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0)
}

/// The table has a row for every listed field, so a new entry cannot be added
/// without the checks below.
#[test]
fn every_listed_cap_field_has_a_request() {
    let mut listed: Vec<String> = OUTPUT_CAP_FIELDS
        .iter()
        .map(|cap| match cap.container() {
            Some(container) => format!("/{container}/{}", cap.field()),
            None => format!("/{}", cap.field()),
        })
        .collect();
    let mut covered: Vec<String> = capped_requests()
        .into_iter()
        .map(|(pointer, _)| pointer.to_string())
        .collect();
    listed.sort();
    covered.sort();
    assert_eq!(covered, listed);
}

#[tokio::test]
async fn the_guard_enforces_every_cap_field() {
    let reject = guard(json!({"max_tokens_limit": 1000}));
    let clamp = guard(json!({"max_tokens_limit": 1000, "enforce_max_tokens": "clamp"}));
    for (pointer, request) in capped_requests() {
        let over = with_cap(&request, pointer, json!(1001));
        let (error, details) = run_guard(&reject, "/", &over)
            .await
            .expect_err("a cap above the limit is refused");
        assert_eq!(error, "max_tokens exceeds limit", "{pointer}");
        assert!(details.contains("1001"), "{pointer}: {details}");

        let within = with_cap(&request, pointer, json!(1000));
        assert_eq!(
            run_guard(&reject, "/", &within).await.as_ref(),
            Ok(&within),
            "{pointer}"
        );
        assert_eq!(
            run_guard(&clamp, "/", &over).await.as_ref(),
            Ok(&within),
            "{pointer}"
        );

        let unreadable = with_cap(&request, pointer, json!("lots"));
        let (error, _) = run_guard(&reject, "/", &unreadable)
            .await
            .expect_err("an unreadable cap is refused");
        assert_eq!(error, "Invalid max_tokens field", "{pointer}");
    }
}

/// A cap sizes the completion reservation, and its number is not prompt text.
#[tokio::test]
async fn the_limiter_reserves_every_cap_field() {
    for (pointer, request) in capped_requests() {
        let small = with_cap(&request, pointer, json!(7));
        let large = with_cap(&request, pointer, json!(700_000));
        assert_eq!(reserved("completion_tokens", &small).await, 7, "{pointer}");
        assert_eq!(
            reserved("completion_tokens", &large).await,
            700_000,
            "{pointer}"
        );
        assert_eq!(
            reserved("prompt_tokens", &small).await,
            reserved("prompt_tokens", &large).await,
            "{pointer}"
        );
    }
}

/// Ollama generates without a limit for zero and for every negative number,
/// llama.cpp for a negative one. A quoted number is the same number.
#[test]
fn a_number_that_means_no_limit_is_not_a_cap() {
    let any = |request: Value| largest_output_cap(&request, CapBackend::Any);
    let ollama = |value: Value| any(json!({"options": {"num_predict": value}}));
    for value in [
        json!(0),
        json!(-1),
        json!(-2),
        json!(-0.5),
        json!("-1"),
        json!(i64::MIN),
    ] {
        assert_eq!(ollama(value.clone()), Ok(OutputCap::NoLimit), "{value}");
    }
    assert_eq!(ollama(json!(1)), Ok(OutputCap::Tokens(1)));
    assert_eq!(ollama(Value::Null), Ok(OutputCap::Unset));
    // Ollama truncates 0.5 to 0, so it is refused rather than read as a cap.
    assert_eq!(ollama(json!(0.5)), Err("options.num_predict"));
    assert_eq!(ollama(json!(true)), Err("options.num_predict"));

    let llama_cpp = |value: Value| any(json!({"n_predict": value}));
    assert_eq!(llama_cpp(json!(-1)), Ok(OutputCap::NoLimit));
    assert_eq!(llama_cpp(json!(0)), Ok(OutputCap::Tokens(0)));

    // Everywhere else a negative number is not a cap the backend applies.
    assert_eq!(any(json!({"max_tokens": -1})), Err("max_tokens"));

    // Ollama's OpenAI-compatible API copies the OpenAI caps into `num_predict`.
    for field in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
        for (value, on_ollama) in [
            (json!(0), Ok(OutputCap::NoLimit)),
            (json!(-1), Ok(OutputCap::NoLimit)),
            (json!("0"), Ok(OutputCap::NoLimit)),
            (json!(1), Ok(OutputCap::Tokens(1))),
            (json!(0.5), Err(field)),
        ] {
            let mut request = json!({});
            request[field] = value;
            assert_eq!(
                largest_output_cap(&request, CapBackend::Ollama),
                on_ollama,
                "{request}"
            );
        }
        let mut zero = json!({});
        zero[field] = json!(0);
        assert_eq!(any(zero), Ok(OutputCap::Tokens(0)), "{field}");
    }

    assert!(OutputCap::NoLimit.exceeds(u64::MAX));
    assert!(!OutputCap::Unset.exceeds(0));
    // The largest field decides, wherever it sits.
    let mixed = json!({"max_tokens": 10, "options": {"num_predict": -1}});
    assert_eq!(any(mixed.clone()), Ok(OutputCap::NoLimit));
    assert_eq!(requested_output_tokens(&mixed), 10);
}

/// A limit of zero is a cap for llama.cpp and "no limit" for Ollama, where it
/// must never be written.
#[test]
fn a_cap_is_only_written_where_the_backend_reads_it_as_one() {
    let mut request = json!({"n_predict": -1, "options": {"num_predict": 500}});
    assert!(clamp_output_caps(&mut request, 0, CapBackend::Any));
    assert_eq!(
        request,
        json!({"n_predict": 0, "options": {"num_predict": 500}})
    );

    let mut request = json!({"n_predict": -1, "options": {"num_predict": 0}});
    assert!(replace_no_limit(&mut request, 64, CapBackend::Any));
    assert_eq!(
        request,
        json!({"n_predict": 64, "options": {"num_predict": 64}})
    );
    assert!(!replace_no_limit(&mut request, 32, CapBackend::Any));
    assert!(!clamp_output_caps(&mut request, 64, CapBackend::Any));

    let num_predict = output_cap_field(Some("options"), "num_predict").expect("listed");
    assert!(!num_predict.can_express(0, CapBackend::Any));
    assert!(num_predict.can_express(1, CapBackend::Any));
    let max_tokens = output_cap_field(None, "max_tokens").expect("listed");
    assert!(max_tokens.can_express(0, CapBackend::Any));
    assert!(!max_tokens.can_express(0, CapBackend::Ollama));
    // The names only count at their own path.
    assert!(output_cap_field(None, "num_predict").is_none());
    assert!(output_cap_field(Some("options"), "max_tokens").is_none());
}

fn chat(options: Value) -> Value {
    json!({
        "model": "llama3",
        "messages": [{"role": "user", "content": "hi"}],
        "options": options
    })
}

#[tokio::test]
async fn no_limit_is_above_every_limit() {
    let reject = guard(json!({"max_tokens_limit": 1000}));
    let clamp = guard(json!({"max_tokens_limit": 1000, "enforce_max_tokens": "clamp"}));
    for value in [json!(0), json!(-1), json!(-2), json!("-1")] {
        let body = chat(json!({"num_predict": value, "num_ctx": 4096}));
        let (error, details) = run_guard(&reject, "/api/chat", &body)
            .await
            .expect_err("no limit is refused");
        assert_eq!(error, "max_tokens exceeds limit");
        assert_eq!(
            details,
            "Requested unlimited tokens, maximum allowed is 1000"
        );
        assert_eq!(
            run_guard(&clamp, "/api/chat", &body).await,
            Ok(chat(json!({"num_predict": 1000, "num_ctx": 4096})))
        );
    }

    // Zero cannot be written as a cap, so clamping to it refuses the request.
    let zero = guard(json!({"max_tokens_limit": 0, "enforce_max_tokens": "clamp"}));
    for value in [json!(0), json!(-1), json!(5)] {
        let body = chat(json!({"num_predict": value}));
        let (error, _) = run_guard(&zero, "/api/chat", &body)
            .await
            .expect_err("a zero limit admits no Ollama cap");
        assert_eq!(error, "max_tokens exceeds limit after request transforms");
    }
}

/// `default_max_tokens` reaches the field Ollama reads. The top-level field
/// stays for an upstream that reads that one; Ollama ignores it.
#[tokio::test]
async fn the_default_cap_lands_in_ollama_options() {
    let plugin = guard(json!({"default_max_tokens": 256}));
    let messages = json!([{"role": "user", "content": "hi"}]);
    let expect = |body: Value, options: Value| {
        let mut expected = body.clone();
        expected["max_tokens"] = json!(256);
        expected["options"] = options;
        (body, expected)
    };
    for (path, (body, expected)) in [
        // Recognized by the `options` object, on any path.
        (
            "/llm",
            expect(
                chat(json!({"temperature": 0.2})),
                json!({"temperature": 0.2, "num_predict": 256}),
            ),
        ),
        (
            "/llm",
            expect(chat(Value::Null), json!({"num_predict": 256})),
        ),
        (
            "/llm",
            expect(
                json!({"model": "llama3", "prompt": "hi", "options": {}}),
                json!({"num_predict": 256}),
            ),
        ),
        // Recognized by the path, without `options`.
        (
            "/api/chat",
            expect(
                json!({"model": "llama3", "messages": messages}),
                json!({"num_predict": 256}),
            ),
        ),
        (
            "/ollama/API/Generate/",
            expect(
                json!({"model": "llama3", "prompt": "hi"}),
                json!({"num_predict": 256}),
            ),
        ),
        // No limit, and `null`, leave the output uncapped.
        (
            "/llm",
            expect(
                chat(json!({"num_predict": -1})),
                json!({"num_predict": 256}),
            ),
        ),
        (
            "/llm",
            expect(
                chat(json!({"num_predict": null})),
                json!({"num_predict": 256}),
            ),
        ),
        // The client's own cap stays.
        (
            "/llm",
            expect(chat(json!({"num_predict": 9})), json!({"num_predict": 9})),
        ),
    ] {
        assert_eq!(
            run_guard(&plugin, path, &body).await,
            Ok(expected),
            "{path} {body}"
        );
    }

    // Bodies of other APIs get no `options`.
    for (path, body) in [
        (
            "/v1/chat/completions",
            json!({"model": "m", "messages": messages}),
        ),
        (
            "/api/chat/completions",
            json!({"model": "m", "messages": messages}),
        ),
        ("/chat", json!({"model": "m", "messages": messages})),
    ] {
        let forwarded = run_guard(&plugin, path, &body).await.expect("admitted");
        assert_eq!(forwarded["max_tokens"], 256, "{path}");
        assert!(forwarded.get("options").is_none(), "{path}");
    }
    let hugging_face = json!({"inputs": "hi", "options": {"use_cache": false}});
    assert_eq!(
        run_guard(&plugin, "/models/m", &hugging_face).await,
        Ok(json!({
            "inputs": "hi",
            "options": {"use_cache": false},
            "parameters": {"max_new_tokens": 256}
        }))
    );
}

/// A body may match the shape of several providers. The backend is only one of
/// them, so the default goes into the field of each.
#[tokio::test]
async fn the_default_cap_lands_in_every_matching_shape() {
    let plugin = guard(json!({"default_max_tokens": 256}));
    let body = json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
        "contents": [],
        "inputs": "",
        "inferenceConfig": {},
        "options": {}
    });
    let forwarded = run_guard(&plugin, "/", &body).await.expect("admitted");
    for pointer in [
        "/max_tokens",
        "/generationConfig/maxOutputTokens",
        "/parameters/max_new_tokens",
        "/inferenceConfig/maxTokens",
        "/options/num_predict",
    ] {
        assert_eq!(
            forwarded.pointer(pointer),
            Some(&json!(256)),
            "{pointer} in {forwarded}"
        );
    }

    // llama.cpp prefers `n_predict` to `max_tokens`.
    let body = json!({"messages": [], "max_tokens": 5, "n_predict": -1});
    assert_eq!(
        run_guard(&plugin, "/v1/chat/completions", &body).await,
        Ok(json!({"messages": [], "max_tokens": 5, "n_predict": 256}))
    );
}

/// A final body that lost the cap, or that a zero default cannot cap, is
/// refused.
#[tokio::test]
async fn an_ollama_request_without_the_required_cap_is_refused() {
    let plugin = guard(json!({"default_max_tokens": 256}));
    let headers = json_headers();
    for changed in [
        json!({"model": "m", "messages": [], "max_tokens": 256}),
        json!({"model": "m", "messages": [], "max_tokens": 256, "options": {"num_predict": 0}}),
        json!({"model": "m", "messages": [], "max_tokens": 256, "options": "none"}),
    ] {
        let mut ctx = post("/api/chat", &chat(json!({})));
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        match plugin
            .on_final_request_body_with_context(&mut ctx, &headers, changed.to_string().as_bytes())
            .await
        {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 400, "{changed}");
                assert!(body.contains("Missing output token cap"), "{body}");
            }
            other => panic!("expected a refusal of {changed}, got {other:?}"),
        }
    }

    let zero = guard(json!({"default_max_tokens": 0}));
    let (error, _) = run_guard(&zero, "/api/chat", &chat(json!({})))
        .await
        .expect_err("a zero default cannot cap Ollama");
    assert_eq!(error, "Missing output token cap after request transforms");
}

/// `supported_schema: ollama` names the backend, so both fields it reads are
/// written, whatever the path and the body look like: `options.num_predict` for
/// its native API and the top-level cap for its OpenAI-compatible one.
#[tokio::test]
async fn the_ollama_dialect_needs_no_marker() {
    let plugin = guard(json!({
        "default_max_tokens": 256,
        "supported_schema": "ollama",
        "strict_schema": true
    }));
    for body in [
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": "m", "prompt": "hi", "generationConfig": {}}),
    ] {
        let mut expected = body.clone();
        expected["options"] = json!({"num_predict": 256});
        expected["max_tokens"] = json!(256);
        assert_eq!(run_guard(&plugin, "/llm", &body).await, Ok(expected));
    }
    let (error, _) = run_guard(&plugin, "/llm", &json!({"contents": []}))
        .await
        .expect_err("not an Ollama body");
    assert_eq!(error, "Unsupported AI request schema");

    // Ollama is a provider-native API for the broad family as well.
    let native = guard(json!({"supported_schema": "provider_native", "strict_schema": true}));
    let generate = json!({"model": "m", "prompt": "hi", "options": {"num_ctx": 4096}});
    assert_eq!(
        run_guard(&native, "/llm", &generate).await.as_ref(),
        Ok(&generate)
    );
}

/// Ollama's OpenAI-compatible API reads a zero as "no limit". Every other
/// backend reads it as zero, or refuses it.
#[tokio::test]
async fn a_zero_openai_cap_is_no_limit_only_in_front_of_ollama() {
    let messages = json!([{"role": "user", "content": "hi"}]);
    let request = |cap: i64| json!({"model": "m", "messages": messages, "max_tokens": cap});
    let config = |schema: &str, mode: &str| {
        guard(json!({
            "max_tokens_limit": 1000,
            "enforce_max_tokens": mode,
            "supported_schema": schema
        }))
    };

    // The operator, the path, or the body names Ollama.
    let mut with_options = request(0);
    with_options["options"] = json!({"num_ctx": 4096});
    for (schema, path, body) in [
        ("ollama", "/v1/chat/completions", request(0)),
        ("ollama", "/v1/chat/completions", request(-1)),
        (
            "ollama",
            "/v1/responses",
            json!({"model": "m", "input": "hi", "max_output_tokens": 0}),
        ),
        ("auto", "/api/chat", request(0)),
        ("auto", "/llm", with_options),
    ] {
        let (error, details) = run_guard(&config(schema, "reject"), path, &body)
            .await
            .expect_err("no limit is refused");
        assert_eq!(error, "max_tokens exceeds limit", "{path} {body}");
        assert!(details.contains("unlimited"), "{details}");

        let mut clamped = body.clone();
        for field in ["max_tokens", "max_output_tokens"] {
            if clamped.get(field).is_some() {
                clamped[field] = json!(1000);
            }
        }
        assert_eq!(
            run_guard(&config(schema, "clamp"), path, &body).await,
            Ok(clamped),
            "{path}"
        );
    }

    // Any other backend, the Anthropic API included.
    let anthropic = json!({
        "model": "m",
        "system": "s",
        "messages": messages,
        "max_tokens": 0
    });
    for (path, body) in [
        ("/v1/chat/completions", request(0)),
        ("/v1/messages", anthropic),
    ] {
        for mode in ["reject", "clamp"] {
            assert_eq!(
                run_guard(&config("auto", mode), path, &body).await.as_ref(),
                Ok(&body),
                "{path} {mode}"
            );
        }
    }

    // A default replaces the zero, and a zero default is never written.
    let default = guard(json!({"default_max_tokens": 256, "supported_schema": "ollama"}));
    let mut expected = request(256);
    expected["options"] = json!({"num_predict": 256});
    assert_eq!(
        run_guard(&default, "/v1/chat/completions", &request(0)).await,
        Ok(expected)
    );
    let zero = guard(json!({"default_max_tokens": 0, "supported_schema": "ollama"}));
    let uncapped = json!({"model": "m", "messages": messages});
    let (error, _) = run_guard(&zero, "/v1/chat/completions", &uncapped)
        .await
        .expect_err("a zero default cannot cap Ollama");
    assert_eq!(error, "Missing output token cap after request transforms");
}

/// `max_completion_tokens` caps a chat request. A completions endpoint reads
/// only `max_tokens`, so the default is added there. The value of the other
/// field still counts against the limit.
#[tokio::test]
async fn a_completions_request_is_capped_by_max_tokens() {
    let plugin = guard(json!({"default_max_tokens": 256, "max_tokens_limit": 1000}));
    let messages = json!([{"role": "user", "content": "hi"}]);
    for (path, body, capped) in [
        (
            "/v1/completions",
            json!({"model": "m", "prompt": "hi", "max_completion_tokens": 9}),
            false,
        ),
        (
            "/v1/completions",
            json!({"model": "m", "prompt": "hi", "messages": [], "max_completion_tokens": 9}),
            false,
        ),
        (
            "/v1/completions",
            json!({"model": "m", "prompt": "hi", "max_tokens": 9}),
            true,
        ),
        (
            "/v1/chat/completions",
            json!({"model": "m", "messages": messages, "max_completion_tokens": 9}),
            true,
        ),
        (
            "/v1/chat/completions",
            json!({"model": "m", "messages": messages, "prompt": null, "max_completion_tokens": 9}),
            true,
        ),
    ] {
        let mut expected = body.clone();
        if !capped {
            expected["max_tokens"] = json!(256);
        }
        assert_eq!(
            run_guard(&plugin, path, &body).await,
            Ok(expected),
            "{body}"
        );
    }

    let over = json!({"model": "m", "prompt": "hi", "max_completion_tokens": 1001});
    let (error, _) = run_guard(&plugin, "/v1/completions", &over)
        .await
        .expect_err("a cap above the limit is refused");
    assert_eq!(error, "max_tokens exceeds limit");
}

/// A body with markers of two top-level families does not show which endpoint
/// reads it, so it gets the cap field of each. A body of one family gets one.
#[tokio::test]
async fn a_body_of_two_families_gets_both_top_level_caps() {
    let plugin = guard(json!({"default_max_tokens": 256}));
    let messages = json!([{"role": "user", "content": "hi"}]);
    let caps = |max_tokens: Value, max_output_tokens: Value| (max_tokens, max_output_tokens);
    for (body, (max_tokens, max_output_tokens)) in [
        (
            json!({"messages": messages, "input": "x"}),
            caps(json!(256), json!(256)),
        ),
        (
            json!({"messages": messages, "instructions": "x"}),
            caps(json!(256), json!(256)),
        ),
        (
            json!({"prompt": "hi", "input": "x"}),
            caps(json!(256), json!(256)),
        ),
        (
            json!({"prompt": ["hi"], "previous_response_id": "r"}),
            caps(json!(256), json!(256)),
        ),
        // A cap of the client stays, and stands for its own family only.
        (
            json!({"prompt": "hi", "input": "x", "max_output_tokens": 9}),
            caps(json!(256), json!(9)),
        ),
        (
            json!({"prompt": "hi", "input": "x", "max_tokens": 9}),
            caps(json!(9), json!(256)),
        ),
        (
            json!({"messages": messages, "input": "x", "max_completion_tokens": 9}),
            caps(Value::Null, json!(256)),
        ),
        // One family.
        (json!({"input": "x"}), caps(Value::Null, json!(256))),
        (json!({"messages": messages}), caps(json!(256), Value::Null)),
        (json!({"prompt": "hi"}), caps(json!(256), Value::Null)),
        // The Responses API names a stored prompt with an object.
        (
            json!({"input": "x", "prompt": {"id": "p"}}),
            caps(Value::Null, json!(256)),
        ),
    ] {
        let forwarded = run_guard(&plugin, "/llm", &body).await.expect("admitted");
        assert_eq!(forwarded["max_tokens"], max_tokens, "{body}");
        assert_eq!(forwarded["max_output_tokens"], max_output_tokens, "{body}");
    }

    // The final pass requires both.
    let mut ctx = post("/llm", &json!({"messages": messages, "input": "x"}));
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    let changed = json!({"messages": messages, "input": "x", "max_tokens": 256});
    match plugin
        .on_final_request_body_with_context(
            &mut ctx,
            &json_headers(),
            changed.to_string().as_bytes(),
        )
        .await
    {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("Missing output token cap"), "{body}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The temperature sits beside the cap in every provider container.
#[tokio::test]
async fn the_temperature_range_covers_every_provider_container() {
    let plugin = guard(json!({"temperature_range": [0.0, 1.0]}));
    for (container, prompt) in [
        ("generationConfig", json!({"contents": []})),
        ("generation_config", json!({"contents": []})),
        ("inferenceConfig", json!({"messages": []})),
        ("textGenerationConfig", json!({"inputText": "hi"})),
        ("parameters", json!({"inputs": "hi"})),
        ("options", json!({"messages": []})),
    ] {
        for (temperature, admitted) in [(0.5, true), (1.5, false)] {
            let mut body = prompt.clone();
            body[container] = json!({"temperature": temperature});
            let result = run_guard(&plugin, "/", &body).await;
            match admitted {
                true => assert_eq!(result, Ok(body), "{container}"),
                false => {
                    let (error, _) = result.expect_err("out of range");
                    assert_eq!(error, "Temperature out of range", "{container}");
                }
            }
        }
    }
}

/// The part of a batch reservation that stands for the prompt leaves out the
/// cap of every request in the batch.
#[tokio::test]
async fn a_batch_reserves_the_cap_of_each_request() {
    let request = |cap: u64| json!({"custom_id": "a", "params": {"model": "m", "messages": [], "max_tokens": cap}});
    let batch = json!({"requests": [request(100), request(50)]});
    let total = reserved("total_tokens", &batch).await;
    let prompt = reserved("prompt_tokens", &batch).await;
    assert_eq!(reserved("completion_tokens", &batch).await, 150);
    assert_eq!(total, prompt + 150);

    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1_000_000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .expect("valid config");
    let mut ctx = post("/v1/messages/batches", &batch);
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let recorded = ctx
        .metadata
        .iter()
        .find(|(key, _)| key.starts_with("ai_ratelimit_reserved_prompt_tokens"))
        .and_then(|(_, value)| value.parse::<u64>().ok());
    assert_eq!(recorded, Some(prompt));
}
