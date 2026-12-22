//! Tests for the bounded incremental AI response-usage extractor.
//!
//! Covers GHSA-q2r2-6r7h-f69x (bounded retention instead of full-response
//! buffering) and GHSA-rxj9-f483-g53f (authoritative terminal usage for the
//! provider-native Gemini, Bedrock, and TGI streaming formats), including
//! AWS event-stream CRC integrity before usage is trusted.

use base64::Engine;
use ferrum_edge::_test_support::{
    encode_aws_event_stream_message_for_test, encode_aws_event_stream_prelude_for_test,
};
use ferrum_edge::plugins::utils::ai_providers::AiProvider;
use ferrum_edge::plugins::utils::ai_usage_stream::{
    MAX_EVENT_STREAM_MESSAGE_BYTES, MAX_SSE_EVENT_BYTES, UsageAccumulator, UsageStreamExtractor,
    UsageStreamFormat, extract_collected_usage, is_aws_event_stream_content_type,
};
use serde_json::{Value, json};

// ─── helpers ────────────────────────────────────────────────────────────

fn sse(events: &[&str]) -> Vec<u8> {
    let mut out = String::new();
    for event in events {
        out.push_str("data: ");
        out.push_str(event);
        out.push_str("\n\n");
    }
    out.into_bytes()
}

/// One standards-correct `application/vnd.amazon.eventstream` message.
fn event_stream_message(headers: &[u8], payload: &[u8]) -> Vec<u8> {
    encode_aws_event_stream_message_for_test(headers, payload)
}

/// `InvokeModelWithResponseStream` wraps the model-native chunk as base64.
fn bedrock_invoke_chunk(inner: serde_json::Value) -> Vec<u8> {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&inner).unwrap());
    let payload = serde_json::to_vec(&json!({"bytes": encoded})).unwrap();
    event_stream_message(b"", &payload)
}

fn extract(format: UsageStreamFormat, chunks: &[&[u8]], count_mode: &str) -> Option<u64> {
    let mut extractor = UsageStreamExtractor::new(format, None);
    for chunk in chunks {
        extractor.push(chunk);
    }
    extractor.finish();
    extractor.usage().total_for_mode(count_mode)
}

fn mutate_byte(message: &mut [u8], index: usize) {
    message[index] ^= 0xff;
}

// ─── SSE: existing providers stay identical ─────────────────────────────

#[test]
fn openai_stream_options_usage_is_extracted() {
    let body = sse(&[
        &json!({"object": "chat.completion.chunk", "choices": []}).to_string(),
        &json!({
            "object": "chat.completion.chunk",
            "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
        })
        .to_string(),
        "[DONE]",
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(18)
    );
}

#[test]
fn anthropic_split_counters_merge_across_events() {
    let body = sse(&[
        &json!({"type": "message_start", "message": {"usage": {"input_tokens": 25}}}).to_string(),
        &json!({"type": "content_block_delta"}).to_string(),
        &json!({"type": "message_delta", "usage": {"output_tokens": 40}}).to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(25)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "completion_tokens"),
        Some(40)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(65)
    );
}

#[test]
fn cohere_v2_message_end_usage_is_extracted() {
    let body = sse(&[
        &json!({"type": "content-delta"}).to_string(),
        &json!({
            "type": "message-end",
            "delta": {"usage": {"tokens": {"input_tokens": 23, "output_tokens": 41}}}
        })
        .to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(64)
    );
}

// ─── GHSA-rxj9: Gemini native SSE ───────────────────────────────────────

#[test]
fn gemini_stream_generate_content_usage_metadata_is_authoritative() {
    // `streamGenerateContent` emits a sequence of `GenerateContentResponse`
    // values; the usage counters are cumulative and the last one wins.
    let body = sse(&[
        &json!({
            "candidates": [{"content": {"parts": [{"text": "hel"}]}}],
            "usageMetadata": {
                "promptTokenCount": 12,
                "candidatesTokenCount": 3,
                "totalTokenCount": 15
            }
        })
        .to_string(),
        &json!({
            "candidates": [{"content": {"parts": [{"text": "lo"}]}}],
            "usageMetadata": {
                "promptTokenCount": 12,
                "candidatesTokenCount": 9,
                "totalTokenCount": 21
            }
        })
        .to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(21)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(12)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "completion_tokens"),
        Some(9)
    );
}

#[test]
fn gemini_stream_without_usage_metadata_is_unmetered() {
    let body =
        sse(&[&json!({"candidates": [{"content": {"parts": [{"text": "hello"}]}}]}).to_string()]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "a Gemini stream with no usageMetadata must never be charged as zero"
    );
}

// ─── GHSA-rxj9: TGI native SSE ──────────────────────────────────────────

#[test]
fn tgi_generate_stream_final_details_are_extracted() {
    let body = sse(&[
        &json!({"token": {"id": 1, "text": "he"}, "generated_text": null}).to_string(),
        &json!({
            "token": {"id": 2, "text": "llo"},
            "generated_text": "hello",
            "details": {"finish_reason": "length", "generated_tokens": 42}
        })
        .to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "completion_tokens"),
        Some(42)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(42)
    );
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, Some(AiProvider::Tgi));
    extractor.push(&body);
    extractor.finish();
    assert!(
        !extractor.usage().is_complete_for_mode("total_tokens"),
        "generated_tokens alone is only a lower bound for total_tokens"
    );
}

#[test]
fn tgi_empty_prefill_is_not_a_prompt_count_of_zero() {
    // TGI omits input details unless asked; an empty `prefill` array must not
    // be read as "0 prompt tokens" or a large prompt would be charged nothing.
    let body = sse(&[&json!({"details": {"generated_tokens": 9, "prefill": []}}).to_string()]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        None
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "completion_tokens"),
        Some(9)
    );
}

#[test]
fn tgi_prefill_tokens_supply_the_prompt_count() {
    let body = sse(&[&json!({
        "details": {
            "generated_tokens": 4,
            "prefill": [{"id": 1, "text": "a"}, {"id": 2, "text": "b"}, {"id": 3, "text": "c"}]
        }
    })
    .to_string()]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(3)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(7)
    );
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, Some(AiProvider::Tgi));
    extractor.push(&body);
    extractor.finish();
    assert!(extractor.usage().is_complete_for_mode("total_tokens"));
}

// ─── GHSA-rxj9: Bedrock event-stream framing ────────────────────────────

#[test]
fn is_aws_event_stream_content_type_matches_documented_media_type() {
    assert!(is_aws_event_stream_content_type(
        "application/vnd.amazon.eventstream"
    ));
    assert!(is_aws_event_stream_content_type(
        "Application/VND.Amazon.EventStream; charset=utf-8"
    ));
    assert!(!is_aws_event_stream_content_type("application/json"));
    assert!(!is_aws_event_stream_content_type("text/event-stream"));
}

#[test]
fn bedrock_invoke_model_stream_invocation_metrics_are_extracted() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&bedrock_invoke_chunk(
        json!({"type": "content_block_delta", "delta": {"text": "hi"}}),
    ));
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 31,
            "outputTokenCount": 12,
            "invocationLatency": 900,
            "firstByteLatency": 120
        }
    })));

    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(43)
    );
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "prompt_tokens"
        ),
        Some(31)
    );
}

#[test]
fn bedrock_converse_stream_metadata_usage_is_extracted() {
    let payload = serde_json::to_vec(&json!({
        "usage": {"inputTokens": 5, "outputTokens": 6, "totalTokens": 11}
    }))
    .unwrap();
    let stream = event_stream_message(b"\x00\x00\x00\x00", &payload);
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(11)
    );
}

#[test]
fn event_stream_messages_split_across_chunk_boundaries_are_reassembled() {
    let stream = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 8, "outputTokenCount": 4}
    }));
    // Feed one byte at a time — the worst case for a length-prefixed parser.
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    for byte in &stream {
        extractor.push(std::slice::from_ref(byte));
    }
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(12));
}

#[test]
fn truncated_event_stream_message_reports_no_usage() {
    let stream = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 8, "outputTokenCount": 4}
    }));
    let truncated = &stream[..stream.len() - 3];
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(truncated);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "an incomplete binary frame carries no trustworthy counters"
    );
}

#[test]
fn truncated_event_stream_crc_reports_no_usage() {
    // Drop only the final CRC bytes after a complete body — still incomplete.
    let stream = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 8, "outputTokenCount": 4}
    }));
    let truncated = &stream[..stream.len() - 4];
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(truncated);
    extractor.finish();
    assert!(!extractor.usage().observed());
}

#[test]
fn malformed_event_stream_framing_stops_parsing_without_panicking() {
    // A declared total length below the structural minimum is not event-stream
    // framing at all. There is no resync point in a length-prefixed format, so
    // the parser must stop cleanly and report nothing.
    let mut stream = Vec::new();
    stream.extend_from_slice(&encode_aws_event_stream_prelude_for_test(3, 0));
    stream.extend_from_slice(b"garbage garbage garbage");
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().observed());
    assert_eq!(extractor.retained_bytes(), 0);
}

#[test]
fn corrupt_prelude_crc_rejects_declared_length_before_skip_or_parse() {
    let oversized_total = (MAX_EVENT_STREAM_MESSAGE_BYTES + 4096) as u32;
    let mut prelude = encode_aws_event_stream_prelude_for_test(oversized_total, 0);
    mutate_byte(&mut prelude, 9);
    let mut stream = Vec::new();
    stream.extend_from_slice(&prelude);
    // Hostile remainder that would be skipped if the corrupt length were trusted.
    stream.extend_from_slice(&[0x41; 64]);
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 2, "outputTokenCount": 3}
    })));

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "a corrupt prelude CRC must never trust length or admit later frames"
    );
    assert_eq!(extractor.retained_bytes(), 0);
}

#[test]
fn corrupt_message_crc_stops_without_admitting_usage() {
    let mut stream = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 8, "outputTokenCount": 4}
    }));
    let last = stream.len() - 1;
    mutate_byte(&mut stream, last);

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "a corrupt final message CRC must never admit payload usage"
    );
}

#[test]
fn corrupt_frame_after_valid_usage_preserves_observed_counters() {
    let valid = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 10, "outputTokenCount": 5}
    }));
    let mut corrupt = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 99, "outputTokenCount": 99}
    }));
    let last = corrupt.len() - 1;
    mutate_byte(&mut corrupt, last);

    let mut stream = valid;
    stream.extend_from_slice(&corrupt);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert_eq!(
        extractor.usage().total_for_mode("total_tokens"),
        Some(15),
        "already-observed usage must survive a later corrupt frame"
    );
}

#[test]
fn malformed_lengths_with_valid_prelude_crc_stop_cleanly() {
    // Prelude CRC matches, but headers_length exceeds the structural maximum.
    let mut stream = Vec::new();
    stream.extend_from_slice(&encode_aws_event_stream_prelude_for_test(16, 8));
    stream.extend_from_slice(&[0u8; 8]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().observed());
    assert_eq!(extractor.retained_bytes(), 0);
}

#[test]
fn malformed_lengths_with_invalid_prelude_crc_never_skip_by_length() {
    let mut prelude = encode_aws_event_stream_prelude_for_test(16, 8);
    mutate_byte(&mut prelude, 10);
    let mut stream = Vec::new();
    stream.extend_from_slice(&prelude);
    stream.extend_from_slice(&[0u8; 64]);
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 1, "outputTokenCount": 1}
    })));
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().observed());
}

#[test]
fn oversized_event_stream_message_is_skipped_by_length_not_buffered() {
    let oversized_total = (MAX_EVENT_STREAM_MESSAGE_BYTES + 4096) as u32;
    let mut stream = Vec::new();
    stream.extend_from_slice(&encode_aws_event_stream_prelude_for_test(
        oversized_total,
        0,
    ));
    stream.extend_from_slice(&vec![0x41; MAX_EVENT_STREAM_MESSAGE_BYTES + 4096 - 12]);
    // A well-formed usage message follows the oversized one.
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 2, "outputTokenCount": 3}
    })));

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    for window in stream.chunks(1024) {
        extractor.push(window);
        assert!(
            extractor.retained_bytes() <= MAX_EVENT_STREAM_MESSAGE_BYTES,
            "retention must stay bounded while skipping an oversized message"
        );
    }
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(5));
}

// ─── Bounded retention ──────────────────────────────────────────────────

#[test]
fn never_ending_sse_stream_retains_a_bounded_carry() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    // 8 MiB of a single unterminated `data:` line: the exact shape that made
    // the old full-buffering limiter accumulate the whole response.
    for _ in 0..(8 * 1024) {
        extractor.push(&vec![b'x'; 1024]);
        assert!(
            extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES,
            "retention must never grow with stream length"
        );
    }
    extractor.finish();
    assert!(!extractor.usage().observed());
}

#[test]
fn oversized_sse_line_resynchronizes_and_still_captures_a_later_usage_event() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(b"data: ");
    for _ in 0..((MAX_SSE_EVENT_BYTES / 1024) + 4) {
        extractor.push(&vec![b'y'; 1024]);
        assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
    }
    extractor.push(b"\n\n");
    extractor.push(&sse(&[
        &json!({"usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}})
            .to_string(),
    ]));
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(5));
}

#[test]
fn complete_oversized_sse_line_in_one_chunk_is_not_parsed() {
    let mut body = br#"data: {"usage":{"total_tokens":999},"padding":""#.to_vec();
    body.extend(std::iter::repeat_n(
        b'x',
        MAX_SSE_EVENT_BYTES.saturating_add(1),
    ));
    body.extend_from_slice(b"\"}\n");

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "a complete SSE line above the cap must not reach JSON parsing"
    );
    assert_eq!(extractor.retained_bytes(), 0);
}

#[test]
fn complete_oversized_sse_line_split_at_the_cap_is_not_merged_or_parsed() {
    let mut body = br#"data: {"usage":{"total_tokens":999},"padding":""#.to_vec();
    body.extend(std::iter::repeat_n(
        b'y',
        MAX_SSE_EVENT_BYTES.saturating_add(1),
    ));
    body.extend_from_slice(b"\"}\n");
    let split = MAX_SSE_EVENT_BYTES.saturating_sub(1);

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body[..split]);
    assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
    extractor.push(&body[split..]);
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "a line completed across chunks must still obey the parser cap"
    );
    assert_eq!(extractor.retained_bytes(), 0);
}

/// The first `data` field of an event that also carries an oversized `data`
/// field. A conforming parser joins both into one payload that does not parse.
fn usage_field_then_oversized_field(fill: u8) -> Vec<u8> {
    let mut body =
        br#"data: {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#.to_vec();
    body.extend_from_slice(b"\ndata: ");
    body.extend(std::iter::repeat_n(
        fill,
        MAX_SSE_EVENT_BYTES.saturating_add(1),
    ));
    body.extend_from_slice(b"\n\n");
    body
}

/// An oversized `data` line abandons its whole event. Dropping only that line
/// would dispatch the event's other `data` field as if it were the complete
/// payload and charge it. Before the explicit event state, the complete-line
/// path did exactly that, and `total_tokens == 5` was observed.
#[test]
fn complete_oversized_data_field_abandons_the_whole_event() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&usage_field_then_oversized_field(b'x'));
    extractor.finish();
    assert!(
        !extractor.usage().observed(),
        "the usage field of an event with an oversized data field must not be charged"
    );
    assert_eq!(extractor.retained_bytes(), 0);
}

/// The same rule on the unterminated-tail path: the oversized field arrives in
/// pieces and is resynchronized past. The parser must still recover for the
/// next event.
#[test]
fn streamed_oversized_data_field_abandons_its_event_and_recovers_for_the_next() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor
        .push(br#"data: {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#);
    extractor.push(b"\ndata: ");
    for _ in 0..((MAX_SSE_EVENT_BYTES / 1024) + 4) {
        extractor.push(&vec![b'y'; 1024]);
        assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
    }
    extractor.push(b"\n\n");
    assert!(
        !extractor.usage().observed(),
        "the abandoned event must not dispatch its earlier usage field"
    );
    extractor.push(&sse(&[
        &json!({"usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})
            .to_string(),
    ]));
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(7));
}

/// The field name is judged across the carry boundary: `da` + `ta: ...` is a
/// `data` field even though neither half spells it.
#[test]
fn oversized_data_field_split_inside_its_name_still_abandons_the_event() {
    let body = usage_field_then_oversized_field(b'z');
    let name_split = body
        .windows(b"\ndata: ".len())
        .rposition(|window| window == b"\ndata: ")
        .expect("second data field")
        + b"\nda".len();
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body[..name_split]);
    extractor.push(&body[name_split..]);
    extractor.finish();
    assert!(!extractor.usage().observed());
}

/// Only an oversized `data` field abandons the event. An oversized comment
/// contributes nothing to the payload, so the event's usage is still charged.
#[test]
fn oversized_comment_line_does_not_abandon_the_event() {
    let mut body =
        br#"data: {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#.to_vec();
    body.extend_from_slice(b"\n: ");
    body.extend(std::iter::repeat_n(
        b'c',
        MAX_SSE_EVENT_BYTES.saturating_add(1),
    ));
    body.extend_from_slice(b"\n\n");
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(5));
}

const USAGE_FIVE_FIELD: &[u8] =
    br#"data: {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#;

/// Feed a separate, later usage event and require that it alone is charged.
fn assert_only_the_later_event_is_charged(mut extractor: UsageStreamExtractor, case: &str) {
    assert!(
        !extractor.usage().observed(),
        "{case}: the abandoned event must not dispatch its usage field"
    );
    extractor.push(&sse(&[
        &json!({"usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})
            .to_string(),
    ]));
    extractor.finish();
    assert_eq!(
        extractor.usage().total_for_mode("total_tokens"),
        Some(7),
        "{case}: the parser must recover for the next event"
    );
}

/// Stacked leading BOMs, an oversized first `data` field, then a usage field
/// in the same event, terminated in one body.
fn bom_prefixed_oversized_first_data_event(fill: u8) -> Vec<u8> {
    let mut body = "\u{feff}\u{feff}data: ".as_bytes().to_vec();
    body.extend(std::iter::repeat_n(
        fill,
        MAX_SSE_EVENT_BYTES.saturating_add(1),
    ));
    body.push(b'\n');
    body.extend_from_slice(USAGE_FIVE_FIELD);
    body.extend_from_slice(b"\n\n");
    body
}

/// The stream-start BOM policy strips leading BOMs before field matching, so a
/// BOM-prefixed oversized first line is still a `data` field and abandons its
/// event. This holds on the complete-line path for every split inside the
/// BOMs and the field name. Classifying the raw bytes missed the BOM, dropped
/// only that line, and charged `total_tokens == 5`.
#[test]
fn bom_prefixed_oversized_first_data_field_abandons_its_event_at_every_prefix_split() {
    let body = bom_prefixed_oversized_first_data_event(b'x');
    // 0 = one chunk; 1..=5 inside / between the two BOMs; 6..=11 inside
    // `data:`.
    for split in [0, 1, 2, 3, 4, 5, 6, 8, 10, 11] {
        let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
        extractor.push(&body[..split]);
        extractor.push(&body[split..]);
        assert_eq!(extractor.retained_bytes(), 0, "split {split}");
        assert_only_the_later_event_is_charged(extractor, &format!("complete, split {split}"));
    }
}

/// The same on the unterminated-tail path: the oversized first line is
/// discovered while still unterminated, with the carry boundary inside the
/// BOMs or the field name, or after several chunks.
#[test]
fn streamed_bom_prefixed_oversized_first_data_field_abandons_its_event() {
    let prefix = "\u{feff}\u{feff}data: ".as_bytes();
    for split in [1, 4, 6, 8, prefix.len()] {
        let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
        extractor.push(&prefix[..split]);
        let mut oversized = prefix[split..].to_vec();
        oversized.extend(std::iter::repeat_n(
            b'y',
            MAX_SSE_EVENT_BYTES.saturating_add(1),
        ));
        extractor.push(&oversized);
        assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
        let mut rest = b"\n".to_vec();
        rest.extend_from_slice(USAGE_FIVE_FIELD);
        rest.extend_from_slice(b"\n\n");
        extractor.push(&rest);
        assert_only_the_later_event_is_charged(extractor, &format!("streamed, split {split}"));
    }

    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(prefix);
    for _ in 0..((MAX_SSE_EVENT_BYTES / 1024) + 4) {
        extractor.push(&vec![b'z'; 1024]);
        assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
    }
    let mut rest = b"\n".to_vec();
    rest.extend_from_slice(USAGE_FIVE_FIELD);
    rest.extend_from_slice(b"\n\n");
    extractor.push(&rest);
    assert_only_the_later_event_is_charged(extractor, "streamed, many chunks");
}

/// A discarded oversized first line still consumes the stream start, so the
/// BOM policy does not move on to the second line. A BOM there is part of the
/// field name, so that field is not `data` and is not charged. Keeping the
/// stream-start status past the discarded line stripped it and charged
/// `total_tokens == 5`.
#[test]
fn discarded_oversized_first_line_retires_the_stream_start_bom_policy() {
    for streamed in [false, true] {
        let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
        let mut comment = b": ".to_vec();
        comment.extend(std::iter::repeat_n(
            b'c',
            MAX_SSE_EVENT_BYTES.saturating_add(1),
        ));
        if streamed {
            // Unterminated-tail path: the terminator arrives separately.
            extractor.push(&comment);
            comment.clear();
        }
        comment.extend_from_slice("\n\u{feff}".as_bytes());
        comment.extend_from_slice(USAGE_FIVE_FIELD);
        comment.extend_from_slice(b"\n\n");
        extractor.push(&comment);
        assert_only_the_later_event_is_charged(extractor, &format!("streamed {streamed}"));
    }
}

#[test]
fn sse_events_split_across_chunk_boundaries_are_reassembled() {
    let body = sse(&[
        &json!({"usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 6}}).to_string(),
    ]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    for byte in &body {
        extractor.push(std::slice::from_ref(byte));
    }
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(10));
}

#[test]
fn terminal_event_without_trailing_newline_is_still_applied() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor
        .push(br#"data: {"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#);
    assert!(!extractor.usage().observed(), "not applied before finish");
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(2));
}

// ─── Malformed / hostile content ────────────────────────────────────────

#[test]
fn malformed_sse_frames_never_erase_an_observed_count() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&sse(&[
        &json!({"usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30}})
            .to_string(),
    ]));
    extractor.push(b"data: {not json at all\n\ndata: \n\n:comment\n\nevent: ping\n\n");
    extractor.push(&sse(&[&json!({"usage": {}}).to_string()]));
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(30));
}

#[test]
fn non_data_lines_and_invalid_utf8_are_ignored() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(b"id: 1\nretry: 500\n\xff\xfe\n\n");
    extractor.finish();
    assert!(!extractor.usage().observed());
}

#[test]
fn configured_provider_still_sees_the_native_terminal_signal() {
    // An operator pinning `provider: google` must still be charged for a
    // Bedrock-framed stream's authoritative metrics rather than silently
    // metering nothing — every recognized shape is checked independently.
    let stream = bedrock_invoke_chunk(json!({
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 7, "outputTokenCount": 7}
    }));
    let mut extractor =
        UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, Some(AiProvider::Google));
    extractor.push(&stream);
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(14));
}

#[test]
fn configured_provider_cannot_suppress_an_unambiguous_root_usage_signal() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, Some(AiProvider::Google));
    extractor.push(&sse(&[&json!({
        "object": "chat.completion.chunk",
        "usage": {"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13}
    })
    .to_string()]));
    extractor.finish();
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(13));
}

// ─── SSE line endings ───────────────────────────────────────────────────

/// Like `sse`, but every line, including each dispatching blank line, ends
/// with `eol`.
fn sse_with_eol(events: &[&str], eol: &str) -> Vec<u8> {
    let mut out = String::new();
    for event in events {
        out.push_str("data: ");
        out.push_str(event);
        out.push_str(eol);
        out.push_str(eol);
    }
    out.into_bytes()
}

fn openai_usage_stream(eol: &str) -> Vec<u8> {
    let chunk = json!({"object": "chat.completion.chunk", "choices": []}).to_string();
    let usage = json!({
        "object": "chat.completion.chunk",
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    })
    .to_string();
    sse_with_eol(&[&chunk, &usage, "[DONE]"], eol)
}

#[test]
fn sse_usage_is_extracted_under_every_line_ending_at_every_chunk_split() {
    for eol in ["\r", "\r\n", "\n"] {
        let body = openai_usage_stream(eol);
        assert_eq!(
            extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
            Some(18),
            "{eol:?}"
        );
        for split in 0..=body.len() {
            let (head, tail) = body.split_at(split);
            assert_eq!(
                extract(UsageStreamFormat::Sse, &[head, tail], "total_tokens"),
                Some(18),
                "{eol:?} split at {split}"
            );
        }
        let bytes: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(
            extract(UsageStreamFormat::Sse, &bytes, "total_tokens"),
            Some(18),
            "{eol:?} one byte at a time"
        );
    }
}

#[test]
fn mixed_line_endings_in_one_sse_stream_are_all_split() {
    let start =
        json!({"type": "message_start", "message": {"usage": {"input_tokens": 25}}}).to_string();
    let delta = json!({"type": "message_delta", "usage": {"output_tokens": 40}}).to_string();
    // A lone CR ends the first data line and a CRLF its blank line; an LF ends
    // the second data line and a lone CR its blank line.
    let body = format!(
        "event: message_start\rdata: {start}\r\r\nevent: message_delta\r\ndata: {delta}\n\r"
    );
    let body = body.as_bytes();
    for split in 0..=body.len() {
        let (head, tail) = body.split_at(split);
        assert_eq!(
            extract(UsageStreamFormat::Sse, &[head, tail], "total_tokens"),
            Some(65),
            "split at {split}"
        );
    }
}

#[test]
fn crlf_split_across_chunks_does_not_dispatch_an_event_early() {
    // One usage document legally split across two `data` lines. If the LF that
    // completes the chunk-ending CR were read as a blank line, the event would
    // dispatch after its first half and neither half would parse.
    let first = b"data: {\"usage\": {\"prompt_tokens\": 2,\r" as &[u8];
    let second = b"\ndata: \"completion_tokens\": 3, \"total_tokens\": 5}}\r\n\r\n" as &[u8];
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[first, second], "total_tokens"),
        Some(5)
    );
}

#[test]
fn chunk_final_crlf_does_not_consume_next_chunks_dispatching_lf() {
    // The first chunk ends with a complete CRLF, not the first half of one.
    // Its following LF is therefore a blank line that must dispatch the
    // multiline usage event before the terminal event starts.
    let first = b"data: {\"usage\":\r\ndata: {\"prompt_tokens\":11,\"completion_tokens\":700,\"total_tokens\":711}}\r\n"
        as &[u8];
    let second = b"\ndata: [DONE]\n\n" as &[u8];
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[first, second], "total_tokens"),
        Some(711)
    );
}

#[test]
fn stacked_leading_boms_are_stripped_before_the_first_sse_line() {
    // The usage event is the first event, so a BOM left on its field name
    // would hide it.
    let usage = json!({
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    })
    .to_string();
    for eol in ["\r", "\r\n", "\n"] {
        let mut body = "\u{feff}\u{feff}".as_bytes().to_vec();
        body.extend_from_slice(&sse_with_eol(&[&usage], eol));
        for split in 0..=body.len() {
            let (head, tail) = body.split_at(split);
            assert_eq!(
                extract(UsageStreamFormat::Sse, &[head, tail], "total_tokens"),
                Some(18),
                "{eol:?} split at {split}"
            );
        }
    }
}

// ─── Issue #6623: cache / thinking / tool-use token categories ─────────

#[test]
fn anthropic_stream_prompt_includes_cache_creation_and_read_tokens() {
    let body = sse(&[
        &json!({
            "type": "message_start",
            "message": {"usage": {
                "input_tokens": 25,
                "cache_creation_input_tokens": 100,
                "cache_read_input_tokens": 1000,
                "output_tokens": 1
            }}
        })
        .to_string(),
        &json!({"type": "message_delta", "usage": {"output_tokens": 40}}).to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(1125)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(1165)
    );
}

#[test]
fn anthropic_message_delta_cumulative_input_refreshes_the_prompt() {
    // Newer API revisions restate cumulative input counts on message_delta.
    let body = sse(&[
        &json!({"type": "message_start", "message": {"usage": {"input_tokens": 25}}}).to_string(),
        &json!({
            "type": "message_delta",
            "usage": {
                "input_tokens": 25,
                "cache_read_input_tokens": 500,
                "output_tokens": 40
            }
        })
        .to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(525)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(565)
    );
}

#[test]
fn gemini_stream_counts_thoughts_as_output_and_tool_use_as_input() {
    let with_total = sse(&[&json!({
        "candidates": [{"content": {"parts": [{"text": "ok"}]}}],
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "thoughtsTokenCount": 40,
            "toolUsePromptTokenCount": 3,
            "totalTokenCount": 58
        }
    })
    .to_string()]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&with_total], "prompt_tokens"),
        Some(13)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&with_total], "completion_tokens"),
        Some(45)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&with_total], "total_tokens"),
        Some(58)
    );

    // Without a provider total, the derived total includes both categories.
    let without_total = sse(&[&json!({
        "usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "thoughtsTokenCount": 40
        }
    })
    .to_string()]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&without_total], "total_tokens"),
        Some(55)
    );
}

#[test]
fn bedrock_converse_stream_prompt_includes_cache_tokens() {
    let payload = serde_json::to_vec(&json!({
        "usage": {
            "inputTokens": 5,
            "outputTokens": 6,
            "cacheReadInputTokens": 400,
            "cacheWriteInputTokens": 30,
            "totalTokens": 441
        }
    }))
    .unwrap();
    let stream = event_stream_message(b"\x00\x00\x00\x00", &payload);
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "prompt_tokens"
        ),
        Some(435)
    );
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(441)
    );
}

#[test]
fn buffered_extraction_counts_the_same_categories() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let anthropic = extract_response_usage(
        &json!({"usage": {
            "input_tokens": 12,
            "cache_creation_input_tokens": 8,
            "cache_read_input_tokens": 80,
            "output_tokens": 20
        }}),
        AiProvider::Anthropic,
    );
    assert_eq!(anthropic.prompt_tokens, Some(100));
    assert_eq!(anthropic.completion_tokens, Some(20));
    assert_eq!(anthropic.total_tokens, Some(120));

    let gemini = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "thoughtsTokenCount": 40,
            "toolUsePromptTokenCount": 3,
            "totalTokenCount": 58
        }}),
        AiProvider::Google,
    );
    assert_eq!(gemini.prompt_tokens, Some(13));
    assert_eq!(gemini.completion_tokens, Some(45));
    assert_eq!(gemini.total_tokens, Some(58));

    // A provider total below its own components is raised to their sum.
    let low_total = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "thoughtsTokenCount": 40,
            "totalTokenCount": 15
        }}),
        AiProvider::Google,
    );
    assert_eq!(low_total.total_tokens, Some(55));

    let bedrock = extract_response_usage(
        &json!({"usage": {
            "inputTokens": 5,
            "outputTokens": 6,
            "cacheReadInputTokens": 400,
            "cacheWriteInputTokens": 30,
            "totalTokens": 11
        }}),
        AiProvider::Bedrock,
    );
    assert_eq!(bedrock.prompt_tokens, Some(435));
    assert_eq!(bedrock.total_tokens, Some(441));
}

#[test]
fn anthropic_partial_delta_does_not_erase_earlier_cache_categories() {
    // A delta restating `input_tokens` without the cache counters keeps the
    // cache counters the start reported (categories merge field by field).
    let body = sse(&[
        &json!({
            "type": "message_start",
            "message": {"usage": {"input_tokens": 10, "cache_read_input_tokens": 100}}
        })
        .to_string(),
        &json!({
            "type": "message_delta",
            "usage": {"input_tokens": 20, "output_tokens": 5}
        })
        .to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "prompt_tokens"),
        Some(120)
    );
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&body], "total_tokens"),
        Some(125)
    );
}

#[test]
fn cumulative_merge_preserves_categories_for_buffered_sse_metrics() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    // The `ai_token_metrics` SSE path merges per-event extractions.
    let mut merged = extract_response_usage(
        &json!({"usage": {"input_tokens": 10, "cache_read_input_tokens": 100}}),
        AiProvider::Anthropic,
    );
    merged.merge_cumulative(extract_response_usage(
        &json!({"usage": {"input_tokens": 20, "output_tokens": 5}}),
        AiProvider::Anthropic,
    ));
    assert_eq!(merged.prompt_tokens, Some(120));
    assert_eq!(merged.total_tokens, Some(125));

    // Gemini: a later snapshot that omits the thinking counter keeps it.
    let mut gemini = extract_response_usage(
        &json!({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 2, "thoughtsTokenCount": 40}}),
        AiProvider::Google,
    );
    gemini.merge_cumulative(extract_response_usage(
        &json!({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5}}),
        AiProvider::Google,
    ));
    assert_eq!(gemini.completion_tokens, Some(45));
    assert_eq!(gemini.total_tokens, Some(55));
}

#[test]
fn malformed_counters_are_unmetered_not_partial() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    // Malformed base, valid extra: never publish the extra alone.
    let bad_base = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": "bad",
            "toolUsePromptTokenCount": 3,
            "candidatesTokenCount": 5
        }}),
        AiProvider::Google,
    );
    // The whole usage is unmetered, so the consumer's policy decides.
    assert_eq!(bad_base.prompt_tokens, None);
    assert!(!bad_base.is_complete_for_mode("prompt_tokens"));
    assert_eq!(bad_base.completion_tokens, None);
    assert_eq!(bad_base.total_for_mode("total_tokens"), None);

    // Valid base, malformed extra: the side is unmetered, not the base alone.
    let bad_extra = extract_response_usage(
        &json!({"usage": {
            "input_tokens": 10,
            "cache_read_input_tokens": -1,
            "output_tokens": 5
        }}),
        AiProvider::Anthropic,
    );
    assert_eq!(bad_extra.prompt_tokens, None);
    assert!(!bad_extra.is_complete_for_mode("prompt_tokens"));
    assert!(!bad_extra.is_complete_for_mode("total_tokens"));
    // No surviving side is offered as a partial lower bound: the configured
    // unmetered-response policy applies.
    assert_eq!(bad_extra.total_for_mode("total_tokens"), None);
    assert_eq!(bad_extra.total_for_mode("completion_tokens"), None);

    // `null` is absence (Anthropic types its cache counters as nullable).
    let nullable = extract_response_usage(
        &json!({"usage": {
            "input_tokens": 10,
            "cache_creation_input_tokens": null,
            "cache_read_input_tokens": null,
            "output_tokens": 5
        }}),
        AiProvider::Anthropic,
    );
    assert_eq!(nullable.prompt_tokens, Some(10));
    assert_eq!(nullable.total_tokens, Some(15));
}

#[test]
fn gemini_zero_omitted_candidates_overflow_and_one_sided_total() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    // proto3 omits a zero `candidatesTokenCount`; thoughts are still output.
    let filtered = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "thoughtsTokenCount": 40,
            "totalTokenCount": 50
        }}),
        AiProvider::Google,
    );
    assert_eq!(filtered.completion_tokens, Some(40));
    assert_eq!(filtered.total_tokens, Some(50));

    // An overflowing category sum is unmetered (the documented policy for
    // overflowing usage), so a tiny reported total cannot stand in for it.
    let overflow = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 1,
            "toolUsePromptTokenCount": u64::MAX,
            "candidatesTokenCount": 1,
            "totalTokenCount": 2
        }}),
        AiProvider::Google,
    );
    assert_eq!(overflow.prompt_tokens, None);
    assert_eq!(overflow.total_tokens, None);
    assert!(!overflow.is_complete_for_mode("total_tokens"));

    // A one-sided usage still clamps an explicit low total.
    let one_sided = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "toolUsePromptTokenCount": 1000,
            "totalTokenCount": 1
        }}),
        AiProvider::Google,
    );
    // A provider total below the reported prompt, with the completion side
    // unknown, is an inconsistent partial report: not published as complete.
    assert_eq!(one_sided.prompt_tokens, Some(1010));
    assert_eq!(one_sided.total_tokens, None);
    assert!(!one_sided.is_complete_for_mode("total_tokens"));
}

#[test]
fn anthropic_start_output_placeholder_is_not_a_complete_count() {
    // `message_start` carries an initial `output_tokens` placeholder; a stream
    // interrupted before `message_delta` must stay incomplete for completion
    // and total modes so the reservation is kept.
    let body = sse(&[
        &json!({
            "type": "message_start",
            "message": {"usage": {"input_tokens": 25, "output_tokens": 1}}
        })
        .to_string(),
        &json!({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "partial"}})
            .to_string(),
    ]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    let usage = extractor.usage();
    assert_eq!(usage.total_for_mode("prompt_tokens"), Some(25));
    assert!(usage.is_complete_for_mode("prompt_tokens"));
    assert!(!usage.is_complete_for_mode("completion_tokens"));
    assert!(!usage.is_complete_for_mode("total_tokens"));
}

#[test]
fn valid_then_malformed_update_invalidates_the_stale_count() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let start = json!({
        "type": "message_start",
        "message": {"usage": {"input_tokens": 10, "cache_read_input_tokens": 100}}
    });
    let malformed_delta = json!({
        "type": "message_delta",
        "usage": {"input_tokens": 20, "cache_read_input_tokens": "bad", "output_tokens": 5}
    });
    // Streaming accumulator.
    let body = sse(&[&start.to_string(), &malformed_delta.to_string()]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("prompt_tokens"));
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));

    // A malformed-only event still reaches invalidation.
    let body = sse(&[
        &start.to_string(),
        &json!({"type": "message_delta", "usage": {"cache_read_input_tokens": "bad"}}).to_string(),
    ]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("prompt_tokens"));

    // Cumulative merge (buffered SSE metrics path).
    let mut merged = extract_response_usage(&start["message"], AiProvider::Anthropic);
    assert_eq!(merged.prompt_tokens, Some(110));
    merged.merge_cumulative(extract_response_usage(
        &malformed_delta,
        AiProvider::Anthropic,
    ));
    assert_eq!(merged.prompt_tokens, None);
    assert_eq!(merged.total_tokens, None);
    assert!(!merged.is_complete_for_mode("total_tokens"));
}

#[test]
fn bedrock_invoke_stream_keeps_anthropic_cache_categories_through_terminal_metrics() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "type": "message_start",
        "message": {"usage": {"input_tokens": 10, "cache_read_input_tokens": 1000, "output_tokens": 1}}
    })));
    stream.extend_from_slice(&bedrock_invoke_chunk(
        json!({"type": "message_delta", "usage": {"output_tokens": 5}}),
    ));
    // Terminal metrics restate the uncached input/output and omit the cache
    // counters: the cache categories reported earlier must survive.
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 10, "outputTokenCount": 5}
    })));
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "prompt_tokens"
        ),
        Some(1010)
    );
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(1015)
    );

    // Metrics that carry the cache counters themselves fold them too.
    let terminal_only = bedrock_invoke_chunk(json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 10,
            "outputTokenCount": 5,
            "cacheReadInputTokenCount": 1000,
            "cacheWriteInputTokenCount": 20
        }
    }));
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&terminal_only],
            "prompt_tokens"
        ),
        Some(1030)
    );
}

#[test]
fn bedrock_converse_partial_updates_are_recognized() {
    let usage_message = |usage: serde_json::Value| {
        let payload = serde_json::to_vec(&json!({ "usage": usage })).unwrap();
        event_stream_message(b"\x00\x00\x00\x00", &payload)
    };
    // A later total-only update stays authoritative.
    let mut stream = usage_message(json!({"inputTokens": 5, "outputTokens": 6, "totalTokens": 11}));
    stream.extend_from_slice(&usage_message(json!({"totalTokens": 1000})));
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(1000)
    );
    // A cache-only update extends the prompt.
    let mut stream = usage_message(json!({"inputTokens": 5, "outputTokens": 6}));
    stream.extend_from_slice(&usage_message(json!({"cacheReadInputTokens": 400})));
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "prompt_tokens"
        ),
        Some(405)
    );
    // A malformed-only update invalidates.
    let mut stream = usage_message(json!({"inputTokens": 5, "outputTokens": 6}));
    stream.extend_from_slice(&usage_message(json!({"cacheReadInputTokens": "bad"})));
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("prompt_tokens"));
}

#[test]
fn malformed_total_is_never_rebuilt_from_components() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let valid = json!({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 100}});
    let bad_total = json!({"usageMetadata": {"totalTokenCount": "bad"}});

    // Buffered extraction.
    let usage = extract_response_usage(
        &json!({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": "bad"}}),
        AiProvider::Google,
    );
    assert!(!usage.is_complete_for_mode("total_tokens"));
    assert_eq!(usage.total_for_mode("total_tokens"), None);

    // Streaming accumulation.
    let body = sse(&[&valid.to_string(), &bad_total.to_string()]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), None);

    // Cumulative merge.
    let mut merged = extract_response_usage(&valid, AiProvider::Google);
    assert_eq!(merged.total_tokens, Some(100));
    merged.merge_cumulative(extract_response_usage(&bad_total, AiProvider::Google));
    assert!(!merged.is_complete_for_mode("total_tokens"));
    assert_eq!(merged.total_for_mode("total_tokens"), None);
}

#[test]
fn combined_overflow_clears_a_stale_total() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let mut merged = extract_response_usage(
        &json!({"usage": {"input_tokens": 10, "output_tokens": 5}}),
        AiProvider::Anthropic,
    );
    assert_eq!(merged.total_tokens, Some(15));
    merged.merge_cumulative(extract_response_usage(
        &json!({"usage": {"cache_read_input_tokens": u64::MAX - 10}}),
        AiProvider::Anthropic,
    ));
    assert_eq!(merged.total_tokens, None);
    assert!(!merged.is_complete_for_mode("total_tokens"));

    let body = sse(&[
        &json!({"type": "message_start", "message": {"usage": {"input_tokens": 10}}}).to_string(),
        &json!({"type": "message_delta", "usage": {"output_tokens": 5}}).to_string(),
        &json!({"type": "message_delta", "usage": {"cache_read_input_tokens": u64::MAX - 10}})
            .to_string(),
    ]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), None);
}

#[test]
fn categories_without_their_base_unmeter_instead_of_flooring() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    // Cache reads without the uncached-input base Bedrock always sends cannot
    // be a complete prompt, and the inconsistent provider total (5) cannot
    // stand in for it either: the usage is unmetered, never complete.
    let usage = extract_response_usage(
        &json!({"usage": {"cacheReadInputTokens": 1000, "outputTokens": 5, "totalTokens": 5}}),
        AiProvider::Bedrock,
    );
    assert_eq!(usage.prompt_tokens, None);
    assert_eq!(usage.total_tokens, None);
    assert!(!usage.is_complete_for_mode("total_tokens"));
    assert!(!usage.is_complete_for_mode("prompt_tokens"));

    // Anthropic: cache reads without `input_tokens` likewise unmeter.
    let usage = extract_response_usage(
        &json!({"usage": {"cache_read_input_tokens": 1000, "output_tokens": 5}}),
        AiProvider::Anthropic,
    );
    assert!(!usage.is_complete_for_mode("prompt_tokens"));
    assert!(!usage.is_complete_for_mode("total_tokens"));

    // Streamed: a total-only snapshot followed by a cache-only update.
    let usage_message = |usage: serde_json::Value| {
        let payload = serde_json::to_vec(&json!({ "usage": usage })).unwrap();
        event_stream_message(b"\x00\x00\x00\x00", &payload)
    };
    let mut stream = usage_message(json!({"totalTokens": 5}));
    stream.extend_from_slice(&usage_message(json!({"cacheReadInputTokens": 1000})));
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
}

#[test]
fn titan_stream_chunk_keeps_terminal_metrics_completion() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let usage = extract_response_usage(
        &json!({
            "outputText": "done",
            "inputTextTokenCount": 21,
            "amazon-bedrock-invocationMetrics": {"inputTokenCount": 21, "outputTokenCount": 60}
        }),
        AiProvider::Bedrock,
    );
    assert_eq!(
        (
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.total_tokens
        ),
        (Some(21), Some(60), Some(81))
    );

    // A component the metrics omit falls back to the Titan counter.
    let usage = extract_response_usage(
        &json!({
            "results": [{"tokenCount": 60}],
            "amazon-bedrock-invocationMetrics": {"inputTokenCount": 21}
        }),
        AiProvider::Bedrock,
    );
    assert_eq!(
        (
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.total_tokens
        ),
        (Some(21), Some(60), Some(81))
    );
}

#[test]
fn overflowing_category_floor_clears_a_stale_total() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let mut merged = extract_response_usage(
        &json!({"usage": {"outputTokens": 5, "totalTokens": 5}}),
        AiProvider::Bedrock,
    );
    assert_eq!(merged.total_tokens, Some(5));
    merged.merge_cumulative(extract_response_usage(
        &json!({"usage": {"cacheReadInputTokens": u64::MAX}}),
        AiProvider::Bedrock,
    ));
    assert_eq!(merged.total_tokens, None);
    assert!(!merged.is_complete_for_mode("total_tokens"));

    let usage_message = |usage: serde_json::Value| {
        let payload = serde_json::to_vec(&json!({ "usage": usage })).unwrap();
        event_stream_message(b"\x00\x00\x00\x00", &payload)
    };
    let mut stream = usage_message(json!({"outputTokens": 5, "totalTokens": 5}));
    stream.extend_from_slice(&usage_message(json!({"cacheReadInputTokens": u64::MAX})));
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), None);
}

#[test]
fn nullable_gemini_counters_are_absence() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let usage = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": null,
            "thoughtsTokenCount": 40,
            "totalTokenCount": 50
        }}),
        AiProvider::Google,
    );
    assert_eq!(
        (
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.total_tokens
        ),
        (Some(10), Some(40), Some(50))
    );
}

#[test]
fn titan_fallback_survives_accumulation_and_merging() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let chunk = json!({
        "inputTextTokenCount": 21,
        "amazon-bedrock-invocationMetrics": {"outputTokenCount": 60}
    });
    let stream = bedrock_invoke_chunk(chunk.clone());
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "prompt_tokens"
        ),
        Some(21)
    );
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(81)
    );

    let mut merged =
        extract_response_usage(&json!({"inputTextTokenCount": 21}), AiProvider::Bedrock);
    merged.merge_cumulative(extract_response_usage(&chunk, AiProvider::Bedrock));
    assert_eq!(
        (
            merged.prompt_tokens,
            merged.completion_tokens,
            merged.total_tokens
        ),
        (Some(21), Some(60), Some(81))
    );
}

#[test]
fn malformed_usage_container_unmeters_instead_of_keeping_stale_counts() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let valid = json!({"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15}});
    let malformed = json!({"usageMetadata": []});
    let body = sse(&[&valid.to_string(), &malformed.to_string()]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), None);

    let mut merged = extract_response_usage(&valid, AiProvider::Google);
    merged.merge_cumulative(extract_response_usage(&malformed, AiProvider::Google));
    assert!(!merged.is_complete_for_mode("total_tokens"));
    assert_eq!(merged.total_for_mode("total_tokens"), None);
}

#[test]
fn malformed_converse_usage_container_unmeters_on_both_framings() {
    let valid = json!({"usage": {"inputTokens": 5, "outputTokens": 6, "totalTokens": 11}});
    let malformed = json!({"usage": []});

    // SSE framing under a configured provider.
    let body = sse(&[&valid.to_string(), &malformed.to_string()]);
    let mut extractor =
        UsageStreamExtractor::new(UsageStreamFormat::Sse, Some(AiProvider::Bedrock));
    extractor.push(&body);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));

    // AWS event-stream framing, provider identified from the earlier report.
    let mut stream =
        event_stream_message(b"\x00\x00\x00\x00", &serde_json::to_vec(&valid).unwrap());
    stream.extend_from_slice(&event_stream_message(
        b"\x00\x00\x00\x00",
        &serde_json::to_vec(&malformed).unwrap(),
    ));
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::AwsEventStream, None);
    extractor.push(&stream);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
}

#[test]
fn buffered_claude_on_bedrock_body_folds_cache_categories() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let usage = extract_response_usage(
        &json!({"usage": {"input_tokens": 10, "cache_read_input_tokens": 1000, "output_tokens": 5}}),
        AiProvider::Bedrock,
    );
    assert_eq!(
        (usage.prompt_tokens, usage.total_tokens, usage.provider),
        (Some(1010), Some(1015), Some(AiProvider::Bedrock))
    );
}

#[test]
fn malformed_gemini_completion_alternate_invalidates_completion() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let usage = extract_response_usage(
        &json!({"usageMetadata": {
            "promptTokenCount": 10,
            "candidatesTokenCount": 5,
            "completionTokenCount": "bad"
        }}),
        AiProvider::Google,
    );
    assert_eq!(usage.completion_tokens, None);
    assert!(!usage.is_complete_for_mode("total_tokens"));
}

#[test]
fn co_located_invocation_metrics_merge_beside_native_usage() {
    let mut stream = bedrock_invoke_chunk(json!({
        "type": "message_start",
        "message": {"usage": {"input_tokens": 10}}
    }));
    stream.extend_from_slice(&bedrock_invoke_chunk(json!({
        "type": "message_delta",
        "usage": {"output_tokens": 5},
        "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 10,
            "outputTokenCount": 5,
            "cacheReadInputTokenCount": 1000
        }
    })));
    assert_eq!(
        extract(
            UsageStreamFormat::AwsEventStream,
            &[&stream],
            "total_tokens"
        ),
        Some(1015)
    );

    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;
    let buffered = extract_response_usage(
        &json!({
            "usage": {"input_tokens": 10, "output_tokens": 5},
            "amazon-bedrock-invocationMetrics": {"cacheReadInputTokenCount": 1000}
        }),
        AiProvider::Bedrock,
    );
    assert_eq!(buffered.total_tokens, Some(1015));
}

#[test]
fn inconsistent_partial_update_clears_an_earlier_total() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let total_only = json!({"usageMetadata": {"totalTokenCount": 5}});
    let larger_prompt =
        json!({"usageMetadata": {"promptTokenCount": 10, "toolUsePromptTokenCount": 1000}});

    let body = sse(&[&total_only.to_string(), &larger_prompt.to_string()]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&body);
    extractor.finish();
    assert_eq!(
        extractor.usage().total_for_mode("prompt_tokens"),
        Some(1010)
    );
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));

    let mut merged = extract_response_usage(&total_only, AiProvider::Google);
    merged.merge_cumulative(extract_response_usage(&larger_prompt, AiProvider::Google));
    assert_eq!(merged.prompt_tokens, Some(1010));
    assert_eq!(merged.total_tokens, None);
    assert!(!merged.is_complete_for_mode("total_tokens"));
}

#[test]
fn titan_counters_survive_a_later_metrics_only_chunk() {
    use ferrum_edge::plugins::utils::ai_providers::extract_response_usage;

    let mut merged =
        extract_response_usage(&json!({"inputTextTokenCount": 21}), AiProvider::Bedrock);
    merged.merge_cumulative(extract_response_usage(
        &json!({"amazon-bedrock-invocationMetrics": {"outputTokenCount": 60}}),
        AiProvider::Bedrock,
    ));
    assert_eq!(
        (
            merged.prompt_tokens,
            merged.completion_tokens,
            merged.total_tokens
        ),
        (Some(21), Some(60), Some(81))
    );
}

#[test]
fn untyped_cache_only_updates_reach_the_anthropic_fold() {
    let start = json!({"usage": {"input_tokens": 10, "output_tokens": 5}});
    let valid = sse(&[
        &start.to_string(),
        &json!({"usage": {"cache_read_input_tokens": 1000}}).to_string(),
    ]);
    assert_eq!(
        extract(UsageStreamFormat::Sse, &[&valid], "total_tokens"),
        Some(1015)
    );

    let malformed = sse(&[
        &start.to_string(),
        &json!({"usage": {"cache_read_input_tokens": "bad"}}).to_string(),
    ]);
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&malformed);
    extractor.finish();
    assert!(!extractor.usage().is_complete_for_mode("total_tokens"));
}

// ─── JSON record streams and JSON arrays ────────────────────────────────

const COUNT_MODES: [&str; 3] = ["prompt_tokens", "completion_tokens", "total_tokens"];

fn sse_values(events: &[Value]) -> Vec<u8> {
    let events: Vec<String> = events.iter().map(Value::to_string).collect();
    sse(&events.iter().map(String::as_str).collect::<Vec<_>>())
}

fn json_records(records: &[Value]) -> Vec<u8> {
    records
        .iter()
        .map(|record| format!("{record}\n"))
        .collect::<String>()
        .into_bytes()
}

fn collected(format: UsageStreamFormat, body: &[u8]) -> UsageAccumulator {
    extract_collected_usage(format, body, None)
}

#[test]
fn stream_formats_follow_the_media_type() {
    for (content_type, expected) in [
        ("text/event-stream", Some(UsageStreamFormat::Sse)),
        (
            "text/event-stream; charset=utf-8",
            Some(UsageStreamFormat::Sse),
        ),
        (
            "application/vnd.amazon.eventstream",
            Some(UsageStreamFormat::AwsEventStream),
        ),
        ("application/x-ndjson", Some(UsageStreamFormat::JsonRecords)),
        (
            "Application/X-NDJSON; charset=utf-8",
            Some(UsageStreamFormat::JsonRecords),
        ),
        ("application/ndjson", Some(UsageStreamFormat::JsonRecords)),
        ("application/jsonl", Some(UsageStreamFormat::JsonRecords)),
        ("application/x-jsonl", Some(UsageStreamFormat::JsonRecords)),
        (
            "application/jsonlines",
            Some(UsageStreamFormat::JsonRecords),
        ),
        (
            "application/x-jsonlines",
            Some(UsageStreamFormat::JsonRecords),
        ),
        (
            "application/stream+json",
            Some(UsageStreamFormat::JsonRecords),
        ),
        ("application/json", None),
        ("application/problem+json", None),
        ("text/plain", None),
        ("", None),
    ] {
        assert_eq!(
            UsageStreamFormat::from_content_type(content_type),
            expected,
            "{content_type:?}"
        );
    }
}

/// Gemini sends the same frames as SSE events or, without `alt=sse`, as the
/// elements of one JSON array.
#[test]
fn a_gemini_array_counts_like_the_same_frames_over_sse() {
    let frames = [
        json!({
            "candidates": [{"content": {"parts": [{"text": "hel"}]}}],
            "usageMetadata": {"promptTokenCount": 12, "totalTokenCount": 12}
        }),
        json!({
            "candidates": [{"content": {"parts": [{"text": "lo"}]}}],
            "usageMetadata": {
                "promptTokenCount": 12, "candidatesTokenCount": 3, "totalTokenCount": 15
            }
        }),
        json!({
            "candidates": [{"finishReason": "STOP"}],
            "usageMetadata": {
                "promptTokenCount": 12, "candidatesTokenCount": 9,
                "thoughtsTokenCount": 4, "totalTokenCount": 25
            },
            "modelVersion": "gemini-test"
        }),
    ];
    let over_sse = collected(UsageStreamFormat::Sse, &sse_values(&frames));
    let mut array = UsageAccumulator::default();
    assert!(array.apply_json_array(&frames, None));
    assert_eq!(array, over_sse);
    assert_eq!(
        COUNT_MODES.map(|mode| array.total_for_mode(mode)),
        [Some(12), Some(13), Some(25)]
    );
    assert_eq!(array.token_usage().provider, Some(AiProvider::Google));
    assert_eq!(array.token_usage().model.as_deref(), Some("gemini-test"));

    // A configured provider does not hide the format the backend sent.
    let mut configured = UsageAccumulator::default();
    assert!(configured.apply_json_array(&frames, Some(AiProvider::OpenAi)));
    assert_eq!(configured.total_for_mode("total_tokens"), Some(25));
}

#[test]
fn only_a_stream_array_folds_its_elements() {
    // One response in an array, as TGI's `/` route answers.
    let mut single = UsageAccumulator::default();
    let document = json!({
        "generated_text": "ok",
        "details": {"generated_tokens": 7, "prefill": [{"id": 1}, {"id": 2}]}
    });
    assert!(!single.apply_json_array(&[document], None));
    assert_eq!(single.total_for_mode("total_tokens"), Some(9));

    // Independent results: one report must not stand for all of them.
    let result = |tokens: u64| {
        json!({
            "choices": [{"message": {"content": "12345678"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": tokens, "total_tokens": tokens + 1}
        })
    };
    let mut several = UsageAccumulator::default();
    assert!(!several.apply_json_array(&[result(5), result(6)], None));
    assert!(!several.observed());
    assert_eq!(several.estimate_for_mode("completion_tokens", 0), Some(4));

    let mut empty = UsageAccumulator::default();
    assert!(!empty.apply_json_array(&[], None));
    assert_eq!(empty, UsageAccumulator::default());
}

#[test]
fn ollama_usage_is_read_from_the_final_record_at_every_chunk_split() {
    let records = [
        json!({
            "model": "llama-test", "message": {"role": "assistant", "content": "hé"},
            "done": false
        }),
        json!({
            "model": "llama-test", "message": {"role": "assistant", "content": ""},
            "done": true, "done_reason": "stop", "total_duration": 9_000_000,
            "prompt_eval_count": 26, "eval_count": 17
        }),
    ];
    let lines = json_records(&records);
    let mut unterminated = lines.clone();
    unterminated.pop();
    let crlf = String::from_utf8(lines.clone())
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(&json_records(&records[1..]));

    for body in [lines, unterminated, crlf, with_bom] {
        for split in 0..=body.len() {
            let (head, tail) = body.split_at(split);
            for (mode, expected) in COUNT_MODES.into_iter().zip([26, 17, 43]) {
                assert_eq!(
                    extract(UsageStreamFormat::JsonRecords, &[head, tail], mode),
                    Some(expected),
                    "{mode} split at {split}"
                );
            }
        }
    }

    let usage = collected(UsageStreamFormat::JsonRecords, &json_records(&records)).token_usage();
    assert_eq!(usage.provider, Some(AiProvider::Ollama));
    assert_eq!(usage.model.as_deref(), Some("llama-test"));
}

#[test]
fn an_omitted_ollama_counter_is_unknown_except_for_an_embedding() {
    let mut generation = UsageAccumulator::default();
    generation.apply_document(&json!({"response": "hello", "eval_count": 5}), None);
    assert_eq!(generation.total_for_mode("completion_tokens"), Some(5));
    assert_eq!(generation.total_for_mode("prompt_tokens"), None);
    assert!(!generation.is_complete_for_mode("total_tokens"));

    let mut embedding = UsageAccumulator::default();
    embedding.apply_document(
        &json!({"embeddings": [[0.1, 0.2]], "prompt_eval_count": 8}),
        None,
    );
    assert_eq!(
        COUNT_MODES.map(|mode| embedding.total_for_mode(mode)),
        [Some(8), Some(0), Some(8)]
    );
}

#[test]
fn cohere_v1_stream_end_reports_the_whole_stream() {
    let events = [
        json!({"event_type": "stream-start", "generation_id": "g"}),
        json!({"event_type": "text-generation", "text": "hello"}),
        json!({
            "event_type": "stream-end", "finish_reason": "COMPLETE",
            "response": {
                "text": "hello",
                "meta": {
                    "billed_units": {"input_tokens": 5, "output_tokens": 6},
                    "tokens": {"input_tokens": 70, "output_tokens": 6}
                }
            }
        }),
    ];
    for (format, body) in [
        (UsageStreamFormat::Sse, sse_values(&events)),
        (UsageStreamFormat::JsonRecords, json_records(&events)),
    ] {
        let usage = collected(format, &body);
        assert_eq!(
            COUNT_MODES.map(|mode| usage.total_for_mode(mode)),
            [Some(70), Some(6), Some(76)],
            "{format:?}"
        );
        assert_eq!(usage.token_usage().provider, Some(AiProvider::Cohere));
        assert_eq!(usage.estimate_for_mode("completion_tokens", 0), None);
    }
}

#[test]
fn record_framing_is_bounded_and_recovers_after_an_oversized_record() {
    let usage = json!({"done": true, "prompt_eval_count": 2, "eval_count": 3});
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::JsonRecords, None);
    // 8 MiB without a line break.
    for _ in 0..(8 * 1024) {
        extractor.push(&[b'x'; 1024]);
        assert!(extractor.retained_bytes() <= MAX_SSE_EVENT_BYTES);
    }
    extractor.push(b"\n");
    // A whole record above the cap in one chunk is not parsed either.
    extractor.push(&json_records(&[json!({
        "response": "y".repeat(MAX_SSE_EVENT_BYTES), "eval_count": 999
    })]));
    assert!(!extractor.usage().observed());
    extractor.push(&json_records(&[usage]));
    assert_eq!(extractor.usage().total_for_mode("total_tokens"), Some(5));
    extractor.finish();
    assert_eq!(extractor.retained_bytes(), 0);
}

#[test]
fn malformed_and_joined_records_keep_every_readable_count() {
    let first = json!({"response": "a", "done": false});
    let last = json!({"done": true, "prompt_eval_count": 2, "eval_count": 3});
    for body in [
        format!("{first}{last}\n"),
        format!("{first} {last}"),
        format!("{{broken\n\n{last}\n"),
        format!("{last}\n{{\"eval_count\": 9"),
        format!("{last}\n\"text\"\n[1]\nnull\n"),
    ] {
        assert_eq!(
            collected(UsageStreamFormat::JsonRecords, body.as_bytes())
                .total_for_mode("total_tokens"),
            Some(5),
            "{body}"
        );
    }
}

// ─── Delivered output without a usage report ────────────────────────────

/// Every dialect delivers eight ASCII characters of output, two tokens at the
/// estimate rate. Names, ids, and restatements around them are not output.
#[test]
fn delivered_output_is_estimated_in_every_dialect() {
    let sse_dialects = [
        (
            "openai chat",
            vec![
                json!({"object": "chat.completion.chunk", "model": "a-long-model-name",
                    "choices": [{"delta": {"role": "assistant", "content": "1234"},
                        "logprobs": {"content": [{"token": "1234"}]}}]}),
                json!({"choices": [{"delta": {"tool_calls": [{"id": "call_1", "function":
                    {"name": "lookup", "arguments": "5678"}}]}}]}),
            ],
        ),
        (
            "openai-compatible reasoning",
            vec![json!({"choices": [{"delta":
                {"reasoning": "1234", "reasoning_content": "1234", "content": "5678"}}]})],
        ),
        (
            "openai completions",
            vec![json!({"choices": [{"text": "12345678"}]})],
        ),
        (
            "openai responses",
            vec![
                json!({"type": "response.output_text.delta", "delta": "1234"}),
                json!({"type": "response.output_text.done", "text": "1234"}),
                json!({"type": "response.function_call_arguments.delta", "delta": "5678"}),
                json!({"type": "response.audio.delta", "delta": "QUJDRA=="}),
                json!({"type": "response.completed", "response": {"output": [
                    {"type": "message", "content": [{"type": "output_text", "text": "1234"}]},
                    {"type": "function_call", "arguments": "5678"}]}}),
            ],
        ),
        (
            "anthropic",
            vec![
                json!({"type": "content_block_start", "content_block":
                    {"type": "tool_use", "name": "lookup", "input": {}}}),
                json!({"type": "content_block_delta", "delta":
                    {"type": "text_delta", "text": "12"}}),
                json!({"type": "content_block_delta", "delta":
                    {"type": "thinking_delta", "thinking": "34"}}),
                json!({"type": "content_block_delta", "delta":
                    {"type": "input_json_delta", "partial_json": "5678"}}),
                json!({"type": "content_block_delta", "delta":
                    {"type": "signature_delta", "signature": "c2lnbmF0dXJl"}}),
            ],
        ),
        (
            "gemini",
            vec![
                json!({"candidates": [{"content": {"role": "model", "parts": [
                {"text": "1234"},
                {"functionCall": {"name": "lookup", "args": {"a": "567"}}},
                {"inlineData": {"mimeType": "image/png", "data": "QUJDRA=="}}]}}]}),
            ],
        ),
        (
            "cohere v2",
            vec![
                json!({"type": "content-delta", "delta": {"message": {"content":
                    {"text": "1234"}}}}),
                json!({"type": "tool-call-delta", "delta": {"message": {"tool_calls":
                    {"function": {"arguments": "5678"}}}}}),
                json!({"type": "citation-start", "delta": {"message": {"citations":
                    {"text": "1234", "sources": [{"document": {"text": "source"}}]}}}}),
            ],
        ),
        (
            "tgi",
            vec![
                json!({"token": {"id": 1, "text": "1234", "logprob": -0.1},
                    "generated_text": null, "details": null}),
                json!({"token": {"id": 2, "text": "5678", "logprob": -0.1},
                    "generated_text": "12345678", "details": null}),
            ],
        ),
    ];
    let record_dialects = [
        (
            "ollama chat",
            vec![json!({"model": "llama-test", "done": false, "message": {
                "role": "assistant", "content": "12", "thinking": "34",
                "tool_calls": [{"function": {"name": "lookup", "arguments": {"a": "567"}}}]}})],
        ),
        (
            "ollama generate",
            vec![json!({"response": "12345678", "done": false})],
        ),
        (
            "cohere v1",
            vec![
                json!({"event_type": "text-generation", "text": "1234"}),
                json!({"event_type": "tool-calls-chunk", "tool_call_delta":
                    {"index": 0, "parameters": "5678"}}),
            ],
        ),
        ("wide script", vec![json!({"response": "\u{4f60}\u{597d}"})]),
    ];
    let bedrock_dialects = [
        (
            "bedrock converse",
            event_stream_message(
                b"",
                json!({"contentBlockIndex": 0, "delta": {"text": "12345678"}, "p": "abcdef"})
                    .to_string()
                    .as_bytes(),
            ),
        ),
        (
            "bedrock invoke",
            bedrock_invoke_chunk(json!({"outputText": "12345678", "index": 0})),
        ),
    ];

    let bodies =
        sse_dialects
            .iter()
            .map(|(name, events)| (*name, UsageStreamFormat::Sse, sse_values(events)))
            .chain(record_dialects.iter().map(|(name, records)| {
                (*name, UsageStreamFormat::JsonRecords, json_records(records))
            }))
            .chain(
                bedrock_dialects
                    .iter()
                    .map(|(name, body)| (*name, UsageStreamFormat::AwsEventStream, body.clone())),
            );
    for (name, format, body) in bodies {
        let usage = collected(format, &body);
        assert!(!usage.observed(), "{name} reports no usage");
        assert_eq!(
            usage.estimate_for_mode("completion_tokens", 100),
            Some(2),
            "{name}"
        );
        assert_eq!(
            usage.estimate_for_mode("total_tokens", 100),
            Some(102),
            "{name}: the prompt estimate stands in for the missing count"
        );
        assert_eq!(usage.estimate_for_mode("prompt_tokens", 100), None);
    }
}

#[test]
fn complete_documents_are_estimated_like_their_streams() {
    for (name, document) in [
        (
            "openai chat",
            json!({"choices": [{"message": {"role": "assistant", "content": "12345678"}}]}),
        ),
        (
            "openai responses",
            json!({"object": "response", "instructions": "be brief", "output": [
                {"type": "reasoning", "summary": [{"type": "summary_text", "text": "1234"}]},
                {"type": "message", "content": [{"type": "output_text", "text": "5678"}]}]}),
        ),
        (
            "anthropic",
            json!({"content": [{"type": "text", "text": "1234"},
                {"type": "tool_use", "name": "lookup", "input": {"a": "567"}}]}),
        ),
        (
            "bedrock converse",
            json!({"output": {"message": {"content": [{"text": "1234"},
                {"reasoningContent": {"reasoningText": {"text": "5678"}}}]}}}),
        ),
        ("titan", json!({"results": [{"outputText": "12345678"}]})),
        ("tgi", json!({"generated_text": "12345678"})),
        ("embedding", json!({"data": [{"embedding": [0.1, 0.2]}]})),
    ] {
        let mut usage = UsageAccumulator::default();
        usage.apply_document(&document, None);
        let expected = (name != "embedding").then_some(2);
        assert_eq!(
            usage.estimate_for_mode("completion_tokens", 0),
            expected,
            "{name}"
        );
    }
}

#[test]
fn a_usage_report_covers_only_the_output_delivered_before_it() {
    let text = json!({"choices": [{"delta": {"content": "12345678"}}]});
    let report = json!({
        "choices": [],
        "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50}
    });

    let covered = collected(
        UsageStreamFormat::Sse,
        &sse_values(&[text.clone(), report.clone()]),
    );
    for mode in COUNT_MODES {
        assert_eq!(covered.estimate_for_mode(mode, 100), None, "{mode}");
    }

    // More output after a cumulative report whose successor never arrived.
    let cut = collected(UsageStreamFormat::Sse, &sse_values(&[report, text.clone()]));
    assert_eq!(cut.estimate_for_mode("completion_tokens", 100), Some(22));
    assert_eq!(cut.estimate_for_mode("total_tokens", 100), Some(52));

    // A report of the prompt alone leaves the output uncovered.
    let prompt_only = collected(
        UsageStreamFormat::Sse,
        &sse_values(&[
            json!({"type": "message_start", "message":
                {"usage": {"input_tokens": 30, "output_tokens": 1}}}),
            json!({"type": "content_block_delta", "delta":
                {"type": "text_delta", "text": "12345678"}}),
        ]),
    );
    assert_eq!(
        prompt_only.estimate_for_mode("completion_tokens", 100),
        Some(2)
    );
    assert_eq!(prompt_only.estimate_for_mode("total_tokens", 100), Some(32));

    // A total already includes the output it does not break out.
    let total_only = collected(
        UsageStreamFormat::Sse,
        &sse_values(&[text, json!({"usage": {"total_tokens": 50}})]),
    );
    assert_eq!(total_only.estimate_for_mode("total_tokens", 100), None);
    assert_eq!(
        total_only.estimate_for_mode("completion_tokens", 100),
        Some(2)
    );
}

// ─── Observer fields: provider family and bounded model ─────────────────

/// `ai_token_metrics` publishes individual counters, the provider family, and
/// the model from the shared accumulator; the model is retained only when it
/// is publishable (1–256 bytes, no control characters).
#[test]
fn token_usage_carries_counters_provider_and_a_bounded_model() {
    let mut extractor = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    extractor.push(&sse(&[
        &json!({"object": "chat.completion.chunk", "model": "m".repeat(257), "choices": []})
            .to_string(),
        &json!({"object": "chat.completion.chunk", "model": "gpt-4o", "choices": []}).to_string(),
        &json!({"object": "chat.completion.chunk", "model": "later", "choices": [],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})
        .to_string(),
    ]));
    extractor.finish();
    let usage = extractor.usage().token_usage();
    assert_eq!(usage.prompt_tokens, Some(3));
    assert_eq!(usage.completion_tokens, Some(4));
    assert_eq!(usage.total_tokens, Some(7));
    assert_eq!(usage.provider, Some(AiProvider::OpenAi));
    assert_eq!(usage.model.as_deref(), Some("gpt-4o"));

    let mut anthropic = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    anthropic.push(&sse(&[
        &json!({"type": "message_start", "message": {"model": "claude-test",
            "usage": {"input_tokens": 10, "output_tokens": 1}}})
        .to_string(),
        &json!({"type": "message_delta", "usage": {"output_tokens": 5}}).to_string(),
    ]));
    anthropic.finish();
    let usage = anthropic.usage().token_usage();
    assert_eq!(usage.provider, Some(AiProvider::Anthropic));
    assert_eq!(usage.model.as_deref(), Some("claude-test"));
    assert_eq!(usage.completion_tokens, Some(5));

    let mut responses = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    responses.push(&sse(&[&json!({"type": "response.completed", "response": {
        "object": "response", "model": "gpt-resp",
        "usage": {"input_tokens": 2, "output_tokens": 3, "total_tokens": 5}}})
    .to_string()]));
    responses.finish();
    assert_eq!(
        responses.usage().token_usage().model.as_deref(),
        Some("gpt-resp")
    );

    // Control characters disqualify a model name.
    let mut control = UsageStreamExtractor::new(UsageStreamFormat::Sse, None);
    control.push(&sse(&[&json!({"model": "bad\nmodel",
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
    .to_string()]));
    control.finish();
    assert_eq!(control.usage().token_usage().model, None);
    assert!(control.usage().observed());
}
